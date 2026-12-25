"""Domain services: plans/GST invoices, hash-chained audit, NHI risk scoring,
tool-policy evaluation, revocation webhook delivery."""
from __future__ import annotations
import fnmatch, hashlib, json, logging, re
from datetime import datetime, timedelta, timezone
import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from . import models as m
from .config import settings
from .ssrf import validate_url

log = logging.getLogger("aegistrace.services")

PLANS = [
    {"id": "starter", "name": "Starter", "price_inr": 4999, "price_paise": 499900,
     "currency": "INR", "gst_rate": 18,
     "limits": {"inspected_requests": 10000, "protected_nhis": 25, "seats": 5},
     "features": ["Guard inspect API", "NHI inventory", "Tool policies", "Email support"]},
    {"id": "growth", "name": "Growth", "price_inr": 19999, "price_paise": 1999900,
     "currency": "INR", "gst_rate": 18,
     "limits": {"inspected_requests": 100000, "protected_nhis": 200, "seats": 25},
     "features": ["Everything in Starter", "Approval workflows", "Evidence exports",
                  "TOTP MFA + scoped API keys", "Priority support"]},
    {"id": "enterprise", "name": "Enterprise", "price_inr": 79999, "price_paise": 7999900,
     "currency": "INR", "gst_rate": 18,
     "limits": {"inspected_requests": 1000000, "protected_nhis": 2000, "seats": 200},
     "features": ["Everything in Growth", "Ed25519-signed SOC 2 / ISO 27001 evidence",
                  "Custom guard policy", "Dedicated support"]},
]
PLAN_BY_ID = {p["id"]: p for p in PLANS}

# GST state codes <-> alpha codes for the states we normalise explicitly;
# anything else is compared as-is (upper-cased).
_STATE_ALPHA = {"29": "KA", "27": "MH", "07": "DL", "33": "TN", "36": "TS",
                "09": "UP", "19": "WB", "24": "GJ", "08": "RJ", "32": "KL"}


def normalise_state(code: str) -> str:
    code = (code or "").strip().upper()
    return _STATE_ALPHA.get(code, code)


def plan_total_paise(plan_id: str) -> int:
    """GST-inclusive total charged at checkout (plan price + 18% GST)."""
    subtotal = PLAN_BY_ID[plan_id]["price_paise"]
    return subtotal + round(subtotal * 0.18)


async def create_invoice(db: AsyncSession, org: m.Org, plan_id: str,
                         payment_ref: str) -> m.Invoice:
    """GST invoice: intra-state (org state == seller state) splits CGST+SGST,
    inter-state charges IGST. 18% total either way."""
    plan = PLAN_BY_ID[plan_id]
    subtotal = plan["price_paise"]
    gst = round(subtotal * 0.18)
    intra = normalise_state(org.state_code) == normalise_state(settings.seller_state_code) \
        and bool(org.state_code)
    count = (await db.execute(select(func.count(m.Invoice.id)))).scalar() or 0
    inv = m.Invoice(
        org_id=org.id,
        number=f"AT-{datetime.now(timezone.utc).year}-{count + 1:04d}",
        plan=plan_id, subtotal_paise=subtotal, gst_paise=gst,
        cgst_paise=gst // 2 if intra else 0,
        sgst_paise=gst - gst // 2 if intra else 0,
        igst_paise=0 if intra else gst,
        total_paise=subtotal + gst, status="paid", gstin=org.gstin,
        place_of_supply=normalise_state(org.state_code) or normalise_state(settings.seller_state_code),
        payment_ref=payment_ref)
    db.add(inv)
    await db.flush()
    return inv


# ------------------------------------------------------------- audit chain ---
def audit_hash(org_id: str, actor: str, action: str, detail: dict, prev_hash: str) -> str:
    payload = json.dumps({"org": org_id, "actor": actor, "action": action,
                          "detail": detail, "prev": prev_hash},
                         sort_keys=True, default=str)
    return hashlib.sha256((prev_hash + payload).encode()).hexdigest()


async def audit(db: AsyncSession, org_id: str, actor: str, action: str, detail: dict):
    last = (await db.execute(
        select(m.AuditLog).where(m.AuditLog.org_id == org_id)
        .order_by(m.AuditLog.seq.desc()).limit(1))).scalar_one_or_none()
    prev = last.curr_hash if last else "0" * 64
    max_seq = (await db.execute(select(func.max(m.AuditLog.seq)))).scalar() or 0
    entry = m.AuditLog(org_id=org_id, seq=max_seq + 1, actor=actor, action=action,
                       detail=detail, prev_hash=prev,
                       curr_hash=audit_hash(org_id, actor, action, detail, prev))
    db.add(entry)
    await db.flush()
    return entry


def verify_chain(rows: list[m.AuditLog]) -> dict:
    prev = "0" * 64
    for row in rows:
        expected = audit_hash(row.org_id, row.actor, row.action, row.detail or {}, prev)
        if row.prev_hash != prev or row.curr_hash != expected:
            return {"valid": False, "count": len(rows), "broken_at_id": row.id}
        prev = row.curr_hash
    return {"valid": True, "count": len(rows), "broken_at_id": None}


# ------------------------------------------------------------------- NHIs ---
_BROAD_SCOPES = {"*", "admin", "owner", "full_access", "all", "*:*"}
_PRIVILEGE_BASE = {"low": 10, "standard": 25, "admin": 55, "owner": 70}


def _aware(dt: datetime | None) -> datetime | None:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def nhi_assessment(nhi: m.Nhi, at: datetime | None = None) -> dict:
    """Computed risk score, status, rotation status and findings for an NHI."""
    at = at or datetime.now(timezone.utc)
    findings: list[dict] = []
    score = _PRIVILEGE_BASE.get(nhi.privilege_level, 25)

    rotated = _aware(nhi.last_rotated_at)
    if rotated is None:
        rotation_status = "never"
        score += 15
        findings.append({"type": "never_rotated", "severity": "high",
                         "detail": "no rotation on record"})
    else:
        age_days = (at - rotated).days
        if age_days <= 30:
            rotation_status = "fresh"
        elif age_days <= 90:
            rotation_status = "due"
        else:
            rotation_status = "overdue"
            score += 10
            findings.append({"type": "stale", "severity": "medium",
                             "detail": f"last rotated {age_days} days ago (>90)"})
    used = _aware(nhi.last_used_at)
    if used is not None and (at - used).days > 90 and rotation_status != "overdue":
        score += 10
        findings.append({"type": "stale", "severity": "medium",
                         "detail": f"unused for {(at - used).days} days (>90)"})
    if nhi.privilege_level in ("admin", "owner"):
        findings.append({"type": "over_privileged", "severity": "high",
                         "detail": f"{nhi.privilege_level}-level privilege on a non-human identity"})
    if nhi.exposed:
        score += 25
        findings.append({"type": "exposed", "severity": "critical",
                         "detail": "credential reported exposed (leak/secret-scan hit)"})
    broad = [s for s in (nhi.scopes or []) if s.lower() in _BROAD_SCOPES
             or s.endswith(":*") or s.endswith(".*")]
    if broad:
        score += 15
        findings.append({"type": "broad_scope", "severity": "high",
                         "detail": f"broad scope(s): {', '.join(broad)}"})
    expires = _aware(nhi.expires_at)
    if expires is not None and expires < at:
        score += 20
        findings.append({"type": "expired", "severity": "high",
                         "detail": "credential past its expiry date but still registered"})

    if nhi.status in ("revoked", "revocation_pending"):
        status = nhi.status
    elif any(f["type"] in ("stale", "never_rotated") for f in findings):
        status = "stale"
    else:
        status = "active"
    return {"risk_score": max(0, min(100, score)), "status": status,
            "rotation_status": rotation_status, "findings": findings}


# ------------------------------------------------------------ tool policy ---
_PRIVILEGED_PREFIXES = ("db.", "shell.", "fs.write", "fs.delete", "stripe.",
                        "admin.", "iam.", "secrets.", "k8s.", "cloud.")


def is_privileged_tool(tool: str) -> bool:
    return tool.lower().startswith(_PRIVILEGED_PREFIXES)


def _condition_matches(condition: dict | None, arguments: dict) -> bool:
    if not condition:
        return True
    field, operator, expected = (condition.get("field"), condition.get("operator"),
                                 condition.get("value"))
    actual = arguments.get(field)
    if actual is None:
        return False
    try:
        return {"gt": actual > expected, "gte": actual >= expected,
                "lt": actual < expected, "lte": actual <= expected,
                "eq": actual == expected}[operator]
    except (KeyError, TypeError):
        return False


def evaluate_tool(policies: list[m.ToolPolicy], tool: str, arguments: dict,
                  source_trust: str) -> dict:
    """Highest-priority matching enabled rule wins (glob match + condition).
    Untrusted sources escalate privileged tools to human approval even when a
    rule would allow them - indirect prompt injection must not reach a
    privileged tool unattended."""
    matched, scoped_out = None, None
    for policy in sorted((p for p in policies if p.enabled),
                         key=lambda p: -p.priority):
        if not fnmatch.fnmatchcase(tool, policy.tool_pattern):
            continue
        if _condition_matches(policy.condition, arguments):
            matched = policy
            break
        # Pattern matched but its condition did not (e.g. refund amount below
        # the approval threshold): the rule deliberately scopes this call out.
        scoped_out = scoped_out or policy
    privileged = is_privileged_tool(tool)
    if matched is not None and matched.effect == "deny":
        return {"decision": "deny", "matched": matched,
                "reason": f"denied by policy '{matched.name}' ({matched.tool_pattern})"}
    if matched is not None and matched.effect == "approval":
        return {"decision": "approval_required", "matched": matched,
                "reason": f"policy '{matched.name}' requires human approval"}
    if source_trust == "untrusted" and privileged:
        return {"decision": "approval_required", "matched": matched,
                "reason": "untrusted source requested a privileged tool; escalated to approval"}
    if matched is not None:
        return {"decision": "allow", "matched": matched,
                "reason": f"allowed by policy '{matched.name}' ({matched.tool_pattern})"}
    if scoped_out is not None:
        return {"decision": "allow", "matched": scoped_out,
                "reason": f"policy '{scoped_out.name}' condition not met; call is in scope"}
    if privileged:
        return {"decision": "approval_required", "matched": None,
                "reason": "no policy matches this privileged tool; defaulting to approval"}
    return {"decision": "allow", "matched": None,
            "reason": "no policy matches; non-privileged tool allowed by default"}


# ------------------------------------------------- revocation webhook call ---
async def deliver_revocation_webhook(org: m.Org, nhi: m.Nhi) -> dict:
    """Attempt the org's revocation webhook (SSRF-guarded, no redirects).
    Returns a record of the attempt; never raises."""
    if not org.webhook_url:
        return {"status": "not_configured", "detail": "org has no webhook_url set"}
    if settings.webhook_delivery == "disabled":
        return {"status": "disabled", "detail": "WEBHOOK_DELIVERY=disabled"}
    try:
        validate_url(org.webhook_url, resolve=True)
    except Exception as exc:  # ApiError or DNS weirdness: record, do not call
        return {"status": "blocked_ssrf_guard", "detail": str(getattr(exc, "detail", exc))[:200]}
    payload = {"event": "nhi.revoked", "org_id": org.id, "nhi_id": nhi.id,
               "nhi_name": nhi.name, "provider": nhi.provider,
               "environment": nhi.environment,
               "revoked_at": datetime.now(timezone.utc).isoformat()}
    try:
        async with httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False) as client:
            resp = await client.post(org.webhook_url, json=payload)
        return {"status": "delivered" if resp.status_code < 400 else "http_error",
                "http_status": resp.status_code}
    except Exception as exc:
        log.warning("revocation webhook delivery failed: %s", type(exc).__name__)
        return {"status": "delivery_failed", "detail": type(exc).__name__}


GSTIN_RE = re.compile(r"^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$")


def month_start(at: datetime | None = None) -> datetime:
    at = at or datetime.now(timezone.utc)
    return at.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def day_ago(at: datetime | None = None) -> datetime:
    return (at or datetime.now(timezone.utc)) - timedelta(hours=24)
