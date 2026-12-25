import uuid
from datetime import date, datetime, timezone
from sqlalchemy import (String, Text, Integer, Float, Boolean, Date, DateTime,
                        ForeignKey, JSON, UniqueConstraint, Index)
from sqlalchemy.orm import Mapped, mapped_column
from .db import Base


def uid():
    return str(uuid.uuid4())


def now():
    return datetime.now(timezone.utc)


# RBAC ladder: viewer/auditor are read-only (auditor additionally exports
# evidence and verifies the audit chain); security_engineer+ mutate;
# secops_lead+ approve/decide policy; owner does billing/members/org.
ROLES = ["viewer", "auditor", "security_engineer", "secops_lead", "owner"]
ROLE_RANK = {r: i for i, r in enumerate(ROLES)}


class Org(Base):
    __tablename__ = "orgs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(200))
    slug: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    plan: Mapped[str] = mapped_column(String(40), default="starter")
    gstin: Mapped[str] = mapped_column(String(20), default="")
    state_code: Mapped[str] = mapped_column(String(4), default="")
    webhook_url: Mapped[str] = mapped_column(Text, default="")
    # Alert webhook (BLOCK/QUARANTINE notifications). The secret is stored
    # server-side only to HMAC-sign payloads; it is never returned by the API
    # (only a masked URL + "secret set" flag - see main.alert_webhook_json).
    alert_webhook_url: Mapped[str] = mapped_column(Text, default="")
    alert_webhook_secret: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str] = mapped_column(Text)
    totp_secret: Mapped[str] = mapped_column(String(100), default="")
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    recovery_code_hashes: Mapped[list] = mapped_column(JSON, default=list)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Membership(Base):
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("org_id", "user_id"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    role: Mapped[str] = mapped_column(String(30), default="viewer")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class SessionRow(Base):
    """Server-side session: access JWT carries sid=<this id>; refresh token is
    stored hashed and rotated (single-use) on every refresh."""
    __tablename__ = "sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    refresh_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class GuardPolicy(Base):
    __tablename__ = "guard_policies"
    __table_args__ = (UniqueConstraint("org_id"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    block_threshold: Mapped[int] = mapped_column(Integer, default=80)
    quarantine_threshold: Mapped[int] = mapped_column(Integer, default=50)
    redact_pii: Mapped[bool] = mapped_column(Boolean, default=True)
    block_secrets: Mapped[bool] = mapped_column(Boolean, default=True)
    strip_homoglyphs: Mapped[bool] = mapped_column(Boolean, default=True)
    quarantine_jailbreak: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)


class Inspection(Base):
    """One guard pipeline run. Only the REDACTED input is stored, plus a
    SHA-256 of the original - raw secrets/PII never reach the database."""
    __tablename__ = "inspections"
    __table_args__ = (Index("ix_insp_org_created", "org_id", "created_at"),
                      Index("ix_insp_org_action", "org_id", "action"))
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    action: Mapped[str] = mapped_column(String(20), index=True)  # ALLOW|REDACT|QUARANTINE|BLOCK
    score: Mapped[int] = mapped_column(Integer, default=0)
    redacted_input: Mapped[str] = mapped_column(Text, default="")
    input_hash: Mapped[str] = mapped_column(String(64), default="")
    findings: Mapped[list] = mapped_column(JSON, default=list)
    trace: Mapped[list] = mapped_column(JSON, default=list)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    # Canonical directions: "input" (user prompt), "output" (LLM response),
    # "tool" (tool-call payload). The legacy alias "prompt" is normalised to
    # "input" at the API boundary.
    direction: Mapped[str] = mapped_column(String(20), default="input")
    # Set when the inspection arrived via POST /v1/guard/inspect with an API
    # key; enables per-key monthly quota accounting. NULL for simulations.
    api_key_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    source: Mapped[str] = mapped_column(String(200), default="")
    simulation: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    name: Mapped[str] = mapped_column(String(200))
    prefix: Mapped[str] = mapped_column(String(40), index=True)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    scopes: Mapped[list] = mapped_column(JSON, default=list)
    # Per-key limits. NULL rate limit -> deployment default
    # (API_KEY_RATE_LIMIT_PER_MINUTE, 60). NULL monthly quota -> the org
    # plan's inspected_requests limit, counted org-wide; a set quota is
    # counted against this key's inspections only.
    rate_limit_per_minute: Mapped[int | None] = mapped_column(Integer, nullable=True)
    monthly_quota: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Nhi(Base):
    """Non-human identity: API key, service account, OAuth token, CI secret."""
    __tablename__ = "nhis"
    __table_args__ = (Index("ix_nhi_org_env", "org_id", "environment"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(30), default="api_key")
    provider: Mapped[str] = mapped_column(String(120), default="")
    environment: Mapped[str] = mapped_column(String(60), default="prod")
    privilege_level: Mapped[str] = mapped_column(String(20), default="standard")
    owner: Mapped[str] = mapped_column(String(200), default="")
    scopes: Mapped[list] = mapped_column(JSON, default=list)
    last_rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Rotation policy for this identity: rotate at least every N days.
    # Drives rotation_state (ok/due_soon/overdue/never_rotated).
    rotation_interval_days: Mapped[int] = mapped_column(Integer, default=90)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    exposed: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(30), default="active")  # active|revocation_pending|revoked
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)


class ToolPolicy(Base):
    __tablename__ = "tool_policies"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    name: Mapped[str] = mapped_column(String(200))
    tool_pattern: Mapped[str] = mapped_column(String(200))
    effect: Mapped[str] = mapped_column(String(20), default="approval")  # allow|deny|approval
    condition: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    priority: Mapped[int] = mapped_column(Integer, default=0)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Approval(Base):
    __tablename__ = "approvals"
    __table_args__ = (Index("ix_appr_org_status", "org_id", "status"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    kind: Mapped[str] = mapped_column(String(30))  # nhi_revocation|tool_call
    summary: Mapped[str] = mapped_column(String(400), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending|approved|rejected
    requested_by: Mapped[str] = mapped_column(String(200), default="")
    decided_by: Mapped[str] = mapped_column(String(200), default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    seq: Mapped[int] = mapped_column(Integer, primary_key=False, autoincrement=True,
                                     unique=True, index=True)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    actor: Mapped[str] = mapped_column(String(200), default="")
    action: Mapped[str] = mapped_column(String(120))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), default="")
    curr_hash: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Invoice(Base):
    __tablename__ = "invoices"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    number: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    plan: Mapped[str] = mapped_column(String(40))
    subtotal_paise: Mapped[int] = mapped_column(Integer)
    gst_paise: Mapped[int] = mapped_column(Integer)
    cgst_paise: Mapped[int] = mapped_column(Integer, default=0)
    sgst_paise: Mapped[int] = mapped_column(Integer, default=0)
    igst_paise: Mapped[int] = mapped_column(Integer, default=0)
    total_paise: Mapped[int] = mapped_column(Integer)
    currency: Mapped[str] = mapped_column(String(3), default="INR")
    status: Mapped[str] = mapped_column(String(20), default="paid")
    gstin: Mapped[str] = mapped_column(String(20), default="")
    place_of_supply: Mapped[str] = mapped_column(String(4), default="")
    payment_ref: Mapped[str] = mapped_column(String(160), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class PaymentOrder(Base):
    __tablename__ = "payment_orders"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    provider: Mapped[str] = mapped_column(String(20))  # razorpay|stripe
    plan: Mapped[str] = mapped_column(String(40))
    amount_paise: Mapped[int] = mapped_column(Integer)  # GST-inclusive total
    provider_order_id: Mapped[str] = mapped_column(String(160), index=True, default="")
    status: Mapped[str] = mapped_column(String(20), default="created")  # created|paid|failed
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class WebhookEvent(Base):
    __tablename__ = "webhook_events"
    __table_args__ = (UniqueConstraint("source", "event_id"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    source: Mapped[str] = mapped_column(String(40), index=True)
    event_id: Mapped[str] = mapped_column(String(200), index=True)
    org_id: Mapped[str] = mapped_column(String(36), default="")
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class AlertWebhookAttempt(Base):
    """One alert-webhook delivery attempt (BLOCK/QUARANTINE inspection).
    Recorded for every attempt when an alert webhook is configured -
    including SSRF-guard blocks and delivery failures - so operators can
    audit alerting without the payload itself being stored."""
    __tablename__ = "alert_webhook_attempts"
    __table_args__ = (Index("ix_alert_attempt_org_created", "org_id", "created_at"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    inspection_id: Mapped[str] = mapped_column(String(36), default="", index=True)
    event: Mapped[str] = mapped_column(String(60), default="guard.inspection")
    action: Mapped[str] = mapped_column(String(20), default="")  # BLOCK|QUARANTINE
    # delivered|http_error|delivery_failed|blocked_ssrf_guard|disabled
    status: Mapped[str] = mapped_column(String(40), default="")
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detail: Mapped[str] = mapped_column(String(400), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class NhiRiskSnapshot(Base):
    """Daily NHI risk-trend snapshot: one row per org per UTC date.
    Recorded on NHI mutation and on overview (upserted, so at most one row
    per day); seed history rows carry source='seed_history' and are sample
    data derived from the seeded inventory, not measured history."""
    __tablename__ = "nhi_risk_snapshots"
    __table_args__ = (UniqueConstraint("org_id", "snapshot_date"),
                      Index("ix_nhi_snap_org_date", "org_id", "snapshot_date"))
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    org_id: Mapped[str] = mapped_column(String(36), index=True)
    snapshot_date: Mapped[date] = mapped_column(Date, index=True)
    avg_risk: Mapped[float] = mapped_column(Float, default=0.0)
    max_risk: Mapped[int] = mapped_column(Integer, default=0)
    total_nhis: Mapped[int] = mapped_column(Integer, default=0)
    # {"critical": n, "high": n, "medium": n, "low": n} by risk_score band
    severity_counts: Mapped[dict] = mapped_column(JSON, default=dict)
    # {"ok": n, "due_soon": n, "overdue": n, "never_rotated": n}
    rotation_counts: Mapped[dict] = mapped_column(JSON, default=dict)
    source: Mapped[str] = mapped_column(String(40), default="overview")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
