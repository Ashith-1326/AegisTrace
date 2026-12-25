"""AegisTrace API: AI guard inspections, NHI governance, tool-call policies,
approvals, hash-chained audit, signed evidence, India-first billing.

Auth: HttpOnly Secure SameSite=Strict cookie session (access JWT with sid +
rotating hashed refresh), designed to sit behind the Next.js /api proxy so
cookies are first-party. Cookie mutations require X-Requested-With (CSRF).
Machine access: scoped at_live_ API keys on POST /v1/guard/inspect.
Tenant isolation: every query carries an org_id predicate; cross-tenant ids
return 404, never 403 (no existence oracle)."""
from __future__ import annotations
import asyncio, base64, hashlib, hmac, json, logging, math, re, secrets, time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Literal

import httpx
import jwt as pyjwt
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from . import guard, models as m, ratelimit, services
from .config import settings
from .db import SessionLocal, get_db, init_db
from .errors import ApiError
from .security import (decode_access_token, hash_password, hash_recovery_code,
                       make_access_token, new_api_key, new_recovery_codes,
                       new_refresh_token, new_totp_secret, sha256_hex, sign_bytes,
                       totp_uri, verify_dummy, verify_hmac_sha256, verify_password,
                       verify_signature, verify_totp)
from .ssrf import validate_url


class _RedactFilter(logging.Filter):
    _patterns = [re.compile(r"(at_live_[A-Za-z0-9_\-]{4,})"),
                 re.compile(r"(?i)(password|secret|token|api[_-]?key|authorization|cookie)"
                            r"(\s*[:=]\s*)\S+"),
                 re.compile(r"(?i)(bearer\s+)\S+"),
                 re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),
                 re.compile(r"rzp_(test|live)_[A-Za-z0-9]+"),
                 re.compile(r"[rs]k_(live|test)_[A-Za-z0-9]+"),
                 re.compile(r"whsec_[A-Za-z0-9]+"),
                 re.compile(r"(at_(?:access|refresh)=)[^;\s]+")]

    @classmethod
    def _redact(cls, text):
        for pat in cls._patterns:
            text = pat.sub(lambda mm: (mm.group(1) + mm.group(2) + "[redacted]")
                           if mm.lastindex and mm.lastindex >= 2 else "[redacted]", text)
        return text

    def filter(self, record):
        # Redact template + string args in place; flattening args would break
        # uvicorn's access-log formatter, which unpacks record.args.
        if isinstance(record.msg, str):
            record.msg = self._redact(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(self._redact(a) if isinstance(a, str) else a
                                for a in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: self._redact(v) if isinstance(v, str) else v
                           for k, v in record.args.items()}
        return True


logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")
for _name in ("", "uvicorn", "uvicorn.error", "uvicorn.access"):
    for _handler in logging.getLogger(_name).handlers:
        _handler.addFilter(_RedactFilter())
log = logging.getLogger("aegistrace.api")


@asynccontextmanager
async def lifespan(app):
    await init_db()
    if settings.seed_demo:
        from .seed import seed_demo
        await seed_demo()
    yield


app = FastAPI(title="AegisTrace API", version=settings.version, lifespan=lifespan,
              docs_url=None if settings.is_production else "/docs",
              redoc_url=None if settings.is_production else "/redoc",
              openapi_url=None if settings.is_production else "/openapi.json")
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins,
                   allow_credentials=True,
                   allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                   allow_headers=["Authorization", "Content-Type", "X-Api-Key",
                                  "X-Requested-With"])

MAX_BODY_BYTES = 512 * 1024
CSRF_EXEMPT = ("/api/v1/auth/login", "/api/v1/auth/register", "/api/v1/auth/refresh",
               "/api/v1/auth/logout", "/api/v1/webhooks/")


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_BODY_BYTES:
        resp = JSONResponse(status_code=413, content={
            "detail": "Request body too large", "code": "payload_too_large"})
    elif (request.method in ("POST", "PUT", "PATCH", "DELETE")
          and request.url.path.startswith("/api/v1")
          and not request.url.path.startswith(CSRF_EXEMPT)
          and request.cookies.get("at_access")
          and not request.headers.get("authorization")
          and not request.headers.get("x-requested-with")):
        resp = JSONResponse(status_code=403, content={
            "detail": "Missing X-Requested-With header (CSRF protection)",
            "code": "csrf_check_failed"})
    else:
        resp = await call_next(request)
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'none'; frame-ancestors 'none'; "
                            "base-uri 'none'; form-action 'none'")
    resp.headers.setdefault("Strict-Transport-Security",
                            "max-age=31536000; includeSubDomains")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Cache-Control", "no-store")
    return resp


@app.exception_handler(ApiError)
async def api_error_handler(_: Request, exc: ApiError):
    body = {"detail": exc.detail}
    if exc.code:
        body["code"] = exc.code
    return JSONResponse(status_code=exc.status_code, content=body)


@app.exception_handler(HTTPException)
async def http_handler(_: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code,
                        content={"detail": str(exc.detail), "code": "http_error"})


@app.exception_handler(IntegrityError)
async def integrity_handler(_: Request, exc: IntegrityError):
    return JSONResponse(status_code=409, content={
        "detail": "Conflicting or duplicate resource", "code": "conflict"})


@app.exception_handler(RequestValidationError)
async def validation_handler(_: Request, exc: RequestValidationError):
    first = exc.errors()[0] if exc.errors() else {}
    loc = ".".join(str(x) for x in first.get("loc", []) if x != "body")
    return JSONResponse(status_code=422, content={
        "detail": f"{loc}: {first.get('msg', 'validation error')}".strip(": "),
        "code": "validation_error"})


@app.exception_handler(Exception)
async def unhandled_handler(request: Request, exc: Exception):
    log.exception("unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={
        "detail": "Internal server error", "code": "internal_error"})


async def _healthz():
    return {"status": "ok", "version": settings.version}


async def _readyz():
    db_status, redis_status = "ok", "memory"
    try:
        async def _ping_db():
            async with SessionLocal() as session:
                await session.execute(text("SELECT 1"))
        await asyncio.wait_for(_ping_db(), timeout=2)
    except Exception:
        db_status = "error"
    if not settings.redis_url.startswith("memory://"):
        try:
            import redis.asyncio as aioredis
            client = aioredis.from_url(settings.redis_url, socket_connect_timeout=2,
                                       socket_timeout=2)
            try:
                await asyncio.wait_for(client.ping(), timeout=2)
            finally:
                await client.aclose()
            redis_status = "ok"
        except Exception:
            redis_status = "error"
    status = "ok" if db_status == "ok" and redis_status in ("ok", "memory") else "degraded"
    return JSONResponse(status_code=200 if status == "ok" else 503,
                        content={"status": status, "db": db_status, "redis": redis_status})


app.add_api_route("/healthz", _healthz, methods=["GET"], tags=["health"])
app.add_api_route("/readyz", _readyz, methods=["GET"], tags=["health"])
app.add_api_route("/api/v1/healthz", _healthz, methods=["GET"], tags=["health"])
app.add_api_route("/api/v1/readyz", _readyz, methods=["GET"], tags=["health"])


# --------------------------------------------------------------- principal ---
class Principal:
    def __init__(self, user, org, role):
        self.user, self.org, self.role = user, org, role

    @property
    def actor(self):
        return self.user.email

    def require(self, min_role: str):
        if m.ROLE_RANK.get(self.role, -1) < m.ROLE_RANK[min_role]:
            raise HTTPException(
                403, f"Requires role {min_role} or above (you are {self.role})")


async def _bind_rls(db: AsyncSession, org_id: str):
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        await db.execute(text("SELECT set_config('app.org_id', :org, true)"),
                         {"org": org_id})


async def principal(request: Request, db: AsyncSession = Depends(get_db)) -> Principal:
    auth = request.headers.get("authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else \
        request.cookies.get("at_access", "")
    if not token:
        raise HTTPException(401, "Not authenticated")
    try:
        claims = decode_access_token(token)
    except pyjwt.PyJWTError:
        raise HTTPException(401, "Invalid or expired access token")
    session = await db.get(m.SessionRow, claims.get("sid", ""))
    if session is None or session.revoked:
        raise HTTPException(401, "Session revoked")
    expires = session.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc) or session.user_id != claims.get("sub") \
            or session.org_id != claims.get("org"):
        raise HTTPException(401, "Session revoked")
    user = await db.get(m.User, claims["sub"])
    org = await db.get(m.Org, claims["org"])
    if not user or not org:
        raise HTTPException(401, "Session principal no longer exists")
    membership = (await db.execute(select(m.Membership).where(
        m.Membership.org_id == org.id,
        m.Membership.user_id == user.id))).scalar_one_or_none()
    if not membership:
        raise HTTPException(403, "Not a member of this organisation")
    await _bind_rls(db, org.id)
    return Principal(user, org, membership.role)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


def user_json(u):
    return {"id": u.id, "email": u.email, "name": u.name,
            "totp_enabled": bool(u.totp_enabled)}


def org_json(o):
    return {"id": o.id, "name": o.name, "slug": o.slug, "plan": o.plan,
            "gstin": o.gstin, "state_code": o.state_code, "webhook_url": o.webhook_url,
            "alert_webhook_configured": bool(o.alert_webhook_url)}


def iso(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


async def issue_session(db, response: Response, user, org, role):
    refresh = new_refresh_token()
    session = m.SessionRow(
        user_id=user.id, org_id=org.id, refresh_hash=sha256_hex(refresh),
        expires_at=datetime.now(timezone.utc) + timedelta(days=settings.refresh_ttl_days))
    db.add(session)
    await db.flush()
    access = make_access_token(user.id, org.id, role, session.id)
    await db.commit()
    kw = dict(httponly=True, samesite="strict", secure=settings.cookie_secure, path="/")
    response.set_cookie("at_access", access, max_age=settings.access_ttl_min * 60, **kw)
    response.set_cookie("at_refresh", refresh,
                        max_age=settings.refresh_ttl_days * 86400, **kw)
    return access


def slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base}-{secrets.token_hex(3)}"


async def get_guard_policy(db, org_id: str) -> m.GuardPolicy:
    policy = (await db.execute(select(m.GuardPolicy).where(
        m.GuardPolicy.org_id == org_id))).scalar_one_or_none()
    if policy is None:
        policy = m.GuardPolicy(org_id=org_id)
        db.add(policy)
        await db.commit()
        await db.refresh(policy)
    return policy


def policy_json(policy: m.GuardPolicy) -> dict:
    return {"block_threshold": policy.block_threshold,
            "quarantine_threshold": policy.quarantine_threshold,
            "redact_pii": policy.redact_pii, "block_secrets": policy.block_secrets,
            "strip_homoglyphs": policy.strip_homoglyphs,
            "quarantine_jailbreak": policy.quarantine_jailbreak}


# -------------------------------------------------------------------- auth ---
class RegisterIn(Strict):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=8, max_length=256)
    name: str = Field(default="", max_length=200)
    org_name: str = Field(default="", max_length=200)


class LoginIn(Strict):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=256)
    totp_code: str | None = Field(default=None, max_length=16)


@app.post("/api/v1/auth/register", status_code=201)
async def register(body: RegisterIn, response: Response,
                   db: AsyncSession = Depends(get_db)):
    email = body.email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise HTTPException(422, "Invalid email address")
    if (await db.execute(select(m.User).where(m.User.email == email))).scalar_one_or_none():
        raise HTTPException(409, "Email already registered")
    org = m.Org(name=body.org_name or f"{body.name or email.split('@')[0]}'s Workspace",
                slug=slugify(body.org_name or email.split("@")[0]))
    user = m.User(email=email, name=body.name, password_hash=hash_password(body.password))
    db.add_all([org, user])
    await db.flush()
    db.add(m.Membership(org_id=org.id, user_id=user.id, role="owner"))
    db.add(m.GuardPolicy(org_id=org.id))
    await services.audit(db, org.id, email, "auth.register", {})
    await db.commit()
    await issue_session(db, response, user, org, "owner")
    return {"user": user_json(user), "org": org_json(org), "role": "owner",
            "mfa_required": False}


@app.post("/api/v1/auth/login")
async def login(body: LoginIn, response: Response, db: AsyncSession = Depends(get_db)):
    email = body.email.strip().lower()
    user = (await db.execute(select(m.User).where(m.User.email == email))).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if user and user.locked_until:
        locked = user.locked_until
        if locked.tzinfo is None:
            locked = locked.replace(tzinfo=timezone.utc)
        if locked > now:
            raise HTTPException(429, "Account temporarily locked after failed attempts; "
                                     "try again later")
    if not user:
        verify_dummy(body.password)  # timing parity with known-email path
        raise HTTPException(401, "Invalid email or password")
    if not verify_password(body.password, user.password_hash):
        user.failed_logins += 1
        if user.failed_logins >= 5:  # exponential backoff: 1, 2, 4 ... minutes
            user.locked_until = now + timedelta(
                minutes=min(60, 2 ** (user.failed_logins - 5)))
        await db.commit()
        raise HTTPException(401, "Invalid email or password")
    membership = (await db.execute(select(m.Membership).where(
        m.Membership.user_id == user.id))).scalars().first()
    if not membership:
        raise HTTPException(403, "User has no organisation membership")
    org = await db.get(m.Org, membership.org_id)
    if user.totp_enabled:
        if not body.totp_code:
            return {"user": user_json(user), "org": org_json(org),
                    "role": membership.role, "mfa_required": True}
        code_ok = verify_totp(user.totp_secret, body.totp_code)
        if not code_ok:  # recovery code fallback, single-use
            hashed = hash_recovery_code(body.totp_code)
            if hashed in (user.recovery_code_hashes or []):
                user.recovery_code_hashes = [h for h in user.recovery_code_hashes
                                             if h != hashed]
                code_ok = True
        if not code_ok:
            raise HTTPException(401, "Invalid TOTP code")
    user.failed_logins = 0
    user.locked_until = None
    await services.audit(db, org.id, email, "auth.login", {})
    await db.commit()
    await issue_session(db, response, user, org, membership.role)
    return {"user": user_json(user), "org": org_json(org), "role": membership.role,
            "mfa_required": False}


@app.post("/api/v1/auth/logout")
async def logout(request: Request, response: Response,
                 db: AsyncSession = Depends(get_db)):
    token = request.cookies.get("at_refresh", "")
    if token:
        row = (await db.execute(select(m.SessionRow).where(
            m.SessionRow.refresh_hash == sha256_hex(token)))).scalar_one_or_none()
        if row:
            row.revoked = True
            await db.commit()
    response.delete_cookie("at_access", path="/")
    response.delete_cookie("at_refresh", path="/")
    return {"ok": True}


@app.post("/api/v1/auth/refresh")
async def refresh(request: Request, response: Response,
                  db: AsyncSession = Depends(get_db)):
    token = request.cookies.get("at_refresh", "")
    row = (await db.execute(select(m.SessionRow).where(
        m.SessionRow.refresh_hash == sha256_hex(token),
        m.SessionRow.revoked.is_(False)))).scalar_one_or_none() if token else None
    if not row:
        raise HTTPException(401, "Invalid or expired refresh session")
    expires = row.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc):
        raise HTTPException(401, "Invalid or expired refresh session")
    row.revoked = True  # rotation: refresh tokens are single-use
    user = await db.get(m.User, row.user_id)
    org = await db.get(m.Org, row.org_id)
    membership = (await db.execute(select(m.Membership).where(
        m.Membership.org_id == org.id,
        m.Membership.user_id == user.id))).scalar_one_or_none()
    if not membership:
        raise HTTPException(403, "Not a member of this organisation")
    await db.commit()
    await issue_session(db, response, user, org, membership.role)
    return {"user": user_json(user), "org": org_json(org), "role": membership.role,
            "mfa_required": False}


@app.get("/api/v1/auth/me")
async def me(p: Principal = Depends(principal)):
    return {"user": user_json(p.user), "org": org_json(p.org), "role": p.role}


@app.post("/api/v1/auth/mfa/enroll")
async def mfa_enroll(p: Principal = Depends(principal),
                     db: AsyncSession = Depends(get_db)):
    user = await db.get(m.User, p.user.id)
    user.totp_secret = new_totp_secret()
    user.totp_enabled = False  # until verified via /auth/mfa/verify
    codes = new_recovery_codes()
    user.recovery_code_hashes = [hash_recovery_code(c) for c in codes]
    await services.audit(db, p.org.id, p.actor, "auth.mfa.enroll", {})
    await db.commit()
    return {"secret": user.totp_secret, "otpauth_url": totp_uri(user.totp_secret, user.email),
            "otpauth_uri": totp_uri(user.totp_secret, user.email),
            "recovery_codes": codes}


class MfaCodeIn(Strict):
    code: str = Field(min_length=4, max_length=32)


@app.post("/api/v1/auth/mfa/verify")
async def mfa_verify(body: MfaCodeIn, p: Principal = Depends(principal),
                     db: AsyncSession = Depends(get_db)):
    user = await db.get(m.User, p.user.id)
    if not user.totp_secret or not verify_totp(user.totp_secret, body.code):
        raise HTTPException(401, "Invalid TOTP code")
    user.totp_enabled = True
    await services.audit(db, p.org.id, p.actor, "auth.mfa.enable", {})
    await db.commit()
    return {"ok": True, "totp_enabled": True}


class MfaDisableIn(Strict):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=4, max_length=32)


@app.post("/api/v1/auth/mfa/disable")
async def mfa_disable(body: MfaDisableIn, p: Principal = Depends(principal),
                      db: AsyncSession = Depends(get_db)):
    user = await db.get(m.User, p.user.id)
    if not verify_password(body.password, user.password_hash):
        raise HTTPException(401, "Invalid password")
    if user.totp_enabled and not verify_totp(user.totp_secret, body.code):
        raise HTTPException(401, "Invalid TOTP code")
    user.totp_enabled = False
    user.totp_secret = ""
    user.recovery_code_hashes = []
    await services.audit(db, p.org.id, p.actor, "auth.mfa.disable", {})
    await db.commit()
    return {"ok": True, "totp_enabled": False}


# ------------------------------------------------------------------- guard ---
class InspectIn(Strict):
    input: str = Field(min_length=1, max_length=20000)
    # "input" (default) scans a user prompt, "output" scans an LLM response
    # for secret/PII/system-prompt leaks, "tool" scans a tool-call payload.
    # "prompt" is a legacy alias for "input", normalised before storage.
    direction: Literal["input", "prompt", "output", "tool"] = "input"
    source: str = Field(default="", max_length=200)
    metadata: dict = Field(default_factory=dict)


def inspection_json(row: m.Inspection) -> dict:
    return {"id": row.id, "action": row.action, "score": row.score,
            "redacted_input": row.redacted_input, "findings": row.findings or [],
            "trace": row.trace or [], "latency_ms": row.latency_ms,
            "direction": row.direction, "source": row.source,
            "simulation": bool(row.simulation), "created_at": iso(row.created_at)}


async def run_inspection(db, org_id: str, body: InspectIn, simulation: bool,
                         api_key_id: str | None = None) -> m.Inspection:
    policy = await get_guard_policy(db, org_id)
    direction = guard.normalise_direction(body.direction)
    result = guard.inspect(body.input, policy_json(policy), direction=direction)
    row = m.Inspection(org_id=org_id, action=result["action"], score=result["score"],
                       redacted_input=result["redacted_input"],
                       input_hash=result["input_hash"], findings=result["findings"],
                       trace=result["trace"], latency_ms=result["latency_ms"],
                       direction=direction, source=body.source,
                       simulation=simulation, api_key_id=api_key_id)
    db.add(row)
    await db.commit()
    await db.refresh(row)
    # Alert webhook on BLOCK/QUARANTINE for real (non-simulation) traffic.
    # Best-effort: delivery failures are recorded, never raised.
    if not simulation and row.action in ("BLOCK", "QUARANTINE"):
        org = await db.get(m.Org, org_id)
        if org is not None and org.alert_webhook_url:
            try:
                await services.deliver_alert_webhook(db, org, row)
                await db.commit()
            except Exception:
                await db.rollback()
                log.warning("alert webhook recording failed", exc_info=True)
    return row


@app.post("/v1/guard/inspect")
async def guard_inspect(body: InspectIn, request: Request,
                        db: AsyncSession = Depends(get_db)):
    """Machine endpoint: scoped at_live_ API key (Bearer or X-Api-Key).
    Counted in usage. Session cookies are deliberately not accepted here."""
    auth = request.headers.get("authorization", "")
    presented = request.headers.get("x-api-key", "") or (
        auth[7:].strip() if auth.lower().startswith("bearer ") else "")
    if not presented.startswith("at_live_"):
        raise HTTPException(401, "API key required (Bearer at_live_... or X-Api-Key)")
    row = (await db.execute(select(m.ApiKey).where(
        m.ApiKey.key_hash == sha256_hex(presented)))).scalar_one_or_none()
    if row is None or row.revoked:
        raise HTTPException(401, "Invalid or revoked API key")
    if "guard:inspect" not in (row.scopes or []):
        raise HTTPException(403, "API key lacks guard:inspect scope")
    org = await db.get(m.Org, row.org_id)
    if org is None:
        raise HTTPException(401, "Invalid API key")
    await _bind_rls(db, org.id)
    # Per-key sliding-window rate limit (in-memory, single-instance).
    limit = row.rate_limit_per_minute or settings.api_key_rate_limit_per_minute
    allowed, retry_after, remaining = ratelimit.check(row.id, limit)
    if not allowed:
        return JSONResponse(
            status_code=429,
            content={"detail": f"Rate limit exceeded ({limit} requests/minute "
                               f"for this API key)",
                     "code": "rate_limit_exceeded",
                     "retry_after_seconds": retry_after},
            headers={"Retry-After": str(retry_after),
                     "X-RateLimit-Limit": str(limit),
                     "X-RateLimit-Remaining": "0"})
    # Monthly quota: per-key quota counted on this key's inspections, else
    # the org plan's inspected_requests limit counted org-wide. Simulations
    # never count. Exceeded quota is 402 (upgrade / wait for next month).
    if row.monthly_quota is not None:
        quota = row.monthly_quota
        used = (await db.execute(select(func.count(m.Inspection.id)).where(
            m.Inspection.api_key_id == row.id,
            m.Inspection.simulation.is_(False),
            m.Inspection.created_at >= services.month_start()))).scalar() or 0
        quota_scope = "API key"
    else:
        quota = services.PLAN_BY_ID.get(
            org.plan, services.PLAN_BY_ID["starter"])["limits"]["inspected_requests"]
        used = (await db.execute(select(func.count(m.Inspection.id)).where(
            m.Inspection.org_id == org.id,
            m.Inspection.simulation.is_(False),
            m.Inspection.created_at >= services.month_start()))).scalar() or 0
        quota_scope = "plan"
    if used >= quota:
        return JSONResponse(
            status_code=402,
            content={"detail": f"Monthly inspected-request quota exceeded "
                               f"({used}/{quota}, {quota_scope} quota); upgrade "
                               f"the plan or wait for the next month",
                     "code": "quota_exceeded", "used": used, "quota": quota})
    row.last_used_at = datetime.now(timezone.utc)
    await db.commit()
    inspection = await run_inspection(db, org.id, body, simulation=False,
                                      api_key_id=row.id)
    return JSONResponse(
        content=inspection_json(inspection),
        headers={"X-RateLimit-Limit": str(limit),
                 "X-RateLimit-Remaining": str(remaining)})


@app.post("/api/v1/guard/simulate")
async def guard_simulate(body: InspectIn, p: Principal = Depends(principal),
                         db: AsyncSession = Depends(get_db)):
    p.require("security_engineer")
    inspection = await run_inspection(db, p.org.id, body, simulation=True)
    return inspection_json(inspection)


@app.get("/api/v1/guard/policy")
async def get_policy(p: Principal = Depends(principal),
                     db: AsyncSession = Depends(get_db)):
    return policy_json(await get_guard_policy(db, p.org.id))


class PolicyIn(Strict):
    block_threshold: int = Field(ge=1, le=100)
    quarantine_threshold: int = Field(ge=1, le=100)
    redact_pii: bool
    block_secrets: bool
    strip_homoglyphs: bool
    quarantine_jailbreak: bool


@app.put("/api/v1/guard/policy")
async def put_policy(body: PolicyIn, p: Principal = Depends(principal),
                     db: AsyncSession = Depends(get_db)):
    p.require("secops_lead")
    if body.quarantine_threshold > body.block_threshold:
        raise HTTPException(422, "quarantine_threshold must be <= block_threshold")
    policy = await get_guard_policy(db, p.org.id)
    for field, value in body.model_dump().items():
        setattr(policy, field, value)
    await services.audit(db, p.org.id, p.actor, "guard.policy.update", body.model_dump())
    await db.commit()
    return policy_json(policy)


@app.get("/api/v1/inspections")
async def list_inspections(limit: int = 50, action: str | None = None,
                           p: Principal = Depends(principal),
                           db: AsyncSession = Depends(get_db)):
    q = select(m.Inspection).where(m.Inspection.org_id == p.org.id)
    if action:
        if action not in ("ALLOW", "REDACT", "QUARANTINE", "BLOCK"):
            raise HTTPException(422, "action must be ALLOW|REDACT|QUARANTINE|BLOCK")
        q = q.where(m.Inspection.action == action)
    rows = (await db.execute(q.order_by(m.Inspection.created_at.desc(),
                                        m.Inspection.id.desc())
                             .limit(max(1, min(limit, 200))))).scalars().all()
    return {"items": [inspection_json(r) for r in rows]}


@app.get("/api/v1/inspections/{inspection_id}")
async def get_inspection(inspection_id: str, p: Principal = Depends(principal),
                         db: AsyncSession = Depends(get_db)):
    row = (await db.execute(select(m.Inspection).where(
        m.Inspection.id == inspection_id,
        m.Inspection.org_id == p.org.id))).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "Inspection not found")
    return inspection_json(row)



# ----------------------------------------------------------- alert webhook ---
def _mask_webhook_url(url: str) -> str:
    """Masked form for API responses: scheme + host only, path/query hidden
    (webhook URLs often carry a secret token in the path)."""
    if not url:
        return ""
    from urllib.parse import urlparse
    parsed = urlparse(url)
    if not parsed.hostname:
        return "***"
    return f"{parsed.scheme}://{parsed.hostname}/***"


def alert_webhook_json(org: m.Org) -> dict:
    return {"configured": bool(org.alert_webhook_url),
            "url_masked": _mask_webhook_url(org.alert_webhook_url),
            "secret_set": bool(org.alert_webhook_secret),
            "events": ["guard.inspection"],
            "actions": ["BLOCK", "QUARANTINE"],
            "signature_header": "X-AegisTrace-Signature",
            "signature_scheme": "sha256=HMAC_SHA256(secret, timestamp + '.' + body)"}


@app.get("/api/v1/alert-webhook")
async def get_alert_webhook(p: Principal = Depends(principal)):
    return alert_webhook_json(p.org)


class AlertWebhookIn(Strict):
    url: str = Field(default="", max_length=500)
    # Optional: omit to keep the existing secret, or to have one generated
    # (returned once as secret_once). Empty url clears url + secret.
    secret: str | None = Field(default=None, min_length=16, max_length=256)


@app.put("/api/v1/alert-webhook")
async def put_alert_webhook(body: AlertWebhookIn,
                            p: Principal = Depends(principal),
                            db: AsyncSession = Depends(get_db)):
    p.require("secops_lead")
    org = await db.get(m.Org, p.org.id)
    secret_once = None
    if not body.url.strip():
        org.alert_webhook_url = ""
        org.alert_webhook_secret = ""
    else:
        validate_url(body.url.strip(), resolve=False)  # SSRF guard, re-checked on send
        org.alert_webhook_url = body.url.strip()
        if body.secret:
            org.alert_webhook_secret = body.secret
        elif not org.alert_webhook_secret:
            org.alert_webhook_secret = "whsec_" + secrets.token_urlsafe(32)
            secret_once = org.alert_webhook_secret
    await services.audit(db, p.org.id, p.actor, "alert_webhook.update",
                         {"configured": bool(org.alert_webhook_url)})
    await db.commit()
    await db.refresh(org)
    out = alert_webhook_json(org)
    if secret_once:
        out["secret_once"] = secret_once
    return out


@app.delete("/api/v1/alert-webhook")
async def delete_alert_webhook(p: Principal = Depends(principal),
                               db: AsyncSession = Depends(get_db)):
    p.require("secops_lead")
    org = await db.get(m.Org, p.org.id)
    org.alert_webhook_url = ""
    org.alert_webhook_secret = ""
    await services.audit(db, p.org.id, p.actor, "alert_webhook.delete", {})
    await db.commit()
    return alert_webhook_json(org)


@app.get("/api/v1/alert-webhook/attempts")
async def list_alert_webhook_attempts(limit: int = 50,
                                      p: Principal = Depends(principal),
                                      db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(m.AlertWebhookAttempt).where(
        m.AlertWebhookAttempt.org_id == p.org.id)
        .order_by(m.AlertWebhookAttempt.created_at.desc(),
                  m.AlertWebhookAttempt.id.desc())
        .limit(max(1, min(limit, 200))))).scalars().all()
    return {"items": [{"id": r.id, "inspection_id": r.inspection_id,
                       "event": r.event, "action": r.action, "status": r.status,
                       "http_status": r.http_status, "detail": r.detail,
                       "created_at": iso(r.created_at)} for r in rows]}


# ---------------------------------------------------------------- api keys ---
ALLOWED_SCOPES = {"guard:inspect", "inspections:read", "nhis:read"}


def api_key_json(row: m.ApiKey) -> dict:
    return {"id": row.id, "name": row.name, "prefix": row.prefix,
            "scopes": row.scopes or [], "created_at": iso(row.created_at),
            "last_used_at": iso(row.last_used_at), "revoked": bool(row.revoked),
            "rate_limit_per_minute": (row.rate_limit_per_minute
                                      or settings.api_key_rate_limit_per_minute),
            "monthly_quota": row.monthly_quota}


@app.get("/api/v1/api-keys")
async def list_api_keys(p: Principal = Depends(principal),
                        db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(m.ApiKey).where(m.ApiKey.org_id == p.org.id)
                             .order_by(m.ApiKey.created_at.desc()))).scalars().all()
    return {"items": [api_key_json(r) for r in rows]}


class ApiKeyIn(Strict):
    name: str = Field(min_length=1, max_length=200)
    scopes: list[str] = Field(default_factory=lambda: ["guard:inspect"], max_length=10)
    # Optional per-key limits; null = deployment default rate limit /
    # org plan monthly quota.
    rate_limit_per_minute: int | None = Field(default=None, ge=1, le=100000)
    monthly_quota: int | None = Field(default=None, ge=1, le=100000000)


@app.post("/api/v1/api-keys", status_code=201)
async def create_api_key(body: ApiKeyIn, p: Principal = Depends(principal),
                         db: AsyncSession = Depends(get_db)):
    p.require("security_engineer")
    scopes = sorted(set(body.scopes))
    unknown = [s for s in scopes if s not in ALLOWED_SCOPES]
    if unknown:
        raise HTTPException(422, f"Unknown scope(s): {', '.join(unknown)}")
    plain, prefix, key_hash = new_api_key()
    row = m.ApiKey(org_id=p.org.id, name=body.name, prefix=prefix,
                   key_hash=key_hash, scopes=scopes,
                   rate_limit_per_minute=body.rate_limit_per_minute,
                   monthly_quota=body.monthly_quota)
    db.add(row)
    await services.audit(db, p.org.id, p.actor, "api_key.create",
                         {"name": body.name, "prefix": prefix, "scopes": scopes})
    await db.commit()
    await db.refresh(row)
    return {**api_key_json(row), "secret_once": plain}


@app.delete("/api/v1/api-keys/{key_id}")
async def revoke_api_key(key_id: str, p: Principal = Depends(principal),
                         db: AsyncSession = Depends(get_db)):
    p.require("security_engineer")
    row = (await db.execute(select(m.ApiKey).where(
        m.ApiKey.id == key_id, m.ApiKey.org_id == p.org.id))).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "API key not found")
    row.revoked = True
    ratelimit.reset(row.id)
    await services.audit(db, p.org.id, p.actor, "api_key.revoke", {"prefix": row.prefix})
    await db.commit()
    return {"ok": True, "revoked": True}


# -------------------------------------------------------------------- NHIs ---
class NhiIn(Strict):
    name: str = Field(min_length=1, max_length=200)
    kind: Literal["api_key", "service_account", "oauth_token", "ci_secret"] = "api_key"
    provider: str = Field(default="", max_length=120)
    environment: str = Field(default="prod", max_length=60)
    privilege_level: Literal["low", "standard", "admin", "owner"] = "standard"
    owner: str = Field(default="", max_length=200)
    scopes: list[str] = Field(default_factory=list, max_length=50)
    last_rotated_at: datetime | None = None
    rotation_interval_days: int = Field(default=90, ge=1, le=3650)
    last_used_at: datetime | None = None
    expires_at: datetime | None = None
    exposed: bool = False


class NhiPatchIn(Strict):
    name: str | None = Field(default=None, max_length=200)
    kind: Literal["api_key", "service_account", "oauth_token", "ci_secret"] | None = None
    provider: str | None = Field(default=None, max_length=120)
    environment: str | None = Field(default=None, max_length=60)
    privilege_level: Literal["low", "standard", "admin", "owner"] | None = None
    owner: str | None = Field(default=None, max_length=200)
    scopes: list[str] | None = None
    last_rotated_at: datetime | None = None
    rotation_interval_days: int | None = Field(default=None, ge=1, le=3650)
    last_used_at: datetime | None = None
    expires_at: datetime | None = None
    exposed: bool | None = None


def nhi_json(row: m.Nhi) -> dict:
    return {"id": row.id, "name": row.name, "kind": row.kind, "provider": row.provider,
            "environment": row.environment, "privilege_level": row.privilege_level,
            "owner": row.owner, "scopes": row.scopes or [],
            "last_rotated_at": iso(row.last_rotated_at),
            "last_used_at": iso(row.last_used_at), "expires_at": iso(row.expires_at),
            "exposed": bool(row.exposed), "created_at": iso(row.created_at),
            **services.nhi_assessment(row)}


async def _get_nhi(db, org_id: str, nhi_id: str) -> m.Nhi:
    row = (await db.execute(select(m.Nhi).where(
        m.Nhi.id == nhi_id, m.Nhi.org_id == org_id))).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "NHI not found")
    return row


@app.get("/api/v1/nhis")
async def list_nhis(p: Principal = Depends(principal),
                    db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(m.Nhi).where(m.Nhi.org_id == p.org.id)
                             .order_by(m.Nhi.created_at))).scalars().all()
    items = sorted((nhi_json(r) for r in rows), key=lambda x: -x["risk_score"])
    return {"items": items,
            "summary": {"total": len(rows),
                        "rotation": services.rotation_summary(list(rows))}}


@app.post("/api/v1/nhis", status_code=201)
async def create_nhi(body: NhiIn, p: Principal = Depends(principal),
                     db: AsyncSession = Depends(get_db)):
    p.require("security_engineer")
    row = m.Nhi(org_id=p.org.id, **body.model_dump())
    db.add(row)
    await services.audit(db, p.org.id, p.actor, "nhi.create", {"name": body.name})
    await db.flush()
    await services.record_nhi_snapshot(db, p.org.id, "nhi_mutation")
    await db.commit()
    await db.refresh(row)
    return nhi_json(row)


@app.get("/api/v1/nhis/graph")
async def nhi_graph(p: Principal = Depends(principal),
                    db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(m.Nhi).where(m.Nhi.org_id == p.org.id))).scalars().all()
    nodes, edges, seen = [], [], set()

    def synthetic(node_id, label, kind):
        if node_id not in seen:
            seen.add(node_id)
            nodes.append({"id": node_id, "label": label, "kind": kind, "risk_score": 0,
                          "environment": "", "privilege_level": ""})

    for row in rows:
        assessment = services.nhi_assessment(row)
        nodes.append({"id": row.id, "label": row.name, "kind": row.kind,
                      "risk_score": assessment["risk_score"],
                      "environment": row.environment,
                      "privilege_level": row.privilege_level})
        env_id = f"env:{row.environment}"
        synthetic(env_id, row.environment, "environment")
        edges.append({"source": row.id, "target": env_id, "label": "runs in"})
        if row.provider:
            provider_id = f"provider:{row.provider}"
            synthetic(provider_id, row.provider, "provider")
            edges.append({"source": row.id, "target": provider_id, "label": "issued by"})
        for scope in row.scopes or []:
            scope_id = f"scope:{scope}"
            synthetic(scope_id, scope, "scope")
            edges.append({"source": row.id, "target": scope_id, "label": "grants"})
    return {"nodes": nodes, "edges": edges}


def nhi_snapshot_json(row: m.NhiRiskSnapshot) -> dict:
    return {"date": row.snapshot_date.isoformat(), "avg_risk": row.avg_risk,
            "max_risk": row.max_risk, "total_nhis": row.total_nhis,
            "severity_counts": row.severity_counts or {},
            "rotation_counts": row.rotation_counts or {},
            "source": row.source}


@app.get("/api/v1/nhis/risk-trend")
@app.get("/api/v1/nhis/trend")
async def nhi_risk_trend(days: int = 30, p: Principal = Depends(principal),
                         db: AsyncSession = Depends(get_db)):
    days = max(1, min(days, 365))
    since = (datetime.now(timezone.utc) - timedelta(days=days - 1)).date()
    rows = (await db.execute(select(m.NhiRiskSnapshot).where(
        m.NhiRiskSnapshot.org_id == p.org.id,
        m.NhiRiskSnapshot.snapshot_date >= since)
        .order_by(m.NhiRiskSnapshot.snapshot_date))).scalars().all()
    nhis = (await db.execute(select(m.Nhi).where(
        m.Nhi.org_id == p.org.id))).scalars().all()
    return {"items": [nhi_snapshot_json(r) for r in rows],
            "rotation_summary": services.rotation_summary(list(nhis))}


@app.get("/api/v1/nhis/{nhi_id}")
async def get_nhi(nhi_id: str, p: Principal = Depends(principal),
                  db: AsyncSession = Depends(get_db)):
    return nhi_json(await _get_nhi(db, p.org.id, nhi_id))


@app.patch("/api/v1/nhis/{nhi_id}")
async def patch_nhi(nhi_id: str, body: NhiPatchIn, p: Principal = Depends(principal),
                    db: AsyncSession = Depends(get_db)):
    p.require("security_engineer")
    row = await _get_nhi(db, p.org.id, nhi_id)
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(row, field, value)
    await services.audit(db, p.org.id, p.actor, "nhi.update", {"nhi_id": nhi_id})
    await db.flush()
    await services.record_nhi_snapshot(db, p.org.id, "nhi_mutation")
    await db.commit()
    await db.refresh(row)
    return nhi_json(row)


@app.delete("/api/v1/nhis/{nhi_id}")
async def delete_nhi(nhi_id: str, p: Principal = Depends(principal),
                     db: AsyncSession = Depends(get_db)):
    p.require("security_engineer")
    row = await _get_nhi(db, p.org.id, nhi_id)
    await db.delete(row)
    await services.audit(db, p.org.id, p.actor, "nhi.delete", {"nhi_id": nhi_id})
    await db.flush()
    await services.record_nhi_snapshot(db, p.org.id, "nhi_mutation")
    await db.commit()
    return {"ok": True}


class RevokeIn(Strict):
    confirm: bool
    reason: str = Field(default="", max_length=1000)


@app.post("/api/v1/nhis/{nhi_id}/revoke")
async def revoke_nhi(nhi_id: str, body: RevokeIn, p: Principal = Depends(principal),
                     db: AsyncSession = Depends(get_db)):
    p.require("secops_lead")
    if not body.confirm:
        raise HTTPException(422, "confirm must be true to request revocation")
    row = await _get_nhi(db, p.org.id, nhi_id)
    if row.status == "revoked":
        raise HTTPException(409, "NHI is already revoked")
    row.status = "revocation_pending"
    approval = m.Approval(
        org_id=p.org.id, kind="nhi_revocation",
        summary=f"Revoke NHI '{row.name}' ({row.provider or row.kind}, {row.environment})",
        detail={"nhi_id": row.id, "nhi_name": row.name, "reason": body.reason},
        status="pending", requested_by=p.actor, reason=body.reason)
    db.add(approval)
    await services.audit(db, p.org.id, p.actor, "nhi.revoke.request",
                         {"nhi_id": nhi_id, "reason": body.reason})
    await db.commit()
    await db.refresh(approval)
    await db.refresh(row)
    return {"nhi": nhi_json(row), "approval": approval_json(approval)}


# ------------------------------------------------------------ tool policies ---
class ConditionIn(Strict):
    field: str = Field(min_length=1, max_length=100)
    operator: Literal["gt", "gte", "lt", "lte", "eq"]
    value: float | str | bool


class ToolPolicyIn(Strict):
    name: str = Field(min_length=1, max_length=200)
    tool_pattern: str = Field(min_length=1, max_length=200)
    effect: Literal["allow", "deny", "approval"]
    condition: ConditionIn | None = None
    priority: int = Field(default=0, ge=-1000, le=1000)
    enabled: bool = True
    description: str = Field(default="", max_length=1000)


class ToolPolicyPatchIn(Strict):
    name: str | None = Field(default=None, max_length=200)
    tool_pattern: str | None = Field(default=None, max_length=200)
    effect: Literal["allow", "deny", "approval"] | None = None
    condition: ConditionIn | None = None
    priority: int | None = None
    enabled: bool | None = None
    description: str | None = Field(default=None, max_length=1000)


def tool_policy_json(row: m.ToolPolicy) -> dict:
    return {"id": row.id, "name": row.name, "tool_pattern": row.tool_pattern,
            "effect": row.effect, "condition": row.condition, "priority": row.priority,
            "enabled": bool(row.enabled), "description": row.description,
            "created_at": iso(row.created_at)}


@app.get("/api/v1/tool-policies")
async def list_tool_policies(p: Principal = Depends(principal),
                             db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(m.ToolPolicy).where(
        m.ToolPolicy.org_id == p.org.id)
        .order_by(m.ToolPolicy.priority.desc()))).scalars().all()
    return {"items": [tool_policy_json(r) for r in rows]}


@app.post("/api/v1/tool-policies", status_code=201)
async def create_tool_policy(body: ToolPolicyIn, p: Principal = Depends(principal),
                             db: AsyncSession = Depends(get_db)):
    p.require("security_engineer")
    data = body.model_dump()
    if data["condition"] is not None:
        data["condition"] = body.condition.model_dump()
    row = m.ToolPolicy(org_id=p.org.id, **data)
    db.add(row)
    await services.audit(db, p.org.id, p.actor, "tool_policy.create",
                         {"name": body.name, "tool_pattern": body.tool_pattern})
    await db.commit()
    await db.refresh(row)
    return tool_policy_json(row)


async def _get_tool_policy(db, org_id: str, policy_id: str) -> m.ToolPolicy:
    row = (await db.execute(select(m.ToolPolicy).where(
        m.ToolPolicy.id == policy_id,
        m.ToolPolicy.org_id == org_id))).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "Tool policy not found")
    return row


@app.patch("/api/v1/tool-policies/{policy_id}")
async def patch_tool_policy(policy_id: str, body: ToolPolicyPatchIn,
                            p: Principal = Depends(principal),
                            db: AsyncSession = Depends(get_db)):
    p.require("security_engineer")
    row = await _get_tool_policy(db, p.org.id, policy_id)
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(row, field, value)
    await services.audit(db, p.org.id, p.actor, "tool_policy.update",
                         {"policy_id": policy_id})
    await db.commit()
    await db.refresh(row)
    return tool_policy_json(row)


@app.delete("/api/v1/tool-policies/{policy_id}")
async def delete_tool_policy(policy_id: str, p: Principal = Depends(principal),
                             db: AsyncSession = Depends(get_db)):
    p.require("security_engineer")
    row = await _get_tool_policy(db, p.org.id, policy_id)
    await db.delete(row)
    await services.audit(db, p.org.id, p.actor, "tool_policy.delete",
                         {"policy_id": policy_id})
    await db.commit()
    return {"ok": True}


class EvaluateIn(Strict):
    tool: str = Field(min_length=1, max_length=200)
    arguments: dict = Field(default_factory=dict)
    source_trust: Literal["trusted", "untrusted"] = "trusted"


@app.post("/api/v1/tool-policies/evaluate")
async def evaluate_tool_policy(body: EvaluateIn, p: Principal = Depends(principal),
                               db: AsyncSession = Depends(get_db)):
    p.require("security_engineer")
    policies = (await db.execute(select(m.ToolPolicy).where(
        m.ToolPolicy.org_id == p.org.id))).scalars().all()
    result = services.evaluate_tool(list(policies), body.tool, body.arguments,
                                    body.source_trust)
    matched = result["matched"]
    out = {"decision": result["decision"],
           "matched_rule": ({"id": matched.id, "name": matched.name,
                             "effect": matched.effect} if matched else None),
           "reason": result["reason"], "approval_id": None}
    if result["decision"] == "approval_required":
        approval = m.Approval(
            org_id=p.org.id, kind="tool_call",
            summary=f"{body.tool} requested by {p.actor}",
            detail={"tool": body.tool, "arguments": body.arguments,
                    "source_trust": body.source_trust, "reason": result["reason"],
                    "matched_rule": out["matched_rule"]},
            status="pending", requested_by=p.actor)
        db.add(approval)
        await db.flush()
        out["approval_id"] = approval.id
    await services.audit(db, p.org.id, p.actor, "tool_policy.evaluate",
                         {"tool": body.tool, "decision": result["decision"],
                          "source_trust": body.source_trust})
    await db.commit()
    return out


# ---------------------------------------------------------------- approvals ---
def approval_json(row: m.Approval) -> dict:
    return {"id": row.id, "kind": row.kind, "summary": row.summary,
            "detail": row.detail or {}, "status": row.status,
            "requested_by": row.requested_by, "decided_by": row.decided_by or None,
            "reason": row.reason, "created_at": iso(row.created_at)}


@app.get("/api/v1/approvals")
async def list_approvals(p: Principal = Depends(principal),
                         db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(m.Approval).where(m.Approval.org_id == p.org.id)
                             .order_by(m.Approval.created_at.desc()))).scalars().all()
    return {"items": [approval_json(r) for r in rows]}


class DecideIn(Strict):
    decision: Literal["approve", "reject"]
    reason: str = Field(default="", max_length=1000)


@app.post("/api/v1/approvals/{approval_id}/decide")
async def decide_approval(approval_id: str, body: DecideIn,
                          p: Principal = Depends(principal),
                          db: AsyncSession = Depends(get_db)):
    p.require("secops_lead")
    row = (await db.execute(select(m.Approval).where(
        m.Approval.id == approval_id,
        m.Approval.org_id == p.org.id))).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "Approval not found")
    if row.status != "pending":
        raise HTTPException(409, f"Approval already {row.status}")
    row.status = "approved" if body.decision == "approve" else "rejected"
    row.decided_by = p.actor
    row.decided_at = datetime.now(timezone.utc)
    if body.reason:
        row.reason = body.reason
    detail = dict(row.detail or {})
    if row.kind == "nhi_revocation" and detail.get("nhi_id"):
        nhi = (await db.execute(select(m.Nhi).where(
            m.Nhi.id == detail["nhi_id"],
            m.Nhi.org_id == p.org.id))).scalar_one_or_none()
        if nhi is not None:
            if body.decision == "approve":
                nhi.status = "revoked"
                detail["revocation_webhook"] = \
                    await services.deliver_revocation_webhook(p.org, nhi)
            else:
                nhi.status = "active"
            row.detail = detail
    await services.audit(db, p.org.id, p.actor, f"approval.{row.status}",
                         {"approval_id": row.id, "kind": row.kind})
    if row.kind == "nhi_revocation":
        await db.flush()
        await services.record_nhi_snapshot(db, p.org.id, "nhi_mutation")
    await db.commit()
    await db.refresh(row)
    return approval_json(row)


# ----------------------------------------------------------------- overview ---
async def usage_json(db, org) -> dict:
    inspected = (await db.execute(select(func.count(m.Inspection.id)).where(
        m.Inspection.org_id == org.id, m.Inspection.simulation.is_(False),
        m.Inspection.created_at >= services.month_start()))).scalar() or 0
    nhis = (await db.execute(select(func.count(m.Nhi.id)).where(
        m.Nhi.org_id == org.id, m.Nhi.status != "revoked"))).scalar() or 0
    seats = (await db.execute(select(func.count(m.Membership.id)).where(
        m.Membership.org_id == org.id))).scalar() or 0
    limits = services.PLAN_BY_ID.get(org.plan, services.PLAN_BY_ID["starter"])["limits"]
    return {"inspected_requests": inspected, "protected_nhis": nhis, "seats": seats,
            "limits": limits}


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, math.ceil(pct / 100 * len(ordered)) - 1))
    return round(ordered[index], 3)


@app.get("/api/v1/overview")
async def overview(p: Principal = Depends(principal),
                   db: AsyncSession = Depends(get_db)):
    since = services.day_ago()
    recent = (await db.execute(select(m.Inspection).where(
        m.Inspection.org_id == p.org.id)
        .order_by(m.Inspection.created_at.desc()).limit(10))).scalars().all()
    last_day = (await db.execute(select(m.Inspection).where(
        m.Inspection.org_id == p.org.id,
        m.Inspection.created_at >= since))).scalars().all()
    action_mix = {a: 0 for a in ("ALLOW", "REDACT", "QUARANTINE", "BLOCK")}
    for row in last_day:
        action_mix[row.action] = action_mix.get(row.action, 0) + 1
    nhis = (await db.execute(select(m.Nhi).where(m.Nhi.org_id == p.org.id))).scalars().all()
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    top_findings = []
    nhi_critical = 0
    for nhi in nhis:
        assessment = services.nhi_assessment(nhi)
        if assessment["risk_score"] >= 80 and nhi.status != "revoked":
            nhi_critical += 1
        for finding in assessment["findings"]:
            top_findings.append({"nhi_id": nhi.id, "nhi_name": nhi.name,
                                 "type": finding["type"],
                                 "severity": finding["severity"],
                                 "detail": finding["detail"]})
    top_findings.sort(key=lambda f: severity_rank.get(f["severity"], 9))
    pending = (await db.execute(select(func.count(m.Approval.id)).where(
        m.Approval.org_id == p.org.id,
        m.Approval.status == "pending"))).scalar() or 0
    tool_policies = (await db.execute(select(func.count(m.ToolPolicy.id)).where(
        m.ToolPolicy.org_id == p.org.id,
        m.ToolPolicy.enabled.is_(True)))).scalar() or 0
    latencies = [r.latency_ms for r in last_day]
    # Daily NHI risk snapshot (upserted: at most one row per org per day).
    await services.record_nhi_snapshot(db, p.org.id, "overview")
    await db.commit()
    trend_since = (datetime.now(timezone.utc) - timedelta(days=13)).date()
    trend = (await db.execute(select(m.NhiRiskSnapshot).where(
        m.NhiRiskSnapshot.org_id == p.org.id,
        m.NhiRiskSnapshot.snapshot_date >= trend_since)
        .order_by(m.NhiRiskSnapshot.snapshot_date))).scalars().all()
    rotation = services.rotation_summary(list(nhis))
    return {
        "org": org_json(p.org), "plan": p.org.plan,
        "counts": {"inspections_24h": len(last_day), "blocked": action_mix["BLOCK"],
                   "redacted": action_mix["REDACT"],
                   "quarantined": action_mix["QUARANTINE"],
                   "allowed": action_mix["ALLOW"], "nhis": len(nhis),
                   "nhi_critical": nhi_critical, "pending_approvals": pending,
                   "tool_policies": tool_policies,
                   "nhi_rotation_overdue": rotation["overdue"],
                   "nhi_rotation_due_soon": rotation["due_soon"],
                   "nhi_never_rotated": rotation["never_rotated"]},
        "nhi_rotation": rotation,
        "nhi_risk_trend": [nhi_snapshot_json(r) for r in trend],
        "action_mix": action_mix,
        "latency": {"p50_ms": _percentile(latencies, 50),
                    "p95_ms": _percentile(latencies, 95)},
        "recent_inspections": [inspection_json(r) for r in recent],
        "top_findings": top_findings[:5],
        "usage": await usage_json(db, p.org),
    }


# -------------------------------------------------------------------- audit ---
@app.get("/api/v1/audit")
async def list_audit(limit: int = 100, p: Principal = Depends(principal),
                     db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(m.AuditLog).where(m.AuditLog.org_id == p.org.id)
                             .order_by(m.AuditLog.seq.desc())
                             .limit(max(1, min(limit, 500))))).scalars().all()
    return {"items": [{"id": r.id, "actor": r.actor, "action": r.action,
                       "detail": r.detail or {}, "prev_hash": r.prev_hash,
                       "curr_hash": r.curr_hash, "created_at": iso(r.created_at)}
                      for r in rows]}


@app.get("/api/v1/audit/verify")
async def verify_audit(p: Principal = Depends(principal),
                       db: AsyncSession = Depends(get_db)):
    p.require("auditor")  # auditor and above; plain viewer cannot verify
    rows = (await db.execute(select(m.AuditLog).where(m.AuditLog.org_id == p.org.id)
                             .order_by(m.AuditLog.seq))).scalars().all()
    return services.verify_chain(list(rows))


# ----------------------------------------------------------------- evidence ---
_FRAMEWORK_CONTROLS = {
    "soc2": [("CC6.1", "Logical access security"),
             ("CC6.6", "Boundary protection against threats"),
             ("CC6.7", "Restriction of information movement"),
             ("CC7.2", "System operations monitoring"),
             ("CC7.3", "Evaluation of security events"),
             ("CC8.1", "Change management")],
    "iso27001": [("A.5.15", "Access control"),
                 ("A.5.17", "Authentication information"),
                 ("A.8.2", "Privileged access rights"),
                 ("A.8.3", "Information access restriction"),
                 ("A.8.13", "Information backup / evidence integrity"),
                 ("A.8.16", "Monitoring activities")],
}


class EvidenceExportIn(Strict):
    framework: Literal["soc2", "iso27001"]


@app.post("/api/v1/evidence/export")
async def evidence_export(body: EvidenceExportIn, p: Principal = Depends(principal),
                          db: AsyncSession = Depends(get_db)):
    p.require("auditor")
    inspections = (await db.execute(select(m.Inspection).where(
        m.Inspection.org_id == p.org.id))).scalars().all()
    nhis = (await db.execute(select(m.Nhi).where(m.Nhi.org_id == p.org.id))).scalars().all()
    audit_rows = (await db.execute(select(m.AuditLog).where(
        m.AuditLog.org_id == p.org.id).order_by(m.AuditLog.seq))).scalars().all()
    chain = services.verify_chain(list(audit_rows))
    policy = policy_json(await get_guard_policy(db, p.org.id))
    blocked = sum(1 for i in inspections if i.action == "BLOCK")
    critical_nhis = sum(1 for n in nhis
                        if services.nhi_assessment(n)["risk_score"] >= 80)
    evidence_lines = [
        f"RBAC roles enforced (viewer/auditor read-only); {len(nhis)} NHIs inventoried",
        f"guard pipeline active; {blocked} request(s) blocked of {len(inspections)} inspected",
        f"redact_pii={policy['redact_pii']}, block_secrets={policy['block_secrets']}; "
        "only redacted inputs stored",
        f"hash-chained audit log: {chain['count']} entries, chain valid={chain['valid']}",
        f"{critical_nhis} critical-risk NHI(s) tracked with revocation workflow",
        "tool-policy changes and approvals recorded in the audit chain",
    ]
    controls = [{"id": cid, "title": title,
                 "status": "implemented" if chain["valid"] else "attention",
                 "evidence": evidence_lines[i % len(evidence_lines)]}
                for i, (cid, title) in enumerate(_FRAMEWORK_CONTROLS[body.framework])]
    bundle = {
        "framework": body.framework,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "org": {"name": p.org.name, "slug": p.org.slug},
        "controls": controls,
        "audit_head": audit_rows[-1].curr_hash if audit_rows else "0" * 64,
        "inspection_stats": {
            "total": len(inspections),
            **{a.lower(): sum(1 for i in inspections if i.action == a)
               for a in ("ALLOW", "REDACT", "QUARANTINE", "BLOCK")}},
        "nhi_stats": {"total": len(nhis), "critical": critical_nhis,
                      "revoked": sum(1 for n in nhis if n.status == "revoked")},
    }
    canonical = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()
    signature, public_key = sign_bytes(canonical)
    await services.audit(db, p.org.id, p.actor, "evidence.export",
                         {"framework": body.framework})
    await db.commit()
    return {"bundle": bundle, "signature": signature, "public_key": public_key}


class EvidenceVerifyIn(Strict):
    bundle: dict
    signature: str = Field(min_length=1, max_length=1000)
    public_key: str = Field(min_length=1, max_length=1000)


@app.post("/api/v1/evidence/verify")
async def evidence_verify(body: EvidenceVerifyIn, p: Principal = Depends(principal)):
    canonical = json.dumps(body.bundle, sort_keys=True,
                           separators=(",", ":")).encode()
    return {"valid": verify_signature(canonical, body.signature, body.public_key)}


# ------------------------------------------------------------------ billing ---
def invoice_json(inv: m.Invoice) -> dict:
    return {"id": inv.id, "number": inv.number, "plan": inv.plan,
            "amount_inr": inv.subtotal_paise / 100, "gst_inr": inv.gst_paise / 100,
            "cgst_inr": inv.cgst_paise / 100, "sgst_inr": inv.sgst_paise / 100,
            "igst_inr": inv.igst_paise / 100, "total_inr": inv.total_paise / 100,
            "amount_paise": inv.subtotal_paise, "gst_paise": inv.gst_paise,
            "total_paise": inv.total_paise, "status": inv.status,
            "place_of_supply": inv.place_of_supply, "created_at": iso(inv.created_at)}


@app.get("/api/v1/billing")
async def billing(p: Principal = Depends(principal),
                  db: AsyncSession = Depends(get_db)):
    invoices = (await db.execute(select(m.Invoice).where(m.Invoice.org_id == p.org.id)
                                 .order_by(m.Invoice.created_at.desc()))).scalars().all()
    usage = await usage_json(db, p.org)
    return {"plan": p.org.plan, "plans": services.PLANS,
            "usage": {k: usage[k] for k in
                      ("inspected_requests", "protected_nhis", "seats")},
            "invoices": [invoice_json(i) for i in invoices],
            "razorpay_configured": settings.razorpay_configured,
            "stripe_configured": settings.stripe_configured}


class CheckoutIn(Strict):
    plan: Literal["starter", "growth", "enterprise"]
    provider: Literal["razorpay", "stripe"] = "razorpay"


@app.post("/api/v1/billing/checkout")
async def billing_checkout(body: CheckoutIn, p: Principal = Depends(principal),
                           db: AsyncSession = Depends(get_db)):
    p.require("owner")
    amount_paise = services.plan_total_paise(body.plan)
    if body.provider == "razorpay":
        if not settings.razorpay_configured:
            raise HTTPException(503, "Razorpay is not configured on this deployment "
                                     "(set RAZORPAY_KEY_ID / RAZORPAY_KEY_SECRET)")
        order = m.PaymentOrder(org_id=p.org.id, provider="razorpay", plan=body.plan,
                               amount_paise=amount_paise)
        db.add(order)
        await db.flush()
        try:
            async with httpx.AsyncClient(timeout=15, trust_env=False) as client:
                resp = await client.post(
                    "https://api.razorpay.com/v1/orders",
                    auth=(settings.razorpay_key_id, settings.razorpay_key_secret),
                    json={"amount": amount_paise, "currency": "INR",
                          "receipt": order.id,
                          "notes": {"org_id": p.org.id, "plan": body.plan}})
            resp.raise_for_status()
            provider_order_id = resp.json()["id"]
        except Exception:
            await db.rollback()
            raise HTTPException(502, "Razorpay order creation failed")
        order.provider_order_id = provider_order_id
        await services.audit(db, p.org.id, p.actor, "billing.checkout",
                             {"provider": "razorpay", "plan": body.plan})
        await db.commit()
        return {"provider": "razorpay", "order_id": provider_order_id,
                "amount_paise": amount_paise, "key_id": settings.razorpay_key_id,
                "plan": body.plan}
    # Stripe: secondary provider, fail-closed when unconfigured.
    price_id = settings.stripe_prices.get(body.plan, "")
    if not settings.stripe_secret_key or not price_id:
        raise HTTPException(503, "Stripe is not configured on this deployment "
                                 "(set STRIPE_SECRET_KEY and STRIPE_PRICE_<PLAN>)")
    order = m.PaymentOrder(org_id=p.org.id, provider="stripe", plan=body.plan,
                           amount_paise=amount_paise)
    db.add(order)
    await db.flush()
    try:
        async with httpx.AsyncClient(timeout=15, trust_env=False) as client:
            resp = await client.post(
                "https://api.stripe.com/v1/checkout/sessions",
                auth=(settings.stripe_secret_key, ""),
                data={"mode": "subscription",
                      "line_items[0][price]": price_id, "line_items[0][quantity]": "1",
                      "success_url": f"{settings.app_url}/billing?stripe=success",
                      "cancel_url": f"{settings.app_url}/billing?stripe=cancelled",
                      "client_reference_id": order.id,
                      "metadata[org_id]": p.org.id, "metadata[plan]": body.plan})
        resp.raise_for_status()
        session = resp.json()
    except Exception:
        await db.rollback()
        raise HTTPException(502, "Stripe checkout creation failed")
    order.provider_order_id = session["id"]
    await services.audit(db, p.org.id, p.actor, "billing.checkout",
                         {"provider": "stripe", "plan": body.plan})
    await db.commit()
    return {"provider": "stripe", "checkout_url": session["url"], "plan": body.plan,
            "amount_paise": amount_paise}


class VerifyPaymentIn(Strict):
    razorpay_order_id: str = Field(min_length=1, max_length=160)
    razorpay_payment_id: str = Field(min_length=1, max_length=160)
    razorpay_signature: str = Field(min_length=1, max_length=256)
    plan: Literal["starter", "growth", "enterprise"]


@app.post("/api/v1/billing/verify")
async def billing_verify(body: VerifyPaymentIn, p: Principal = Depends(principal),
                         db: AsyncSession = Depends(get_db)):
    p.require("owner")
    if not settings.razorpay_key_secret:
        raise HTTPException(503, "Razorpay is not configured on this deployment")
    expected = hmac.new(settings.razorpay_key_secret.encode(),
                        f"{body.razorpay_order_id}|{body.razorpay_payment_id}".encode(),
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, body.razorpay_signature):
        raise HTTPException(401, "Invalid Razorpay signature")
    order = (await db.execute(select(m.PaymentOrder).where(
        m.PaymentOrder.provider_order_id == body.razorpay_order_id,
        m.PaymentOrder.org_id == p.org.id,
        m.PaymentOrder.provider == "razorpay"))).scalar_one_or_none()
    if order is None:
        raise HTTPException(404, "Payment order not found for this organisation")
    # Plan binding: the order we created must be for this plan at this amount.
    if order.plan != body.plan or order.amount_paise != services.plan_total_paise(body.plan):
        raise HTTPException(422, "Order amount/plan does not match the requested plan")
    existing = (await db.execute(select(m.Invoice).where(
        m.Invoice.org_id == p.org.id,
        m.Invoice.payment_ref == body.razorpay_payment_id))).scalar_one_or_none()
    if existing is not None:  # idempotent replay
        return {"ok": True, "plan": p.org.plan, "invoice": invoice_json(existing),
                "idempotent": True}
    order.status = "paid"
    p.org.plan = body.plan
    invoice = await services.create_invoice(db, p.org, body.plan,
                                            body.razorpay_payment_id)
    await services.audit(db, p.org.id, p.actor, "billing.verify",
                         {"plan": body.plan, "invoice": invoice.number})
    await db.commit()
    await db.refresh(invoice)
    return {"ok": True, "plan": body.plan, "invoice": invoice_json(invoice)}


async def _record_webhook(db, source: str, event_id: str, payload: dict) -> bool:
    """True if newly recorded, False if this event was already processed."""
    existing = (await db.execute(select(m.WebhookEvent).where(
        m.WebhookEvent.source == source,
        m.WebhookEvent.event_id == event_id))).scalar_one_or_none()
    if existing is not None:
        return False
    db.add(m.WebhookEvent(source=source, event_id=event_id, payload=payload))
    await db.commit()
    return True


@app.post("/api/v1/webhooks/razorpay")
async def razorpay_webhook(request: Request, db: AsyncSession = Depends(get_db)):
    if not settings.razorpay_webhook_secret:
        raise HTTPException(503, "Razorpay webhook secret not configured")
    raw = await request.body()
    if not verify_hmac_sha256(settings.razorpay_webhook_secret, raw,
                              request.headers.get("x-razorpay-signature", "")):
        raise HTTPException(401, "Invalid webhook signature")
    try:
        payload = json.loads(raw or b"{}")
    except ValueError:
        raise HTTPException(422, "Invalid JSON payload")
    event_id = request.headers.get("x-razorpay-event-id") or \
        payload.get("id") or hashlib.sha256(raw).hexdigest()
    fresh = await _record_webhook(db, "razorpay", str(event_id), payload)
    return {"ok": True, "duplicate": not fresh}


@app.post("/api/v1/webhooks/stripe")
async def stripe_webhook(request: Request, db: AsyncSession = Depends(get_db)):
    if not settings.stripe_webhook_secret:
        raise HTTPException(503, "Stripe webhook secret not configured")
    raw = await request.body()
    header = request.headers.get("stripe-signature", "")
    parts = dict(kv.split("=", 1) for kv in header.split(",") if "=" in kv)
    timestamp, signature = parts.get("t", ""), parts.get("v1", "")
    if not timestamp or not signature or abs(time.time() - int(timestamp)) > 300:
        raise HTTPException(401, "Invalid or stale Stripe signature")
    expected = hmac.new(settings.stripe_webhook_secret.encode(),
                        f"{timestamp}.".encode() + raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise HTTPException(401, "Invalid webhook signature")
    try:
        payload = json.loads(raw or b"{}")
    except ValueError:
        raise HTTPException(422, "Invalid JSON payload")
    fresh = await _record_webhook(db, "stripe", str(payload.get("id") or
                                                    hashlib.sha256(raw).hexdigest()),
                                  payload)
    return {"ok": True, "duplicate": not fresh}


# -------------------------------------------------------------- members/org ---
@app.get("/api/v1/members")
async def list_members(p: Principal = Depends(principal),
                       db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(m.Membership, m.User).join(m.User, m.User.id == m.Membership.user_id)
        .where(m.Membership.org_id == p.org.id))).all()
    return {"items": [{"id": user.id, "email": user.email, "name": user.name,
                       "role": membership.role} for membership, user in rows]}


class OrgPatchIn(Strict):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    gstin: str | None = Field(default=None, max_length=20)
    state_code: str | None = Field(default=None, max_length=4)
    webhook_url: str | None = Field(default=None, max_length=500)


@app.patch("/api/v1/org")
async def patch_org(body: OrgPatchIn, p: Principal = Depends(principal),
                    db: AsyncSession = Depends(get_db)):
    p.require("owner")
    data = body.model_dump(exclude_unset=True)
    if data.get("gstin"):
        gstin = data["gstin"].strip().upper()
        if not services.GSTIN_RE.fullmatch(gstin):
            raise HTTPException(422, "Invalid GSTIN format")
        data["gstin"] = gstin
    if data.get("webhook_url"):
        validate_url(data["webhook_url"], resolve=False)  # SSRF guard, re-checked on send
    for field, value in data.items():
        setattr(p.org, field, value)
    await services.audit(db, p.org.id, p.actor, "org.update",
                         {"fields": sorted(data.keys())})
    await db.commit()
    await db.refresh(p.org)
    return org_json(p.org)
