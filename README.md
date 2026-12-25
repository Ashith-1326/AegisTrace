# AegisTrace

AI security control plane for teams shipping LLM features: a real-time
**guard pipeline** that inspects prompts / outputs / tool calls, **non-human
identity (NHI) governance** for the API keys and service accounts agents run
on, **tool-call policies** with human approvals, a **hash-chained audit log**,
and **Ed25519-signed SOC 2 / ISO 27001 evidence bundles**. India-first
billing: Razorpay (INR + 18% GST invoices) primary, Stripe secondary.

## What it does

- **Guard inspect** (`POST /v1/guard/inspect`, scoped `at_live_` API key) runs
  five deterministic, per-layer-timed layers: unicode/homoglyph smuggling
  stripping, secret scanning (provider regexes + Shannon-entropy gate), PII
  detection/redaction (email, SSN, IN/intl phone, Luhn cards, PAN,
  Verhoeff Aadhaar), weighted jailbreak scoring, and a tenant policy engine
  deciding `ALLOW / REDACT / QUARANTINE / BLOCK`. Only the redacted input and
  a SHA-256 of the original are stored - raw secrets/PII never reach the DB.
- **NHI inventory** with computed risk scores and findings (stale,
  over-privileged, exposed, never-rotated, expired, broad scope), a
  relationship graph, and a revocation workflow gated by human approval with
  an SSRF-guarded webhook attempt recorded on approval.
- **Tool policies**: glob patterns (`db.*`, `stripe.refund`), conditions
  (`amount > 500`), allow/deny/approval effects. Untrusted sources escalate
  privileged tools to approval - indirect prompt injection does not reach a
  privileged tool unattended.
- **Approvals, audit, evidence**: secops-lead approval queue, SHA-256
  hash-chained audit log with verification, signed evidence exports.
- **RBAC**: owner > secops_lead > security_engineer > auditor > viewer.
  Viewer/auditor are read-only; auditors export evidence and verify audit.

## Stack

Next.js web (`apps/web`) + FastAPI / async SQLAlchemy 2 / Pydantic v2 API
(`apps/api`), Postgres in production (Neon), SQLite for tests, Redis optional
(`REDIS_URL=memory://` runs in-process). Cookie sessions (HttpOnly, Secure,
SameSite=Strict, sid-bound access JWT + rotating refresh) behind the Next
`/api` proxy; Argon2id passwords; TOTP MFA with recovery codes.

## Run locally

```bash
docker compose up --build        # web :3000, api :8000, postgres, redis
# demo login (sandbox seed): demo@aegistrace.dev / aegistrace-demo
```

API only, no Docker:

```bash
cd apps/api
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/uvicorn app.main:app --port 8000     # SQLite + sandbox seed by default
.venv/bin/python -m pytest tests -q            # 28 tests
.venv/bin/python scripts/e2e_smoke.py          # against the running API
```

## Deploy (free tier)

Render blueprint (`render.yaml`): `aegistrace-ashith-web` +
`aegistrace-ashith-api` in Singapore, external Neon Postgres via
`DATABASE_URL`, `REDIS_URL=memory://`. Runbook: `docs/DEPLOY_RENDER.md`.

## Honest limits

- Guard layers are deterministic heuristics, not an ML classifier: regex +
  entropy secret scanning misses novel formats, and jailbreak scoring is
  pattern-weighted and evadable by determined paraphrase. It is a fast,
  auditable first line, not a guarantee.
- NHI revocation marks the identity revoked and attempts the org webhook; it
  cannot revoke credentials inside third-party providers for you.
- Postgres RLS is defense-in-depth only (permissive when `app.org_id` is
  unset); mandatory `org_id` predicates are the primary isolation layer.
  See `SECURITY.md`.
- Without `BUNDLE_SIGNING_PRIVATE_KEY`, evidence bundles are signed with an
  ephemeral per-process Ed25519 key (verification still works via the
  embedded public key; signer identity is not stable across restarts).
- Billing fails closed with 503 until Razorpay/Stripe keys are configured.
- The seeded org is sample data ("AegisTrace Sandbox"); set `SEED_DEMO=false`
  and change the demo password before sharing a deployment.
