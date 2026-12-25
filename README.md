# AegisTrace

AI security control plane for teams shipping LLM features: a real-time
**guard pipeline** that inspects prompts, model outputs and tool calls,
**non-human identity (NHI) governance** for the API keys and service accounts
agents run on, **tool-call policies** with human approvals, a **hash-chained
audit log**, and **Ed25519-signed SOC 2 / ISO 27001 evidence bundles**.
India-first billing: Razorpay (INR + 18% GST invoices) primary, Stripe
secondary.

Live (free tier, services sleep when idle):
[aegistrace-ashith-web.onrender.com](https://aegistrace-ashith-web.onrender.com)
— sandbox demo login `demo@aegistrace.dev` / `aegistrace-demo` (seeded sample
data, disclosed as such).

## Measured results

From `docs/BENCHMARKS.md` (measured 2026-12-25, reproducible with
`apps/api/scripts/eval_guard.py`):

| Metric | Value |
|---|---|
| Eval set | 96 labeled prompts (48 attack paraphrases, 48 benign incl. 24 hard negatives) |
| Precision / recall / F1 | 0.941 / 1.000 / **0.970** (48 TP, 0 FN, 3 FP, 45 TN) |
| Pipeline latency (in-process) | p50 2.34 ms, p95 2.79 ms over 1,920 calls |
| API tests | 41 passing |

Honest framing: the eval set is small and author-written, and latency
excludes HTTP/DB overhead. It is a regression/tuning aid, not a production
detection-rate or SLA claim. Full method, threshold sweep and limits:
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

## What it does

- **Guard inspect** (`POST /v1/guard/inspect`, scoped `at_live_` API key)
  with `direction: "input" | "output" | "tool"`:
  - *Input/tool* layers, each timed in the returned trace: unicode/homoglyph
    smuggling stripping, secret scanning (provider regexes + Shannon-entropy
    gate), PII detection/redaction (email, SSN, IN/intl phone, Luhn cards,
    PAN, Verhoeff Aadhaar), weighted jailbreak heuristics, a **semantic
    TF-IDF paraphrase scorer** (word uni/bigrams + char 3–5 grams, synonym
    canonicalisation, margin-adjusted against benign prototypes; flag
    threshold 0.085), and a tenant policy engine deciding
    `ALLOW / REDACT / QUARANTINE / BLOCK`.
  - *Output* direction scans the LLM response instead: leaked secrets and
    system-prompt disclosure phrases BLOCK (or REDACT when `block_secrets`
    is off), leaked PII REDACTs.
  - Only the redacted input and a SHA-256 of the original are stored — raw
    secrets/PII never reach the DB.
  - **Per-key rate limit + quota**: sliding-window requests/minute per API
    key (429 + `Retry-After` + `X-RateLimit-*` headers) and a monthly
    inspected-request quota, per-key or from the org plan (402 when
    exceeded). Simulations never count.
- **Alert webhook** (`GET/PUT/DELETE /api/v1/alert-webhook`,
  `GET /api/v1/alert-webhook/attempts`): HMAC-SHA256-signed
  (`X-AegisTrace-Signature: sha256=HMAC(secret, timestamp + "." + body)`)
  POST on real BLOCK/QUARANTINE inspections, SSRF-validated before every
  send, URL only ever returned masked (`scheme://host/***`), every delivery
  attempt recorded. Best-effort, no retry queue.
- **NHI inventory** with computed risk scores and findings (stale,
  over-privileged, exposed, never-rotated, expired, broad scope),
  **rotation state** per identity (`ok / due_soon / overdue /
  never_rotated` against its rotation interval), **daily risk snapshots**
  with a 30-day trend endpoint (`GET /api/v1/nhis/risk-trend`), a
  relationship/blast-radius graph, and a revocation workflow gated by human
  approval with an SSRF-guarded webhook attempt recorded on approval.
- **Tool policies**: glob patterns (`db.*`, `stripe.refund`), conditions
  (`amount > 500`), allow/deny/approval effects, highest priority wins.
  Untrusted sources escalate privileged tools to approval — indirect prompt
  injection does not reach a privileged tool unattended.
- **Approvals, audit, evidence**: secops-lead approval queue, SHA-256
  hash-chained audit log with verification, Ed25519-signed evidence exports.
- **RBAC**: owner > secops_lead > security_engineer > auditor > viewer.
  Viewer/auditor are read-only; auditors export evidence and verify audit;
  policy/alert-webhook/revocation need secops_lead; org/billing need owner.

## Architecture

```mermaid
flowchart LR
    subgraph clients [Clients]
        B[Browser console<br/>Next.js apps/web]
        A[Agent / CI<br/>at_live_ API key]
    end
    B -- "/api proxy (first-party cookies)" --> API
    A -- "POST /v1/guard/inspect" --> API
    subgraph api [FastAPI apps/api]
        API[main.py<br/>auth · RBAC · routes]
        G[guard.py<br/>unicode → secrets → PII →<br/>jailbreak → semantic TF-IDF → policy]
        S[services.py<br/>NHI risk/rotation · tool policy<br/>audit chain · webhooks]
        R[ratelimit.py<br/>per-key sliding window]
        API --> G
        API --> S
        API --> R
    end
    API --> DB[(Postgres / Neon<br/>SQLite in tests)]
    S -- "HMAC-signed alert webhook<br/>SSRF-guarded" --> HOOK[Tenant endpoint]
```

More detail: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Study guide for
the owner: [`docs/OWN_THE_CODE.md`](docs/OWN_THE_CODE.md).

## Stack

Next.js web (`apps/web`, radar/oscilloscope console, bottom command dock)
+ FastAPI / async SQLAlchemy 2 / Pydantic v2 API (`apps/api`), Postgres in
production (Neon), SQLite for tests, Redis optional
(`REDIS_URL=memory://` runs in-process). Cookie sessions (HttpOnly, Secure,
SameSite=Strict, sid-bound access JWT + rotating refresh) behind the Next
`/api` proxy; Argon2id passwords; TOTP MFA with recovery codes. The guard
pipeline is stdlib-only Python — no external ML dependency.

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
.venv/bin/python -m pytest tests -q            # 41 tests
.venv/bin/python scripts/eval_guard.py --sweep # reproduce benchmarks
.venv/bin/python scripts/e2e_smoke.py          # against the running API
```

Web only: `cd apps/web && npm install && npm run dev` (proxies `/api` to the
API origin configured in `next.config.mjs`).

## Deploy (free tier)

Render blueprint (`render.yaml`): `aegistrace-ashith-web` +
`aegistrace-ashith-api` in Singapore, external Neon Postgres via
`DATABASE_URL`, `REDIS_URL=memory://`. Runbook: `docs/DEPLOY_RENDER.md`.
**Production schema:** run `alembic upgrade head` against the production
database — migration `0003_guard_upgrade` adds the alert-webhook, per-key
limit, rotation and risk-snapshot columns/tables the current code expects.

## Honest limits

- The semantic scorer is **corpus TF-IDF, not a transformer ML model**. It
  generalises to paraphrases near the corpus vocabulary and can be evaded by
  novel framing, other languages, or heavy obfuscation. Regex+entropy secret
  scanning likewise misses novel formats. It is a fast, auditable first
  line, not a guarantee — see the measured false positives in
  `docs/BENCHMARKS.md`.
- Semantic scoring considers at most the first 3,000 + last 1,000 characters
  of long inputs (latency bound) and never flags prompts with fewer than 4
  content tokens; the regex/secret/PII layers scan the full text.
- The per-key **rate limiter is in-memory and single-instance**: on a
  multi-instance deployment each instance enforces the full limit
  (effective limit = instances × configured). A shared store (Redis) would
  be needed for a global limit. Exact on the free-tier single instance.
- The **alert webhook is best-effort with no retry queue**: a failed
  delivery is recorded in the attempts list, not retried. Alerting never
  blocks or fails the inspect response.
- NHI **revocation is webhook-only**: it marks the identity revoked and
  attempts the org revocation webhook; it cannot revoke credentials inside
  third-party providers for you.
- Postgres RLS is defense-in-depth only (permissive when `app.org_id` is
  unset); mandatory `org_id` predicates are the primary isolation layer.
  See `SECURITY.md`.
- Without `BUNDLE_SIGNING_PRIVATE_KEY`, evidence bundles are signed with an
  ephemeral per-process Ed25519 key (verification still works via the
  embedded public key; signer identity is not stable across restarts).
- Billing fails closed with 503 until Razorpay/Stripe keys are configured.
- Free-tier hosting sleeps when idle (cold wake ~tens of seconds); the
  seeded org is sample data ("AegisTrace Sandbox") — set `SEED_DEMO=false`
  and change the demo password before sharing a deployment.
