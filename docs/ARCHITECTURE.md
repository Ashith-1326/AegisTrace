# Architecture

```
Browser -> Next.js web (apps/web) --/api proxy--> FastAPI (apps/api) -> Postgres (Neon)
Agent/CI ------------------ POST /v1/guard/inspect (at_live_ key) --^
```

- `apps/api/app/guard.py` - the five-layer inspection pipeline (pure,
  deterministic, unit-tested; per-layer latency measured with perf_counter).
- `apps/api/app/services.py` - plans/GST invoices, hash-chained audit, NHI
  risk scoring, tool-policy evaluation, SSRF-guarded revocation webhook.
- `apps/api/app/main.py` - routes, cookie-session auth (sid-bound JWT +
  rotating refresh), RBAC, CSRF/body-cap/security-header middleware, billing.
- `apps/api/app/security.py` - Argon2id, TOTP + recovery codes, API keys,
  Ed25519 bundle signing. `app/ssrf.py` - outbound URL guard.
- `apps/api/app/seed.py` - idempotent sandbox seed; inspections are generated
  by running the real pipeline over sample inputs.
- Alembic: `0001_initial` schema, `0002_rls_defense_in_depth` Postgres RLS
  (permissive when `app.org_id` unset; see SECURITY.md for the honest caveat).

Design choices worth defending in an interview:
- Only redacted input + SHA-256 of the original is persisted, so the
  inspection store cannot become a secret/PII leak.
- Detection runs on unicode-normalised text, so homoglyph/zero-width
  smuggling cannot hide a jailbreak or secret from later layers.
- Tool-policy evaluation escalates untrusted-source privileged calls to human
  approval even when a rule allows them (indirect prompt injection).
- Billing fails closed (503) without provider keys; webhooks fail closed
  without secrets; payment verification binds order -> plan -> amount.
