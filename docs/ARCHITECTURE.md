# Architecture

```
Browser console (Next.js, apps/web)
  └─ /api proxy (first-party cookies) ─┐
Agent / CI (at_live_ API key)          │
  └─ POST /v1/guard/inspect ───────────┤
                                       ▼
                              FastAPI (apps/api)
                                main.py      routes, cookie-session auth
                                             (sid-bound JWT + rotating
                                             refresh), RBAC, CSRF/body-cap/
                                             security-header middleware,
                                             billing, rate-limit + quota gate
                                guard.py     inspection pipeline (pure,
                                             stdlib-only, per-layer timed)
                                services.py  NHI risk + rotation states,
                                             daily risk snapshots, tool
                                             policy, hash-chained audit,
                                             alert + revocation webhooks
                                ratelimit.py per-key sliding window
                                             (in-memory, single-instance)
                                security.py  Argon2id, TOTP, API keys,
                                             Ed25519 bundle signing
                                ssrf.py      outbound URL guard
                                       │
                                       ▼
                              Postgres (Neon) / SQLite (tests)
Tenant alert endpoint ◄── HMAC-signed webhook (SSRF-validated per send)
```

## Guard pipeline (`app/guard.py:inspect`)

Input/tool direction, in order, each layer timed with `perf_counter` and
reported in the trace:

1. `unicode` — `strip_smuggling`: zero-width/bidi/tag-char removal,
   Cyrillic/Greek homoglyph folding, NFKC. Detection always runs on the
   normalised text.
2. `secrets` — `scan_secrets`: provider regexes + generic assignments gated
   by `shannon_entropy` (≥3.5 bits/char, ≥10 distinct chars).
3. `pii` — `scan_pii`: email/SSN/phone/PAN patterns, Luhn-checked cards,
   Verhoeff-checked Aadhaar.
4. `jailbreak` — `score_jailbreak`: weighted heuristic patterns.
5. `semantic` — `score_semantic`: local TF-IDF (word uni/bigrams with light
   stemming + synonym canonicalisation, char 3–5 grams at low weight,
   background IDF over attack corpus + benign prototypes). Similarity is
   margin-adjusted (attack − 0.5 × benign) against per-category centroids
   and nearest documents; flag threshold `SEMANTIC_FLAG_THRESHOLD = 0.085`,
   mapped to a 52–92 score. Combined with the heuristic by `max`.
6. `policy` — tenant `GuardPolicy` thresholds decide
   BLOCK > QUARANTINE > REDACT > ALLOW.

Output direction replaces layers 4–5 with `output_leak`
(`scan_output_leaks`: system-prompt disclosure phrases): leak/secret BLOCKs
(or REDACTs when `block_secrets` is off), PII REDACTs.

Only `redacted_input` + SHA-256 of the original are persisted
(`run_inspection` in `main.py`), so the inspection store cannot become a
secret/PII leak. Measured precision/recall/latency and method:
`docs/BENCHMARKS.md`.

## Request path for machine traffic

`POST /v1/guard/inspect` (`guard_inspect`): `at_live_` key lookup by
SHA-256 hash → scope check (`guard:inspect`) → RLS bind → per-key
sliding-window rate limit (`ratelimit.check`, 429 + `Retry-After`) →
monthly quota (per-key, else org plan; 402) → `run_inspection` → on
BLOCK/QUARANTINE, best-effort alert webhook (`services.deliver_alert_webhook`,
attempt recorded, failures never raised into the response). Simulations
(`POST /api/v1/guard/simulate`, security_engineer+) skip quota and webhook.

## NHI risk, rotation, trend

`services.nhi_assessment` computes risk score, findings and `rotation_state`
(`ok/due_soon/overdue/never_rotated`; due-soon = last third of the rotation
interval, capped at 30 days) from privilege, exposure, broad scopes, expiry
and rotation age. `services.record_nhi_snapshot` upserts one snapshot row
per org per day (avg/max risk, severity + rotation counts, revoked
excluded) on NHI mutations and overview loads; `GET /api/v1/nhis/risk-trend`
and the overview's `nhi_risk_trend` / `nhi_rotation` read them back.

## Tenancy and auth

Every query carries an `org_id` predicate; cross-tenant ids return 404,
never 403 (no existence oracle). `Principal.require` enforces the RBAC
ladder (viewer < auditor < security_engineer < secops_lead < owner).
Sessions are HttpOnly/Secure/SameSite=Strict cookies behind the Next `/api`
proxy: short-lived sid-bound access JWT + single-use rotating refresh
(hashed at rest, session row checked per request so revocation is
immediate). Cookie mutations require `X-Requested-With` (CSRF). Postgres
RLS (`0002_rls_defense_in_depth`, bound via `_bind_rls`) is defense-in-depth
only — permissive when `app.org_id` is unset; see `SECURITY.md`.

## Migrations

Alembic: `0001_initial`, `0002_rls_defense_in_depth`,
`0003_guard_upgrade` (alert webhook columns + attempts table, per-key
rate-limit/quota columns, NHI rotation interval + risk snapshots,
inspection direction/api_key_id). Production must run `alembic upgrade head`
before/with deploying code that expects 0003.

## Design choices worth defending in an interview

- Detection on unicode-normalised text, so homoglyph/zero-width smuggling
  cannot hide a jailbreak or secret from later layers.
- Semantic layer is auditable TF-IDF with a measured threshold sweep, not a
  black-box model — and its limits are documented, not hidden.
- Tool-policy evaluation escalates untrusted-source privileged calls to
  human approval even when a rule allows them (indirect prompt injection).
- Webhook URLs are SSRF-validated at save time and again immediately before
  sending (DNS rebinding), redirects are not followed, and the stored URL
  is only ever returned masked.
- Billing fails closed (503) without provider keys; payment verification
  binds order → plan → amount; GST invoices split CGST/SGST vs IGST by
  place of supply.
