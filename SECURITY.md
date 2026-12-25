# Security model

## Authentication & sessions
- Argon2id password hashing; unknown-email logins burn a dummy verify for
  timing parity. Login backoff: lockout after 5 failures, exponential
  (1, 2, 4 ... up to 60 minutes).
- Browser sessions: HttpOnly, Secure (production/https), SameSite=Strict
  cookies behind the Next.js `/api` proxy (first-party). Access JWT carries a
  `sid` bound to a server-side session row - revocation is immediate. Refresh
  tokens are stored SHA-256-hashed and rotated single-use on every refresh.
- TOTP MFA (RFC 6238) with single-use recovery codes (hashed at rest).
- Cookie-authenticated mutations require the `X-Requested-With` custom header
  (CSRF defense in depth alongside SameSite=Strict).
- Machine access: `at_live_` API keys, SHA-256 hashed at rest, scoped
  (`guard:inspect`), shown once, revocable. Session cookies are not accepted
  on the machine guard endpoint.

## Authorisation & tenant isolation
- RBAC: owner > secops_lead > security_engineer > auditor > viewer.
  Viewer/auditor read-only (auditor additionally exports evidence and
  verifies the audit chain); security_engineer+ mutate; secops_lead+
  approvals and guard policy; owner billing/org.
- Every tenant query carries an `org_id` predicate; cross-tenant ids return
  404 (no existence oracle).
- Postgres RLS (migration `0002`) is defense-in-depth: `ENABLE` + `FORCE`
  row security with a policy that restricts rows only when `app.org_id` is
  bound for the transaction (the API binds it after auth). When unset (auth
  lookup, webhooks, seed, migrations) the policy is permissive so those flows
  work. The application predicates remain the primary isolation layer.

## Guard pipeline data handling
- Inspections persist only the redacted input plus a SHA-256 of the original.
  Findings never contain matched secret/PII values. Request metadata is not
  stored. Log output passes through a redaction filter (API keys, tokens,
  passwords, JWTs, provider keys).
- Request bodies are capped at 512 KB; all inputs are strict Pydantic models
  (`extra="forbid"`).

## Outbound calls (SSRF)
- Org webhook URLs are validated at configuration time and again immediately
  before delivery: https only, no embedded credentials, no localhost /
  metadata hosts, no non-global IPs (including encoded IP forms), DNS
  resolution checked, redirects not followed.

## Evidence & audit integrity
- Audit log is a SHA-256 hash chain (`curr = sha256(prev + canonical
  payload)`); `GET /api/v1/audit/verify` recomputes it and reports the first
  broken entry.
- Evidence bundles are Ed25519-signed over canonical JSON. Set
  `BUNDLE_SIGNING_PRIVATE_KEY` (base64 raw 32-byte seed) for a stable signer;
  otherwise an ephemeral per-process key is used and bundles carry their
  public key so verification still works.

## Billing webhooks
- Razorpay and Stripe webhooks verify HMAC signatures and fail closed (503)
  when the webhook secret is unset. Events are deduplicated by id.
  Payment verification binds the order to plan + GST-inclusive amount and is
  idempotent per payment id.

## Headers
CSP `default-src 'none'`, HSTS, `X-Frame-Options: DENY`, `nosniff`,
`Referrer-Policy: no-referrer`, `Cache-Control: no-store` on API responses.
API docs are disabled in production. CORS is an explicit origin allowlist;
`*` is never honoured with credentials.

## Reporting
This is a portfolio project; open a GitHub issue for security concerns.
