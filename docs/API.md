# API reference (summary)

Base: `/api/v1` (session cookie or Bearer access token), except the machine
guard endpoint `POST /v1/guard/inspect` (scoped `at_live_` API key, Bearer or
`X-Api-Key`). Cookie mutations require `X-Requested-With: XMLHttpRequest`.
Errors: `{detail, code}`. Cross-tenant ids return 404.

## Auth
| Route | Notes |
|---|---|
| `POST /auth/register` `{email,password,name,org_name}` | creates org, owner role |
| `POST /auth/login` `{email,password,totp_code?}` | `mfa_required:true` (no cookies) when TOTP is on and no code supplied |
| `POST /auth/logout` / `POST /auth/refresh` | refresh rotates single-use |
| `GET /auth/me` | `{user, org, role}` |
| `POST /auth/mfa/enroll` | `{secret, otpauth_url, recovery_codes}` |
| `POST /auth/mfa/verify` `{code}` | enables MFA |
| `POST /auth/mfa/disable` `{password,code}` | |

## Guard
`POST /v1/guard/inspect` and `POST /api/v1/guard/simulate`
(security_engineer+, not counted in usage) take
`{input, direction?: prompt|output|tool, source?, metadata?}` and return an
Inspection: `{id, action, score, redacted_input, findings[], trace[]
{layer,latency_ms,verdict,detail}, latency_ms, direction, source,
created_at, simulation}`.
`GET /inspections?limit=&action=`, `GET /inspections/{id}`,
`GET/PUT /guard/policy` (PUT: secops_lead+)
`{block_threshold, quarantine_threshold, redact_pii, block_secrets,
strip_homoglyphs, quarantine_jailbreak}`.

## API keys
`GET/POST /api-keys` (POST returns `secret_once`), `DELETE /api-keys/{id}`.
Scopes: `guard:inspect`, `inspections:read`, `nhis:read`.

## NHIs
`GET/POST /nhis`, `PATCH/DELETE /nhis/{id}`, `GET /nhis/graph`
(nodes/edges incl. synthetic `env:`/`provider:`/`scope:` nodes),
`POST /nhis/{id}/revoke {confirm,reason}` (secops_lead+) creates an approval.
Items include computed `risk_score`, `status`, `rotation_status`, `findings`.

## Tool policies & approvals
`GET/POST /tool-policies`, `PATCH/DELETE /tool-policies/{id}`,
`POST /tool-policies/evaluate {tool, arguments, source_trust}` ->
`{decision: allow|deny|approval_required, matched_rule, reason, approval_id}`.
`GET /approvals`, `POST /approvals/{id}/decide {decision, reason}`
(secops_lead+). Approving an NHI revocation marks it revoked and records the
webhook attempt in `detail.revocation_webhook`.

## Audit & evidence
`GET /audit?limit=`, `GET /audit/verify` (auditor+) -> `{valid,count,broken_at_id}`.
`POST /evidence/export {framework: soc2|iso27001}` (auditor+) ->
`{bundle, signature, public_key}`; `POST /evidence/verify {bundle, signature,
public_key}` -> `{valid}`.

## Billing & org
`GET /billing` (plans INR 4,999 / 19,999 / 79,999 + 18% GST, usage, invoices,
provider configured flags). `POST /billing/checkout {plan, provider}` (owner;
503 when the provider is unconfigured). `POST /billing/verify` Razorpay HMAC
+ plan binding + GST invoice (CGST/SGST intra-state vs IGST), idempotent.
`POST /webhooks/razorpay`, `POST /webhooks/stripe` (HMAC, fail-closed 503,
idempotent). `GET /members`, `PATCH /org {name,gstin,state_code,webhook_url}`
(owner; GSTIN format + SSRF validation).

## Overview
`GET /overview` -> counts (24h), action mix, latency p50/p95, recent
inspections, top NHI findings, usage vs plan limits.
