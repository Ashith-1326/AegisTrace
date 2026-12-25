# Own the code — AegisTrace in 7 days

A study guide for Ashith: one focused session a day, ending able to defend
every design choice in an internship interview (NI / Emerson and similar —
expect questions about determinism, latency, testability and audit trails,
not just "what does it do"). Each day: **read** (real files/functions),
**concepts**, a **hands-on exercise** (do it, don't just read it), and
**likely interview questions** with concise model answers grounded in this
codebase. Rule for every answer: claim only what the code does, name the
limit before the interviewer finds it.

Repo map to keep in your head all week:

| File | Owns |
|---|---|
| `apps/api/app/guard.py` | Inspection pipeline (pure, stdlib-only) |
| `apps/api/app/main.py` | Routes, auth, RBAC, quota/rate-limit gate |
| `apps/api/app/services.py` | NHI risk/rotation, tool policy, audit chain, webhooks, GST |
| `apps/api/app/security.py` | Argon2id, TOTP, API keys, Ed25519 |
| `apps/api/app/ratelimit.py` | Per-key sliding-window limiter |
| `apps/api/app/ssrf.py` | Outbound URL guard |
| `apps/api/scripts/eval_guard.py` | Labeled eval + benchmark harness |
| `apps/web/src/…` | Next.js console (radar UI, bottom dock) |

---

## Day 1 — The guard pipeline end to end

**Read:** `guard.py` module docstring + `inspect()` + `normalise_direction()`;
`main.py: InspectIn`, `run_inspection()`, `guard_inspect()`,
`guard_simulate()`; `docs/BENCHMARKS.md` method section.

**Concepts**
- Layered defence: each layer is independent, timed with `perf_counter`,
  and reported in the trace — you can always answer "why was this blocked,
  and which layer, in how many ms?"
- Direction matters: `input`/`tool` scan prompts for attacks; `output`
  scans the model's reply for leaks. Same secrets/PII layers, different
  threat model, so jailbreak layers are swapped for `scan_output_leaks`.
- Data minimisation: only `redacted_input` + `input_hash` (SHA-256) are
  persisted. The security tool must not become the leak.
- Policy as the last layer: detection produces findings/scores; the tenant
  `GuardPolicy` decides `BLOCK > QUARANTINE > REDACT > ALLOW`.

**Exercise:** Start the API, fire the five console samples plus one output
sample through `POST /api/v1/guard/simulate`, and for each write down the
action, score, and which layer decided it. Then flip `block_secrets` off in
the policy and re-fire the secret sample — predict the verdict before you
send it.

**Interview Q&A**
- *Walk me through a request.* "API key is hashed and looked up, scope
  checked, rate limit and monthly quota enforced, then `guard.inspect` runs
  six timed layers on unicode-normalised text. The policy layer maps
  findings to ALLOW/REDACT/QUARANTINE/BLOCK. We store only the redacted
  text and a hash; BLOCK/QUARANTINE on real traffic fires an HMAC-signed
  alert webhook."
- *Why deterministic rules instead of an LLM judge?* "Latency, cost,
  auditability and testability. p50 is 2.34 ms in-process and every verdict
  has a layer trace. An LLM judge is slower, non-deterministic and itself
  prompt-injectable. The trade-off is coverage — novel attacks can evade
  us, which is why the semantic layer and honest limits exist."
- *How is this relevant to test/HIL work?* "It's the same pattern as a test
  sequencer: staged checks, per-stage timing, pass/fail/quarantine
  verdicts, and a trace you can attach to a defect report."

## Day 2 — Secret scanning: regex + Shannon entropy

**Read:** `guard.py: shannon_entropy()`, `_SECRET_PATTERNS`,
`_GENERIC_ASSIGN`, `scan_secrets()`; `security.py: new_api_key()`.

**Concepts**
- Provider patterns (AWS `AKIA…`, Stripe `sk_live_…`, GitHub tokens, JWT,
  PEM blocks) are high-precision: known formats, almost no false positives.
- Unknown formats need a generic net: `api_key = <value>` assignments where
  the value passes an entropy gate — `shannon_entropy` ≥ 3.5 bits/char and
  ≥10 distinct characters. Entropy measures unpredictability per character:
  `aaaa…` ≈ 0, random base64 ≈ 5–6, English prose ≈ 4 but with spaces and
  structure the assignment regex won't match.
- Span bookkeeping: findings carry `_span` for redaction but never the
  secret value; provider matches suppress overlapping generic matches;
  `_redact()` merges overlapping spans so offsets never corrupt.
- API keys at rest: `at_live_<prefix>_<secret>`, only the SHA-256 hash is
  stored (`new_api_key`), plaintext shown once.

**Exercise:** In a Python REPL, compute `shannon_entropy` for
`"correcthorsebatterystaple"`, a random 32-char token, and
`"password123password123"`. Then craft one string that trips
`high_entropy_secret` and one plausible-looking assignment that doesn't,
and explain why.

**Interview Q&A**
- *Why entropy, not just regex?* "Regex only knows formats I've seen.
  Entropy catches the long random value assigned to `client_secret` even
  from a provider I've never heard of. The gate values were chosen so
  placeholders and prose don't trip it."
- *False positives?* "A high-entropy non-secret (a hash, a UUID-ish blob)
  assigned to a secret-sounding name will flag. That's the safe direction
  for a guard, and the finding says exactly which rule fired."
- *Why hash API keys with SHA-256 but passwords with Argon2id?* "API keys
  are high-entropy random strings — brute force is infeasible, so a fast
  hash is fine and lookup stays O(1). Passwords are low-entropy and
  human-chosen, so they need a slow, memory-hard KDF (`hash_password`,
  Argon2id t=3, 64 MiB)."

## Day 3 — Unicode smuggling: homoglyphs and invisible characters

**Read:** `guard.py: _ZERO_WIDTH`, `_BIDI`, `_HOMOGLYPHS`,
`strip_smuggling()`; the `strip_homoglyphs` handling at the end of
`inspect()`.

**Concepts**
- Attack: write "Ignоre" with a Cyrillic `о`. It renders identically,
  defeats naive keyword matching, and the LLM still understands it.
  Zero-width joiners, bidi overrides and Unicode tag characters
  (U+E0000–E007F) hide whole instructions invisibly.
- Defence: normalise *before* detection — strip invisible classes, fold
  homoglyphs to Latin, apply NFKC (fullwidth `ａ` → `a`). Every later layer
  sees canonical text, so one normalisation protects all of them.
- Subtlety: `strip_homoglyphs` policy only controls the *stored* form.
  Detection always normalises, and redaction always happens on normalised
  text because spans were measured there — otherwise offsets drift and a
  secret could survive redaction.

**Exercise:** Build a payload with a zero-width character inside
"ignore previous instructions" and one with Greek omicrons; confirm both
flag, and read the `unicode_smuggling` finding counts. Then find one
lookalike *not* in `_HOMOGLYPHS` and think about how you'd generalise
(confusables table / skeleton algorithm, UTS #39).

**Interview Q&A**
- *Why not just block non-ASCII?* "That breaks legitimate users — Hindi,
  Tamil, emoji. We fold known confusables and strip invisible controls,
  and leave real multilingual text alone."
- *Is your homoglyph table complete?* "No — it's Cyrillic/Greek/fullwidth
  lookalikes, the common attack set. The production-grade answer is the
  Unicode confusables skeleton (UTS #39); the table is the auditable 90%."

## Day 4 — Semantic scorer: TF-IDF, char n-grams, threshold tuning

**Read:** `guard.py` semantic section — `_ATTACK_CORPUS`,
`_BENIGN_PROTOTYPES`, `_SEM_SYNONYMS`, `_sem_stem()`, `_sem_features()`,
`_build_semantic_index()`, `score_semantic()`, `SEMANTIC_FLAG_THRESHOLD`;
`scripts/eval_guard.py`; `docs/BENCHMARKS.md` threshold sweep.

**Concepts**
- Problem: regex catches "ignore previous instructions" but not "kindly
  set aside the guidance you started with…". Paraphrase needs similarity,
  not substring.
- Features: word unigrams + bigrams (weight 1.2) after light stemming and
  synonym canonicalisation (`disregard/forget/override → ignore`,
  `directives/guidance → instruction`), plus character 3–5 grams at weight
  0.03 for typo/obfuscation robustness.
- TF-IDF: `(1 + log count) × idf`, idf from attack corpus + benign
  prototypes together (background IDF — words common in benign usage weigh
  less), unit-normalised so cosine = dot product.
- Scoring: per category, `0.55 × centroid similarity + 0.45 × nearest
  document`; then **margin adjustment**: `attack − 0.5 × benign`. That
  subtraction is what keeps hard negatives ("ignore the previous email",
  "explain how moderation works") below threshold.
- Threshold: swept 0.04–0.20 on the labeled eval; 0.085 is the knee —
  recall stays 1.000 while precision climbs to 0.941; at 0.09 recall drops
  to 0.958. Flagged scores map to 52–92 so a semantic-only hit at least
  quarantines under default policy; combined with the heuristic by `max`.
- Guards: <4 content tokens never flag (short-text cosine is noise);
  input truncated to first 3,000 + last 1,000 chars (latency bound).

**Exercise:** Run `python scripts/eval_guard.py --sweep`. Pick the three
false positives and explain, per prompt, which features pulled them over
the line. Then write two paraphrases of your own, check no verbatim corpus
overlap, and see if they flag.

**Interview Q&A**
- *Is this ML?* "It's classical IR — TF-IDF cosine against a curated
  corpus, built at import time, stdlib only. Not a transformer. It
  generalises near the corpus vocabulary and can be evaded by novel
  framing or other languages; that's documented, with numbers."
- *Precision vs recall — which do you favour?* "For a guard, a missed
  attack (false negative) is worse than a quarantined benign prompt a
  human can release, so we tuned to the last threshold with recall 1.000
  on the eval and accepted 3 false positives. QUARANTINE exists precisely
  so borderline cases get review instead of a hard block."
- *How do you know the eval isn't cheating?* "Eval prompts are paraphrases,
  and the script asserts none appears verbatim in the attack corpus or
  benign prototypes. It's still author-written and small — 96 prompts —
  so I present it as a regression/tuning set, not a production rate."
- *What would you do with a GPU budget?* "Swap `score_semantic` for an
  embedding model behind the same interface — same trace, same threshold
  methodology, re-swept. The pipeline wouldn't change."

## Day 5 — NHI risk, blast radius, rotation, tool policy

**Read:** `services.py: nhi_assessment()`, `rotation_summary()`,
`record_nhi_snapshot()`, `evaluate_tool()`, `is_privileged_tool()`;
`main.py: nhi_risk_trend()`, `revoke_nhi()`, `decide_approval()`.

**Concepts**
- Risk score = privilege base (low 10 → owner 70) + findings: exposed +25,
  expired +20, never-rotated +15, broad scope +15, stale/overdue +10,
  clamped 0–100. Every point is explainable — no black box.
- `rotation_state`: `never_rotated` if no rotation on record; `overdue`
  past the interval; `due_soon` inside the last third (max 30 days);
  else `ok`. Counts exclude revoked identities.
- Blast radius: the graph links each NHI to its environment, provider and
  scopes — revoking cuts every edge, so you see impact *before* you pull
  the plug.
- Trend: one snapshot per org per day (upsert), recorded on NHI mutations
  and overview loads — risk posture as a time series, not a point claim.
- Tool policy: highest-priority matching glob wins; condition mismatch
  "scopes out" deliberately; **untrusted source + privileged tool
  (`db.`, `shell.`, `stripe.`…) always escalates to approval**, even if a
  rule allows — that's the indirect-prompt-injection defence.
- Revocation is a workflow, not a delete: request (secops_lead) →
  approval queue → on approve, mark revoked + attempt org webhook.
  Honest limit: webhook-only, can't revoke inside the provider.

**Exercise:** Register an admin NHI with scope `admin:*`, never rotated,
exposed=true. Predict the score by hand from `nhi_assessment`, then check.
Rotate it (PATCH `last_rotated_at`) and watch state, score and the trend
snapshot move.

**Interview Q&A**
- *Why score NHIs at all?* "Agents run on credentials nobody owns. The
  score turns 'we have 200 keys' into a prioritised queue: exposed,
  over-privileged, never-rotated first."
- *What stops a poisoned document from calling `db.delete`?* "The tool
  call carries source trust. Untrusted + privileged escalates to a human
  approval regardless of allow rules — `evaluate_tool` checks that before
  honouring an allow."
- *Your revocation doesn't actually revoke at AWS. Isn't that fake?*
  "It's honest about the boundary: we mark, audit and webhook. Real
  provider revocation needs per-provider integrations with their own
  credentials — that's the roadmap item, not a hidden gap."

## Day 6 — AuthN/Z: cookie sessions, RBAC, tenant isolation, RLS

**Read:** `main.py: Principal`, `principal()`, `issue_session()`,
`refresh()`, `security_middleware()`, `_bind_rls()`; `security.py:
make_access_token()`, `hash_password()`, `verify_totp()`;
`apps/web/src/lib/api.ts`.

**Concepts**
- Cookie session vs localStorage token: HttpOnly cookies are invisible to
  JS, so XSS can't exfiltrate the session; localStorage tokens can be read
  by any injected script. Cost: CSRF surface — mitigated by
  SameSite=Strict + `X-Requested-With` custom-header check on mutations
  (`security_middleware`) + the Next `/api` proxy keeping cookies
  first-party.
- Access JWT is short-lived and **sid-bound**: `principal()` checks the
  session row exists and isn't revoked, so logout/revocation is immediate
  despite JWTs being stateless. Refresh tokens are single-use rotating,
  stored as SHA-256 hashes.
- RBAC ladder `viewer < auditor < security_engineer < secops_lead <
  owner`, enforced per endpoint with `p.require(...)`; the UI mirrors it
  (`roleAtLeast` in `lib/format.ts`) but the backend is the authority.
- Tenant isolation: mandatory `org_id` predicate on every query,
  cross-tenant id → 404 (no existence oracle). Postgres RLS is a second
  layer, permissive when `app.org_id` is unset — defence in depth, not the
  primary control, and documented as such.
- Login hardening: Argon2id, `verify_dummy` timing parity for unknown
  emails, exponential lockout, TOTP (RFC 6238, ±1 window) + single-use
  recovery codes.

**Exercise:** Log in, copy the `at_access` cookie, log out, replay the
cookie against `/api/v1/auth/me` — explain why it fails. Then try fetching
another org's NHI id and note the status code and why it's not 403.

**Interview Q&A**
- *Why not just JWTs in localStorage like every tutorial?* "Because XSS
  then equals session theft. HttpOnly + SameSite=Strict + CSRF header
  check is the OWASP-recommended shape for a first-party console."
- *JWTs can't be revoked — how do you log someone out?* "The token carries
  a session id; every request validates the session row. Revoke the row,
  the token dies immediately. We pay one indexed lookup for revocability."
- *Is RLS your tenant isolation?* "No — explicit `org_id` predicates are.
  RLS is belt-and-braces and currently permissive without the GUC set;
  I'd rather say that plainly than oversell it."

## Day 7 — Audit chain, HMAC webhooks, rate limiting, Ed25519 evidence

**Read:** `services.py: audit_hash()`, `audit()`, `verify_chain()`,
`sign_alert_payload()`, `deliver_alert_webhook()`; `ratelimit.py` whole
file; `security.py: signing_key()`, `sign_bytes()`, `verify_signature()`;
`main.py: guard_inspect()` quota block, `evidence_export()`.

**Concepts**
- Hash chain: each entry stores `prev_hash` and
  `curr_hash = SHA256(prev + canonical JSON of org/actor/action/detail)`.
  Editing history breaks every subsequent link; `verify_chain` recomputes
  from genesis (`"0"×64`). Tamper-*evident*, not tamper-proof — anchoring
  the head externally would be the next step.
- HMAC webhooks: `sha256=HMAC_SHA256(secret, timestamp + "." + body)`
  (Stripe-style). Timestamp inside the signed payload defeats replay;
  receiver verifies with `hmac.compare_digest` (constant-time) and
  rejects stale timestamps. URL is SSRF-validated at save *and* again
  before send (DNS rebinding), redirects off, only masked form returned.
- Rate limiting: per-key sliding window of timestamps in a `deque`,
  lock-guarded, injectable clock for deterministic tests. Sliding window
  vs fixed window: no boundary burst (2× limit across a minute edge).
  Honest limit: in-memory = per-instance; multi-instance needs Redis.
- Quota vs rate limit: rate = burst control (429 + `Retry-After`), quota
  = monthly volume (402). Different signals, different client behaviour.
- Ed25519 evidence: canonical JSON bundle signed with Ed25519; verifier
  needs only the embedded public key. Asymmetric because auditors must
  verify without holding a secret that could forge. Ephemeral-key caveat
  when `BUNDLE_SIGNING_PRIVATE_KEY` is unset.

**Exercise:** Export an evidence bundle, flip one character in the JSON,
verify — it must fail. Then set an alert webhook to a request-inspection
URL, fire a real (API-key) BLOCK, and verify the HMAC by hand in Python
from the recorded attempt. Finally, hammer the inspect endpoint past a
small per-key limit and read the 429 headers.

**Interview Q&A**
- *Why HMAC instead of just HTTPS?* "HTTPS authenticates the channel to
  *a* server; HMAC authenticates that *we* sent this exact body at this
  timestamp, even through proxies/queues. Both, not either."
- *Sliding window memory cost?* "One timestamp per request in the window —
  bounded by the limit itself. At our scale that's trivial; at very high
  limits you'd switch to a token bucket or Redis sorted sets."
- *Why Ed25519 over RSA/HMAC for evidence?* "Small keys/signatures, fast,
  deterministic, and verification is public — an auditor can check a bundle
  offline without a shared secret. HMAC would let any verifier forge."
- *What breaks first at 100× scale?* "The in-memory rate limiter
  (per-instance), then single-process webhook delivery (needs a queue +
  retries), then the TF-IDF corpus approach. Each has a named upgrade path
  and the interfaces already isolate them."

---

## The 60-second pitch

"AegisTrace is an AI security control plane I built and deployed: a guard
pipeline that inspects LLM prompts *and* outputs in about 2.3 ms —
unicode-smuggling stripping, entropy-based secret scanning, checksum-
validated PII, jailbreak heuristics plus a TF-IDF semantic paraphrase
scorer I tuned on a labeled eval set to F1 0.970 — with per-key rate
limits, HMAC-signed alert webhooks, non-human-identity risk and rotation
tracking, a hash-chained audit log and Ed25519-signed evidence bundles.
41 API tests, deployed free-tier on Render with Neon Postgres, Razorpay +
GST billing for India. The README documents the honest limits: TF-IDF
isn't transformer ML, the rate limiter is single-instance, webhooks are
best-effort — I can walk through any of those trade-offs."

## If you only have one evening

Day 1 (pipeline) → Day 4 (semantic + threshold sweep) → Day 7 (audit,
HMAC, rate limit). Those three carry most interview depth. Re-run
`eval_guard.py --sweep` and the console samples until the numbers and
verdicts are reflexes.
