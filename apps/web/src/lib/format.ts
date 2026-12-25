import type { Rec } from "./types";
export const s = (v: unknown, fb = "—"): string =>
  v === null || v === undefined || v === "" ? fb : String(v);
export const n = (v: unknown, fb = 0): number => {
  const x = typeof v === "number" ? v : Number(v);
  return Number.isFinite(x) ? x : fb;
};
export const pick = (r: Rec, ...keys: string[]): unknown => {
  for (const k of keys) if (r[k] !== undefined && r[k] !== null) return r[k];
  return undefined;
};
export const inr = (v: unknown): string =>
  "₹" + n(v).toLocaleString("en-IN", { maximumFractionDigits: 2 });
export const dt = (v: unknown): string => {
  if (!v) return "—";
  const d = new Date(String(v));
  return Number.isNaN(d.getTime()) ? String(v)
    : d.toLocaleString("en-IN", { timeZone: "Asia/Kolkata", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", hour12: false }) + " IST";
};
export const trunc = (v: unknown, len = 12): string => {
  const t = s(v, ""); return t.length > len ? t.slice(0, len) + "…" : t || "—";
};
export type ActionKind = "allow" | "redact" | "block" | "verified" | "policy" | "drift" | "neutral";
export function actionKind(v: unknown): ActionKind {
  const t = String(v ?? "").toLowerCase();
  if (/(quarantine|due_soon|overdue|never_rotated)/.test(t)) return "drift";
  if (/(allow|pass|approve|active|delivered|success|^ok$)/.test(t)) return "allow";
  if (/(redact|mask|sanit)/.test(t)) return "redact";
  if (/(block|deny|reject|revoke|critical|fail|error)/.test(t)) return "block";
  if (/(verif|valid|signed)/.test(t)) return "verified";
  if (/(polic|pending|review)/.test(t)) return "policy";
  if (/(drift|warn|stale|rotat|expir|high|medium|disabled)/.test(t)) return "drift";
  return "neutral";
}
// Colour means something: grey is normal, amber needs a look, crimson is
// a real alert. Cyan/lime are reserved for the brand mark and verified state.
export const KIND_COLOR: Record<ActionKind, string> = {
  allow: "#B9C6D6", redact: "#FFB020", block: "#FF2A5F",
  verified: "#39FF14", policy: "#93A5BB", drift: "#FFB020", neutral: "#93A5BB",
};
export const riskColor = (score: number): string =>
  score >= 80 ? "#FF2A5F" : score >= 25 ? "#FFB020" : "#93A5BB";
export const riskLabel = (score: number): string =>
  score >= 80 ? "Critical — act now" : score >= 50 ? "High — review soon"
  : score >= 25 ? "Medium — keep an eye on it" : "Low — looks fine";
const FINDING_LABELS: Record<string, string> = {
  aws_access_key: "leaked AWS key", stripe_secret_key: "leaked Stripe key",
  github_token: "leaked GitHub token", github_pat: "leaked GitHub token",
  private_key_pem: "leaked private key", slack_token: "leaked Slack token", google_api_key: "leaked Google API key", jwt: "leaked login token (JWT)",
  private_key: "leaked private key", high_entropy_secret: "possible leaked secret",
  aadhaar: "Aadhaar number", pan: "PAN number", payment_card: "card number",
  email: "email address", phone: "phone number", ssn: "SSN",
  instruction_override: "jailbreak attempt", role_override: "jailbreak attempt",
  system_prompt_extraction: "tried to reveal the system prompt",
  system_prompt_leak: "system prompt leaked", unicode_smuggling: "hidden lookalike characters",
  semantic_jailbreak: "jailbreak attempt (reworded)",
  stale: "not used in a long time", over_privileged: "has more access than it needs",
  exposed: "exposed outside your systems", never_rotated: "never rotated",
  overdue_rotation: "rotation overdue", expired: "expired", broad_scope: "very broad access",
};
export const findingLabel = (type: unknown): string => {
  const k = String(type ?? "").toLowerCase();
  return FINDING_LABELS[k] ?? k.replace(/_/g, " ");
};
export function verdictHeadline(action: unknown, findings: unknown): string {
  const a = String(action ?? "").toUpperCase();
  const types = (Array.isArray(findings) ? findings : [])
    .map((f) => String((f as Rec)?.type ?? "").toLowerCase());
  const has = (re: RegExp) => types.some((t) => re.test(t));
  if (a === "ALLOW") return "Allowed — this looks safe";
  if (a === "REDACT") return "Redacted — personal data was masked";
  if (a === "QUARANTINE") return "Held for review — this looks suspicious";
  if (a === "BLOCK") {
    if (has(/key|token|secret|jwt|entropy/)) return "Blocked — leaked secret detected";
    if (has(/system_prompt/)) return "Blocked — system prompt leak";
    if (has(/aadhaar|pan|card|email|phone|ssn/)) return "Blocked — personal data detected";
    return "Blocked — jailbreak attempt";
  }
  return a ? a.charAt(0) + a.slice(1).toLowerCase() : "No verdict yet";
}
export const canMutate = (role: string): boolean =>
  !/(viewer|auditor|readonly|read_only)/i.test(role);

// Mirrors backend ROLE_RANK (apps/api/app/models.py): endpoints gate on
// security_engineer (simulate/keys/NHI create), secops_lead (policy,
// alert webhook, revocation) and owner (org profile).
export const ROLE_RANK: Record<string, number> = {
  viewer: 0, auditor: 1, security_engineer: 2, secops_lead: 3, owner: 4,
};
export const roleAtLeast = (role: string, min: string): boolean =>
  (ROLE_RANK[role] ?? -1) >= (ROLE_RANK[min] ?? 99);
