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
  if (/(allow|pass|approve|active|ok|success)/.test(t)) return "allow";
  if (/(redact|mask|sanit)/.test(t)) return "redact";
  if (/(block|deny|reject|revoke|critical|fail)/.test(t)) return "block";
  if (/(verif|valid|signed)/.test(t)) return "verified";
  if (/(polic|pending|review)/.test(t)) return "policy";
  if (/(drift|warn|stale|rotat|expir|high|medium)/.test(t)) return "drift";
  return "neutral";
}
export const KIND_COLOR: Record<ActionKind, string> = {
  allow: "#00F0FF", redact: "#FFB020", block: "#FF2A5F",
  verified: "#39FF14", policy: "#8B5CF6", drift: "#FFB020", neutral: "#7D8B9F",
};
export const riskColor = (score: number): string =>
  score >= 80 ? "#FF2A5F" : score >= 50 ? "#FFB020" : score >= 25 ? "#8B5CF6" : "#00F0FF";
export const canMutate = (role: string): boolean =>
  !/(viewer|auditor|readonly|read_only)/i.test(role);
