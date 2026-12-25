// Loose record types: the API contract is evolving, so pages read fields
// defensively via the helpers in lib/format.ts instead of hard-coding shapes.
export type Rec = Record<string, unknown>;
export interface Session {
  user?: Rec; org?: Rec; organization?: Rec; role?: string;
  email?: string; name?: string; plan?: string; [k: string]: unknown;
}
export const asArray = (v: unknown): Rec[] => {
  if (Array.isArray(v)) return v as Rec[];
  if (v && typeof v === "object") {
    for (const k of ["items", "results", "data", "inspections", "nhis", "policies", "entries", "invoices", "members", "approvals", "keys", "api_keys", "plans", "recent_inspections", "top_findings", "nodes", "edges"])
      if (Array.isArray((v as Rec)[k])) return (v as Rec)[k] as Rec[];
  }
  return [];
};
export const asRec = (v: unknown): Rec => (v && typeof v === "object" && !Array.isArray(v) ? (v as Rec) : {});
