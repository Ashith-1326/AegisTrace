"use client";
import { useState } from "react";
import { api, errMsg, post } from "@/lib/api";
import { dt, pick, s } from "@/lib/format";
import { asArray } from "@/lib/types";
import { useLoad } from "@/lib/useLoad";
import { Empty, ErrorBanner, Skeleton, Stamp } from "./ui";

export default function Approvals({ mutate }: { mutate: boolean }) {
  const q = useLoad(() => api<unknown>("/approvals"));
  const [reason, setReason] = useState<Record<string, string>>({});
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const rows = asArray(q.data);

  async function decide(id: string, decision: "approve" | "reject") {
    setBusy(id + decision); setErr(null);
    try {
      await post(`/approvals/${id}/decide`, { decision, reason: reason[id] ?? "" });
      void q.reload();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(null); }
  }

  if (q.loading) return <Skeleton />;
  if (q.error) return <ErrorBanner msg={q.error} retry={q.reload} />;
  if (!rows.length) return <Empty msg="Approval queue clear. Tool calls that need a human verdict will land here." />;
  return (
    <div>
      {err && <div className="mb-3"><ErrorBanner msg={err} /></div>}
      <ul className="divide-y" style={{ borderColor: "#161C26" }}>
        {rows.map((r, i) => {
          const id = s(r.id, String(i));
          const pending = /pending|await|review/i.test(s(pick(r, "status"), "pending"));
          return (
            <li key={id} className="py-3">
              <div className="flex flex-wrap items-center gap-2">
                <Stamp value={pick(r, "status")} />
                <span className="mono text-sm">{s(pick(r, "tool", "tool_name", "action"))}</span>
                <span className="mono text-xs" style={{ color: "#93A5BB" }}>{dt(pick(r, "created_at"))} · {s(pick(r, "requested_by", "actor", "source"))}</span>
              </div>
              {!!pick(r, "arguments", "args", "payload") && (
                <pre className="mono text-xs p-2 border mt-2 overflow-x-auto whitespace-pre-wrap break-words" style={{ borderColor: "#161C26" }}>
                  {typeof pick(r, "arguments", "args", "payload") === "string"
                    ? s(pick(r, "arguments", "args", "payload"))
                    : JSON.stringify(pick(r, "arguments", "args", "payload"), null, 2)}
                </pre>
              )}
              {pending && mutate && (
                <div className="flex flex-wrap gap-2 mt-2">
                  <input placeholder="Reason (recorded in audit)" aria-label="Decision reason" className="flex-1 min-w-[180px]"
                    value={reason[id] ?? ""} onChange={(e) => setReason({ ...reason, [id]: e.target.value })} />
                  <button className="btn" disabled={busy !== null} aria-label={`Approve ${s(pick(r, "kind", "tool"), "request")}`} onClick={() => decide(id, "approve")}>Approve</button>
                  <button className="btn btn-danger" disabled={busy !== null} aria-label={`Reject ${s(pick(r, "kind", "tool"), "request")}`} onClick={() => decide(id, "reject")}>Reject</button>
                </div>
              )}
              {!pending && !!pick(r, "reason", "decision_reason") &&
                <p className="text-xs mt-1" style={{ color: "#93A5BB" }}>Reason: {s(pick(r, "reason", "decision_reason"))}</p>}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
