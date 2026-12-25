"use client";
import { useState } from "react";
import { api, errMsg, post } from "@/lib/api";
import { dt, n, pick, roleAtLeast, s, trunc } from "@/lib/format";
import { asArray, asRec, type Rec } from "@/lib/types";
import { useLoad } from "@/lib/useLoad";
import { Empty, ErrorBanner, Field, PageHead, Panel, Skeleton, Stamp } from "@/components/ui";
import { useSession } from "@/components/Shell";

const FRAMEWORKS = ["soc2", "iso27001"];

export default function Audit() {
  const { role } = useSession(); const canAudit = roleAtLeast(role, "auditor");
  const ledger = useLoad(() => api<unknown>("/audit?limit=100"));
  const [verify, setVerify] = useState<Rec | null>(null);
  const [verifyErr, setVerifyErr] = useState<string | null>(null);
  const [framework, setFramework] = useState("soc2");
  const [bundle, setBundle] = useState<string | null>(null);
  const [evErr, setEvErr] = useState<string | null>(null);
  const [paste, setPaste] = useState("");
  const [evVerify, setEvVerify] = useState<Rec | null>(null);
  const rows = asArray(ledger.data);

  async function runVerify() {
    setVerifyErr(null);
    try { setVerify(asRec(await api("/audit/verify"))); }
    catch (e) { setVerifyErr(errMsg(e)); }
  }
  async function exportBundle() {
    setEvErr(null);
    try {
      const data = await post<unknown>("/evidence/export", { framework });
      const text = JSON.stringify(data, null, 2);
      setBundle(text);
      const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
      const a = document.createElement("a");
      a.href = url; a.download = `aegistrace-evidence-${framework}.json`; a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) { setEvErr(errMsg(e)); }
  }
  async function verifyBundle() {
    setEvErr(null); setEvVerify(null);
    let parsed: unknown;
    try { parsed = JSON.parse(paste); }
    catch { setEvErr("Pasted bundle is not valid JSON."); return; }
    try { setEvVerify(asRec(await post("/evidence/verify", { bundle: parsed }))); }
    catch (e) {
      try { setEvVerify(asRec(await post("/evidence/verify", parsed as Rec))); }
      catch { setEvErr(errMsg(e)); }
    }
  }
  const valid = verify && (verify.valid === true || /valid|ok|intact/i.test(s(pick(verify, "status", "result"), "")));
  const evValid = evVerify && (evVerify.valid === true || /valid|ok|intact/i.test(s(pick(evVerify, "status", "result"), "")));

  return (
    <div>
      <PageHead showCoord coord="SYS.05 / AUDIT" title="Hash-chained ledger"
        sub="Every verdict, revocation and policy change links prev → curr. Break one link and verification screams." />
      <Panel showCoord title="Chain integrity" coord="CHAIN.01"
        right={<button className="btn" disabled={!canAudit} onClick={runVerify}>Verify chain →</button>}>
        {verifyErr && <ErrorBanner msg={verifyErr} />}
        {!verify ? <p className="text-sm" style={{ color: "#93A5BB" }}>
          Run verification to recompute every hash link server-side and confirm the ledger is intact.
          {!canAudit && role ? ` Verification needs auditor or above (you are ${role}).` : ""}</p>
        : (
          <div className="flex flex-wrap items-center gap-4">
            <span className="mono px-3 py-1.5 text-xs uppercase tracking-[.18em] border"
              style={valid ? { color: "#39FF14", borderColor: "#39FF14", background: "rgba(57,255,20,.08)" }
                           : { color: "#FF2A5F", borderColor: "#FF2A5F", background: "rgba(255,42,95,.08)" }}>
              {valid ? "✓ Chain valid" : "✕ Chain broken"}
            </span>
            <span className="mono text-xs" style={{ color: "#93A5BB" }}>
              entries checked: {s(pick(verify, "entries_checked", "checked", "count"), String(rows.length))}
              {!!pick(verify, "broken_at", "first_broken") && ` · first broken link: ${s(pick(verify, "broken_at", "first_broken"))}`}
            </span>
            {!!pick(verify, "detail", "message") && <span className="text-sm">{s(pick(verify, "detail", "message"))}</span>}
          </div>
        )}
      </Panel>

      <Panel showCoord title="Ledger entries" coord="CHAIN.02" className="mt-4">
        {ledger.loading ? <Skeleton rows={6} /> : ledger.error ? <ErrorBanner msg={ledger.error} retry={ledger.reload} />
          : !rows.length ? <Empty msg="Ledger is empty. Actions in this console will chain here." /> : (
          <div className="overflow-x-auto"><table>
            <thead><tr><th>#</th><th>Time</th><th>Event</th><th>Actor</th><th>Hash link prev → curr</th></tr></thead>
            <tbody>{rows.map((r, i) => (
              <tr key={s(r.id, String(i))}>
                <td className="mono text-xs">{s(pick(r, "seq", "sequence"), String(rows.length - i))}</td>
                <td className="mono text-xs whitespace-nowrap">{dt(pick(r, "created_at", "timestamp"))}</td>
                <td><Stamp value={pick(r, "action", "event", "type")} label={s(pick(r, "action", "event", "type"))} />
                  {!!r.detail && Object.keys(asRec(r.detail)).length > 0 &&
                    <div className="mono text-[11px] mt-1 break-all" style={{ color: "#93A5BB" }}>{JSON.stringify(r.detail)}</div>}</td>
                <td className="mono text-xs">{s(pick(r, "actor", "actor_email", "user"))}</td>
                <td className="mono text-[11px] whitespace-nowrap">
                  <span style={{ color: "#93A5BB" }}>{trunc(pick(r, "prev_hash", "previous_hash"), 10)}</span>
                  <span style={{ color: "#00F0FF" }}> → </span>
                  <span style={{ color: "#39FF14" }}>{trunc(pick(r, "hash", "curr_hash", "current_hash", "entry_hash"), 10)}</span>
                </td>
              </tr>))}</tbody>
          </table></div>)}
      </Panel>

      <div className="grid lg:grid-cols-2 gap-4 mt-4" id="evidence">
        <Panel showCoord title="Evidence export" coord="EVD.01">
          <Field label="Framework">
            <select value={framework} onChange={(e) => setFramework(e.target.value)}>
              {FRAMEWORKS.map((f) => <option key={f} value={f}>{f.toUpperCase()}</option>)}
            </select>
          </Field>
          <button className="btn mt-4" disabled={!canAudit} onClick={exportBundle}>Export JSON bundle ↓</button>
          {!canAudit && role && <p className="micro mt-2" style={{ color: "#FFB020" }}>Evidence export needs auditor or above (you are {role}).</p>}
          {bundle && <pre className="mono text-[11px] p-3 border mt-4 max-h-56 overflow-auto whitespace-pre-wrap break-words"
            style={{ borderColor: "#161C26", color: "#93A5BB" }}>{bundle.slice(0, 4000)}{bundle.length > 4000 ? "\n…" : ""}</pre>}
        </Panel>
        <Panel showCoord title="Verify a bundle" coord="EVD.02">
          <Field label="Paste bundle JSON (or upload)">
            <textarea rows={5} value={paste} onChange={(e) => setPaste(e.target.value)} className="mono text-xs"
              placeholder='{"framework":"soc2","entries":[…],"signature":"…"}' />
          </Field>
          <input type="file" accept="application/json" className="mt-2 !w-auto text-xs" aria-label="Upload evidence bundle"
            onChange={async (e) => { const f = e.target.files?.[0]; if (f) setPaste(await f.text()); }} />
          <button className="btn mt-3" disabled={!paste.trim()} onClick={verifyBundle}>Verify bundle →</button>
          {evVerify && <div className="mt-3 flex items-center gap-3">
            <span className="mono px-3 py-1.5 text-xs uppercase tracking-[.18em] border"
              style={evValid ? { color: "#39FF14", borderColor: "#39FF14" } : { color: "#FF2A5F", borderColor: "#FF2A5F" }}>
              {evValid ? "✓ Bundle valid" : "✕ Bundle invalid"}</span>
            <span className="mono text-xs" style={{ color: "#93A5BB" }}>
              {s(pick(evVerify, "detail", "message"), "")} entries: {n(pick(evVerify, "entries_checked", "count")) || "—"}</span>
          </div>}
        </Panel>
      </div>
      {evErr && <div className="mt-4"><ErrorBanner msg={evErr} /></div>}
    </div>
  );
}
