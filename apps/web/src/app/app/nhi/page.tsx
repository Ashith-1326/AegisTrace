"use client";
import { useMemo, useState } from "react";
import { api, errMsg, post } from "@/lib/api";
import { canMutate, dt, n, pick, riskColor, s } from "@/lib/format";
import { asArray, asRec, type Rec } from "@/lib/types";
import { useLoad } from "@/lib/useLoad";
import { Empty, ErrorBanner, Field, Modal, PageHead, Panel, Skeleton, Stamp } from "@/components/ui";
import Approvals from "@/components/Approvals";
import { useSession } from "@/components/Shell";

function BlastGraph({ graph }: { graph: Rec }) {
  const nodes = asArray(graph.nodes); const edges = asArray(graph.edges);
  const [hover, setHover] = useState<string | null>(null);
  const W = 640, H = 420, cx = W / 2, cy = H / 2;
  const pos = useMemo(() => {
    const m = new Map<string, [number, number]>();
    nodes.forEach((node, i) => {
      const id = s(node.id, String(i));
      if (i === 0) { m.set(id, [cx, cy]); return; }
      const ring = 1 + Math.floor((i - 1) / 10);
      const a = ((i - 1) % 10) / 10 * Math.PI * 2 + ring * 0.35;
      const r = Math.min(cx, cy) * (0.42 + ring * 0.26);
      m.set(id, [cx + Math.cos(a) * r * 1.35, cy + Math.sin(a) * r]);
    });
    return m;
  }, [nodes, cx, cy]);
  if (!nodes.length) return <Empty msg="No graph contacts yet. Register NHIs to map blast radius." />;
  return (
    <div>
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label="NHI blast-radius graph">
        {[0.35, 0.65, 0.95].map((f) => (
          <circle key={f} cx={cx} cy={cy} r={Math.min(cx, cy) * f} fill="none" stroke="#161C26" />
        ))}
        {edges.map((e, i) => {
          const a = pos.get(s(pick(e, "source", "from", "source_id")));
          const b = pos.get(s(pick(e, "target", "to", "target_id")));
          if (!a || !b) return null;
          const hot = hover && (s(pick(e, "source", "from", "source_id")) === hover || s(pick(e, "target", "to", "target_id")) === hover);
          return <line key={i} x1={a[0]} y1={a[1]} x2={b[0]} y2={b[1]}
            stroke={hot ? "#FFB020" : "#2A3446"} strokeWidth={hot ? 1.6 : 1} />;
        })}
        {nodes.map((node, i) => {
          const id = s(node.id, String(i)); const p = pos.get(id)!;
          const risk = n(pick(node, "risk_score", "risk"));
          const c = riskColor(risk);
          return (
            <g key={id} onMouseEnter={() => setHover(id)} onMouseLeave={() => setHover(null)} style={{ cursor: "crosshair" }}>
              <rect x={p[0] - 7} y={p[1] - 7} width={14} height={14} fill="#07090D" stroke={c} strokeWidth={hover === id ? 2.4 : 1.4}
                transform={`rotate(45 ${p[0]} ${p[1]})`} />
              <circle cx={p[0]} cy={p[1]} r={2.4} fill={c} />
              <text x={p[0] + 11} y={p[1] + 3} fill={hover === id ? "#E6EDF3" : "#7D8B9F"}
                fontSize={10} fontFamily="ui-monospace, monospace">
                {s(pick(node, "label", "name", "type"), id.slice(0, 8))} · {risk.toFixed(0)}
              </text>
            </g>
          );
        })}
      </svg>
      <div className="flex gap-4 mono text-[11px] flex-wrap">
        <span style={{ color: "#00F0FF" }}>◆ LOW</span><span style={{ color: "#8B5CF6" }}>◆ MED</span>
        <span style={{ color: "#FFB020" }}>◆ HIGH</span><span style={{ color: "#FF2A5F" }}>◆ CRITICAL</span>
        <span style={{ color: "#7D8B9F" }}>Hover a contact to trace its blast edges.</span>
      </div>
    </div>
  );
}

export default function Nhi() {
  const { role } = useSession(); const mutate = canMutate(role);
  const list = useLoad(() => api<unknown>("/nhis"));
  const graph = useLoad(() => api<Rec>("/nhis/graph"));
  const [form, setForm] = useState({ name: "", type: "api_key", owner: "", scopes: "", expires_at: "" });
  const [err, setErr] = useState<string | null>(null);
  const [revoking, setRevoking] = useState<Rec | null>(null);
  const [reason, setReason] = useState("");
  const rows = asArray(list.data);

  async function create() {
    setErr(null);
    try {
      await post("/nhis", { name: form.name, type: form.type, owner: form.owner || undefined,
        scopes: form.scopes ? form.scopes.split(",").map((x) => x.trim()).filter(Boolean) : undefined,
        expires_at: form.expires_at || undefined });
      setForm({ name: "", type: "api_key", owner: "", scopes: "", expires_at: "" });
      void list.reload(); void graph.reload();
    } catch (e) { setErr(errMsg(e)); }
  }
  async function revoke() {
    if (!revoking) return; setErr(null);
    try {
      await post(`/nhis/${s(revoking.id, "")}/revoke`, { reason });
      setRevoking(null); setReason(""); void list.reload(); void graph.reload();
    } catch (e) { setErr(errMsg(e)); }
  }

  return (
    <div>
      <PageHead coord="SYS.03 / NHI RADAR" title="Non-human identities"
        sub="Every service account, token and agent credential on scope — risk-scored, rotation-tracked, revocable with an audited reason." />
      {err && <div className="mb-4"><ErrorBanner msg={err} /></div>}
      <div className="grid lg:grid-cols-5 gap-4">
        <Panel title="Blast-radius graph" coord="GRAPH.01" className="lg:col-span-3">
          {graph.loading ? <Skeleton rows={6} /> : graph.error ? <ErrorBanner msg={graph.error} retry={graph.reload} />
            : <BlastGraph graph={asRec(graph.data)} />}
        </Panel>
        <Panel title="Register NHI" coord="NHI.REG" className="lg:col-span-2">
          <div className="space-y-3">
            <Field label="Name"><input disabled={!mutate} value={form.name} placeholder="ci-deploy-token"
              onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Type"><select disabled={!mutate} value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })}>
                {["api_key", "service_account", "oauth_token", "ssh_key", "agent_credential", "webhook_secret"].map((t) =>
                  <option key={t} value={t}>{t}</option>)}
              </select></Field>
              <Field label="Owner"><input disabled={!mutate} value={form.owner} placeholder="platform-team"
                onChange={(e) => setForm({ ...form, owner: e.target.value })} /></Field>
            </div>
            <Field label="Scopes (comma separated)"><input disabled={!mutate} value={form.scopes} placeholder="deploy:prod, read:logs"
              onChange={(e) => setForm({ ...form, scopes: e.target.value })} /></Field>
            <Field label="Expires"><input type="date" disabled={!mutate} value={form.expires_at}
              onChange={(e) => setForm({ ...form, expires_at: e.target.value })} /></Field>
            <button className="btn w-full" disabled={!mutate || !form.name.trim()} onClick={create}>Put on scope →</button>
            {!mutate && role && <p className="micro" style={{ color: "#FFB020" }}>Read-only role ({role})</p>}
          </div>
        </Panel>
      </div>

      <Panel title="Identity ledger" coord="NHI.02" className="mt-4">
        {list.loading ? <Skeleton /> : list.error ? <ErrorBanner msg={list.error} retry={list.reload} />
          : !rows.length ? <Empty msg="No non-human identities registered yet." /> : (
          <div className="overflow-x-auto"><table>
            <thead><tr><th>Identity</th><th>Type</th><th>Risk</th><th>Findings</th><th>Rotation</th><th>Expires</th><th>Status</th><th /></tr></thead>
            <tbody>{rows.map((r, i) => {
              const risk = n(pick(r, "risk_score", "risk"));
              const findings = asArray(r.findings);
              return <tr key={s(r.id, String(i))}>
                <td><div className="font-semibold">{s(pick(r, "name", "label"))}</div>
                  <div className="mono text-[11px]" style={{ color: "#7D8B9F" }}>{s(pick(r, "owner"))}</div></td>
                <td className="mono text-xs">{s(pick(r, "type", "kind"))}</td>
                <td><span className="mono font-bold" style={{ color: riskColor(risk) }}>{risk.toFixed(0)}</span>
                  <div className="h-[4px] w-16 mt-1" style={{ background: "#161C26" }}>
                    <div className="h-full" style={{ width: `${Math.min(100, risk)}%`, background: riskColor(risk) }} /></div></td>
                <td><div className="flex flex-wrap gap-1">{findings.length
                  ? findings.slice(0, 3).map((f, j) => <Stamp key={j} value={pick(f, "severity", "type")} label={s(pick(f, "type", "severity"))} />)
                  : <span className="mono text-xs" style={{ color: "#39FF14" }}>CLEAN</span>}</div></td>
                <td className="mono text-xs">{s(pick(r, "rotation_status", "rotation"), "") || dt(pick(r, "last_rotated_at", "rotated_at"))}</td>
                <td className="mono text-xs">{dt(pick(r, "expires_at", "expiry"))}</td>
                <td><Stamp value={pick(r, "status")} /></td>
                <td>{mutate && !/revoked|disabled/i.test(s(pick(r, "status"), "")) &&
                  <button className="btn btn-danger !px-2 !py-1" onClick={() => setRevoking(r)}>Revoke</button>}</td>
              </tr>;
            })}</tbody>
          </table></div>)}
      </Panel>

      <Panel title="Approvals queue" coord="APR.01" className="mt-4">
        <Approvals mutate={mutate} />
      </Panel>

      {revoking && (
        <Modal title="Revoke identity" onClose={() => setRevoking(null)}>
          <p className="text-sm" style={{ color: "#B9C6D6" }}>
            Revoking <span className="mono" style={{ color: "#FF2A5F" }}>{s(pick(revoking, "name"))}</span> cuts
            every edge in its blast radius. This is recorded in the audit ledger.
          </p>
          <div className="mt-4"><Field label="Reason (required for audit)">
            <textarea rows={3} autoFocus value={reason} onChange={(e) => setReason(e.target.value)}
              placeholder="e.g. Leaked in CI log, rotating to vault-managed credential" /></Field></div>
          <div className="flex gap-2 mt-4">
            <button className="btn btn-danger flex-1" disabled={!reason.trim()} onClick={revoke}>Confirm revoke</button>
            <button className="btn btn-ghost" onClick={() => setRevoking(null)}>Abort</button>
          </div>
        </Modal>
      )}
    </div>
  );
}
