"use client";
import { useMemo, useState } from "react";
import { api, errMsg, post } from "@/lib/api";
import { canMutate, dt, findingLabel, n, pick, riskColor, riskLabel, roleAtLeast, s } from "@/lib/format";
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
  if (!nodes.length) return <Empty msg="No credentials yet. Add one to see what it could reach if it leaked." />;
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
              <text x={p[0] + 11} y={p[1] + 3} fill={hover === id ? "#E6EDF3" : "#93A5BB"}
                fontSize={10} fontFamily="ui-monospace, monospace">
                {s(pick(node, "label", "name", "type"), id.slice(0, 8))}
              </text>
            </g>
          );
        })}
      </svg>
      <p className="text-sm" style={{ color: "#93A5BB" }}>
        Grey is fine, amber needs a look, crimson is critical. Hover a credential to see what it can reach.
      </p>
    </div>
  );
}


const ROTATION_LABEL: Record<string, string> = {
  ok: "Up to date", due_soon: "Rotation due soon", overdue: "Rotation overdue", never_rotated: "Never rotated",
};

function RiskTrend({ items }: { items: Rec[] }) {
  const pts = items
    .map((r) => ({ date: s(r.date, ""), avg: n(r.avg_risk), max: n(r.max_risk), total: n(r.total_nhis) }))
    .filter((r) => r.date);
  if (!pts.length)
    return <Empty msg="No risk snapshots yet. Snapshots are recorded daily and on every NHI change; check back after registering identities." />;
  const W = 640, H = 180, pad = 28;
  const x = (i: number) => pad + (pts.length === 1 ? (W - 2 * pad) / 2 : (i / (pts.length - 1)) * (W - 2 * pad));
  const y = (v: number) => H - pad - (Math.max(0, Math.min(100, v)) / 100) * (H - 2 * pad);
  const line = (key: "avg" | "max") => pts.map((r, i) => `${x(i)},${y(r[key])}`).join(" ");
  const last = pts[pts.length - 1]!;
  return (
    <div>
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img"
        aria-label={`NHI risk trend, ${pts.length} daily snapshots. Latest average risk ${last.avg.toFixed(1)}, maximum ${last.max.toFixed(0)}, across ${last.total} identities.`}>
        {[0, 25, 50, 75, 100].map((v) => (
          <g key={v}>
            <line x1={pad} x2={W - pad} y1={y(v)} y2={y(v)} stroke="#161C26" />
            <text x={4} y={y(v) + 3} fill="#93A5BB" fontSize={9} fontFamily="ui-monospace, monospace">{v}</text>
          </g>
        ))}
        <polyline points={line("max")} fill="none" stroke="#FF2A5F" strokeWidth={1.4} strokeDasharray="4 3" />
        <polyline points={line("avg")} fill="none" stroke="#93A5BB" strokeWidth={2} />
        {pts.map((r, i) => (
          <g key={r.date + i}>
            <circle cx={x(i)} cy={y(r.avg)} r={3} fill="#93A5BB">
              <title>{`${r.date}: avg ${r.avg.toFixed(1)}, max ${r.max.toFixed(0)}, ${r.total} NHIs`}</title>
            </circle>
            <circle cx={x(i)} cy={y(r.max)} r={2.4} fill="#FF2A5F" />
          </g>
        ))}
        <text x={pad} y={H - 8} fill="#93A5BB" fontSize={9} fontFamily="ui-monospace, monospace">{pts[0]!.date}</text>
        <text x={W - pad} y={H - 8} textAnchor="end" fill="#93A5BB" fontSize={9} fontFamily="ui-monospace, monospace">{last.date}</text>
      </svg>
      <p className="text-sm" style={{ color: "#93A5BB" }}>
        Average risk {last.avg.toFixed(1)}, worst credential {last.max.toFixed(0)} · {pts.length} daily snapshot{pts.length === 1 ? "" : "s"}, revoked credentials excluded.
      </p>
    </div>
  );
}

export default function Nhi() {
  const { role } = useSession(); const mutate = canMutate(role);
  const canLead = roleAtLeast(role, "secops_lead");
  const list = useLoad(() => api<Rec>("/nhis"));
  const graph = useLoad(() => api<Rec>("/nhis/graph"));
  const trend = useLoad(() => api<Rec>("/nhis/risk-trend?days=30"));
  const [form, setForm] = useState({ name: "", kind: "api_key", provider: "", owner: "",
    privilege_level: "standard", scopes: "", rotation_interval_days: "90", expires_at: "" });
  const [err, setErr] = useState<string | null>(null);
  const [revoking, setRevoking] = useState<Rec | null>(null);
  const [reason, setReason] = useState("");
  const rows = asArray(list.data);
  const rotation = asRec(asRec(list.data?.summary).rotation);
  const trendRotation = asRec(trend.data?.rotation_summary);

  async function create() {
    setErr(null);
    try {
      await post("/nhis", { name: form.name, kind: form.kind,
        provider: form.provider || undefined, owner: form.owner || undefined,
        privilege_level: form.privilege_level,
        scopes: form.scopes ? form.scopes.split(",").map((x) => x.trim()).filter(Boolean) : [],
        rotation_interval_days: Number(form.rotation_interval_days) || 90,
        expires_at: form.expires_at ? new Date(form.expires_at).toISOString() : undefined });
      setForm({ name: "", kind: "api_key", provider: "", owner: "", privilege_level: "standard",
        scopes: "", rotation_interval_days: "90", expires_at: "" });
      void list.reload(); void graph.reload(); void trend.reload();
    } catch (e) { setErr(errMsg(e)); }
  }
  async function revoke() {
    if (!revoking) return; setErr(null);
    try {
      await post(`/nhis/${s(revoking.id, "")}/revoke`, { confirm: true, reason });
      setRevoking(null); setReason(""); void list.reload(); void graph.reload(); void trend.reload();
    } catch (e) { setErr(errMsg(e)); }
  }

  return (
    <div>
      <PageHead title="Keys & identities"
        sub="API keys, service accounts and agent credentials. The ones that need you are at the top, in plain English." />
      {err && <div className="mb-4"><ErrorBanner msg={err} /></div>}
      {!list.loading && rows.length > 0 && (
        <p className="text-lg mb-4">
          {rows.filter((r) => n(pick(r, "risk_score", "risk")) >= 50 && !/revoked/i.test(s(pick(r, "status"), ""))).length > 0
            ? <><span className="font-semibold" style={{ color: "#FFB020" }}>
                {rows.filter((r) => n(pick(r, "risk_score", "risk")) >= 50 && !/revoked/i.test(s(pick(r, "status"), ""))).length} of {rows.length} credentials need attention.</span>
              <span style={{ color: "#93A5BB" }}> Start with the first one below.</span></>
            : <span style={{ color: "#93A5BB" }}>All {rows.length} credentials look fine right now.</span>}
        </p>
      )}
      <details className="calm panel px-5 py-2 mb-4">
        <summary>Blast-radius graph & add a credential</summary>
      <div className="grid lg:grid-cols-5 gap-4 pb-5 pt-2">
        <Panel title="If a key leaks, what can it reach?" className="lg:col-span-3">
          {graph.loading ? <Skeleton rows={6} /> : graph.error ? <ErrorBanner msg={graph.error} retry={graph.reload} />
            : <BlastGraph graph={asRec(graph.data)} />}
        </Panel>
        <Panel title="Add a credential" className="lg:col-span-2">
          <div className="space-y-3">
            <Field label="Name"><input disabled={!mutate} value={form.name} placeholder="ci-deploy-token"
              onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Kind"><select disabled={!mutate} value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>
                {["api_key", "service_account", "oauth_token", "ci_secret"].map((t) =>
                  <option key={t} value={t}>{t}</option>)}
              </select></Field>
              <Field label="Provider"><input disabled={!mutate} value={form.provider} placeholder="aws / github / internal"
                onChange={(e) => setForm({ ...form, provider: e.target.value })} /></Field>
              <Field label="Owner"><input disabled={!mutate} value={form.owner} placeholder="platform-team"
                onChange={(e) => setForm({ ...form, owner: e.target.value })} /></Field>
              <Field label="Privilege"><select disabled={!mutate} value={form.privilege_level}
                onChange={(e) => setForm({ ...form, privilege_level: e.target.value })}>
                {["low", "standard", "admin", "owner"].map((t) => <option key={t} value={t}>{t}</option>)}
              </select></Field>
            </div>
            <Field label="Scopes (comma separated)"><input disabled={!mutate} value={form.scopes} placeholder="deploy:prod, read:logs"
              onChange={(e) => setForm({ ...form, scopes: e.target.value })} /></Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Rotation interval (days)"><input type="number" min={1} max={3650} disabled={!mutate}
                value={form.rotation_interval_days}
                onChange={(e) => setForm({ ...form, rotation_interval_days: e.target.value })} /></Field>
              <Field label="Expires"><input type="date" disabled={!mutate} value={form.expires_at}
                onChange={(e) => setForm({ ...form, expires_at: e.target.value })} /></Field>
            </div>
            <button className="btn w-full" disabled={!mutate || !form.name.trim()} onClick={create}>Add credential</button>
            {!mutate && role && <p className="text-sm" style={{ color: "#FFB020" }}>Your role ({role}) is read-only.</p>}
          </div>
        </Panel>
      </div>
      </details>

      <details className="calm panel px-5 py-2 mt-4">
        <summary>Risk trend & rotation</summary>
        <div className="pb-5 pt-2">
        {trend.loading ? <Skeleton rows={5} /> : trend.error ? <ErrorBanner msg={trend.error} retry={trend.reload} /> : (
          <div className="grid lg:grid-cols-4 gap-4">
            <div className="lg:col-span-3"><RiskTrend items={asArray(trend.data?.items)} /></div>
            <div className="space-y-2" aria-label="Rotation summary">
              {(["ok", "due_soon", "overdue", "never_rotated"] as const).map((state) => (
                <div key={state} className="flex items-center justify-between gap-2 border px-3 py-2" style={{ borderColor: "#161C26" }}>
                  <Stamp value={state} label={ROTATION_LABEL[state]} />
                  <span className="mono text-lg font-bold">
                    {n(pick(trendRotation, state) ?? pick(rotation, state)).toLocaleString("en-IN")}</span>
                </div>
              ))}
              <p className="text-xs" style={{ color: "#93A5BB" }}>
                Counts exclude revoked identities. Due-soon window is the last third of each
                identity&apos;s rotation interval (max 30 days).
              </p>
            </div>
          </div>)}
        </div>
      </details>

      <Panel title="Your credentials" className="mt-4">
        {list.loading ? <Skeleton /> : list.error ? <ErrorBanner msg={list.error} retry={list.reload} />
          : !rows.length ? <Empty msg="No credentials registered yet. Add one above to start tracking it." /> : (
          <ul className="divide-y" style={{ borderColor: "#161C26" }}>
            {[...rows]
              .sort((a, b) => n(pick(b, "risk_score", "risk")) - n(pick(a, "risk_score", "risk")))
              .map((r, i) => {
              const risk = n(pick(r, "risk_score", "risk"));
              const findings = asArray(r.findings);
              const revoked = /revoked|disabled/i.test(s(pick(r, "status"), ""));
              return (
                <li key={s(r.id, String(i))} className="py-4 flex flex-wrap items-start gap-x-4 gap-y-3">
                  <div className="flex-1 min-w-[220px]">
                    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                      <span className="text-base font-semibold">{s(pick(r, "name", "label"))}</span>
                      <span className="text-sm font-medium" style={{ color: riskColor(risk) }}>
                        {revoked ? "Revoked" : riskLabel(risk)}</span>
                      <span className="text-xs" style={{ color: "#93A5BB" }}>risk {risk.toFixed(0)}/100</span>
                    </div>
                    <p className="text-sm mt-1" style={{ color: "#93A5BB" }}>
                      {s(pick(r, "kind", "type")).replace(/_/g, " ")}
                      {pick(r, "provider") ? ` · ${s(pick(r, "provider"))}` : ""}
                      {pick(r, "owner") ? ` · owner ${s(pick(r, "owner"))}` : ""}
                      {" · "}{ROTATION_LABEL[s(pick(r, "rotation_state"), "")] ?? "rotation unknown"}
                      {r.rotation_due_at && !revoked ? ` (due ${dt(r.rotation_due_at)})` : ""}
                      {pick(r, "expires_at", "expiry") ? ` · expires ${dt(pick(r, "expires_at", "expiry"))}` : ""}
                    </p>
                    {findings.length > 0 && (
                      <p className="text-sm mt-1" style={{ color: "#B9C6D6" }}>
                        Why: {findings.slice(0, 3).map((f) => findingLabel(pick(f, "type", "severity"))).join(", ")}
                        {findings.length > 3 ? `, and ${findings.length - 3} more` : ""}
                      </p>
                    )}
                  </div>
                  {canLead && !revoked && (
                    <button className={risk >= 50 ? "btn btn-danger" : "btn btn-ghost"}
                      aria-label={`Request revocation of ${s(pick(r, "name"))}`}
                      onClick={() => setRevoking(r)}>
                      {risk >= 80 ? "Revoke now" : "Revoke"}
                    </button>)}
                </li>
              );
            })}
          </ul>)}
      </Panel>

      <Panel title="Approvals waiting" className="mt-4">
        <Approvals mutate={canLead} />
      </Panel>

      {revoking && (
        <Modal title="Revoke this credential?" onClose={() => setRevoking(null)}>
          <p className="text-sm" style={{ color: "#B9C6D6" }}>
            Requesting revocation of <span className="mono" style={{ color: "#FF2A5F" }}>{s(pick(revoking, "name"))}</span> puts
            it into the approval queue; on approval it is marked revoked and the org revocation
            webhook is attempted. AegisTrace cannot revoke the credential inside the provider for you.
          </p>
          <div className="mt-4"><Field label="Reason (required for audit)">
            <textarea rows={3} autoFocus value={reason} onChange={(e) => setReason(e.target.value)}
              placeholder="e.g. Leaked in CI log, rotating to vault-managed credential" /></Field></div>
          <div className="flex gap-2 mt-4">
            <button className="btn btn-danger flex-1" disabled={!reason.trim()} onClick={revoke}>Request revocation</button>
            <button className="btn btn-ghost" onClick={() => setRevoking(null)}>Abort</button>
          </div>
        </Modal>
      )}
    </div>
  );
}
