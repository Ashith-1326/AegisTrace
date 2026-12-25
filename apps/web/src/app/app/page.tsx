"use client";
import dynamic from "next/dynamic";
import Link from "next/link";
import { api } from "@/lib/api";
import { dt, n, pick, s } from "@/lib/format";
import { asArray, asRec, type Rec } from "@/lib/types";
import { useLoad } from "@/lib/useLoad";
import { Empty, ErrorBanner, Findings, Meter, PageHead, Panel, Skeleton, Stamp } from "@/components/ui";

const RadarCanvas = dynamic(() => import("@/components/RadarCanvas"), { ssr: false });

export default function Overview() {
  const { data, error, loading, reload } = useLoad(() => api<Rec>("/overview"));
  const d = asRec(data);
  const counts = asRec(d.counts);
  const mix = asRec(d.action_mix);
  const latency = asRec(d.latency);
  const usage = asRec(d.usage); const limits = asRec(d.limits);
  const recent = asArray(d.recent_inspections);
  const findings = d.top_findings;
  const allow = n(pick(mix, "allow", "allowed") ?? pick(counts, "allowed", "allow"));
  const redact = n(pick(mix, "redact", "redacted") ?? pick(counts, "redacted", "redact"));
  const block = n(pick(mix, "block", "blocked") ?? pick(counts, "blocked", "block"));
  const total = n(pick(counts, "inspections", "total", "total_inspections"), allow + redact + block);
  const kpis: [string, string, string][] = [
    ["Inspections", total.toLocaleString("en-IN"), "#E6EDF3"],
    ["Allowed", allow.toLocaleString("en-IN"), "#00F0FF"],
    ["Redacted", redact.toLocaleString("en-IN"), "#FFB020"],
    ["Blocked", block.toLocaleString("en-IN"), "#FF2A5F"],
    ["NHIs on scope", s(pick(counts, "nhis", "nhi_count", "identities"), "0"), "#39FF14"],
    ["Open findings", s(pick(counts, "findings", "open_findings"), "0"), "#8B5CF6"],
    ["Latency p50", `${n(pick(latency, "p50", "p50_ms")).toFixed(0)}ms`, "#E6EDF3"],
    ["Latency p95", `${n(pick(latency, "p95", "p95_ms")).toFixed(0)}ms`, "#FFB020"],
  ];
  const usageRows: [string, unknown, unknown][] = [
    ["Inspections", pick(usage, "inspections", "guard_inspections"), pick(limits, "inspections", "guard_inspections")],
    ["NHIs", pick(usage, "nhis"), pick(limits, "nhis")],
    ["API keys", pick(usage, "api_keys"), pick(limits, "api_keys")],
    ["Seats", pick(usage, "members", "seats"), pick(limits, "members", "seats")],
  ].filter((r) => r[1] !== undefined || r[2] !== undefined) as [string, unknown, unknown][];

  return (
    <div>
      <PageHead coord="SYS.01 / OVERVIEW" title="Perimeter overview"
        sub="Live verdict mix, latency and identity risk across your station. Sample sandbox data is disclosed as such in the seed." />
      {error && <ErrorBanner msg={error} retry={reload} />}
      <div className="grid lg:grid-cols-5 gap-4 mt-4">
        <Panel title="Action mix scope" coord="RADAR.01" className="lg:col-span-2 !p-0 overflow-hidden">
          <div className="h-[320px]"><RadarCanvas mini mix={{ allow, redact, block }} /></div>
          <div className="flex gap-4 px-4 py-3 border-t mono text-xs" style={{ borderColor: "#161C26" }}>
            <span style={{ color: "#00F0FF" }}>● ALLOW {allow}</span>
            <span style={{ color: "#FFB020" }}>● REDACT {redact}</span>
            <span style={{ color: "#FF2A5F" }}>● BLOCK {block}</span>
          </div>
        </Panel>
        <Panel title="KPI ledger" coord="LEDGER.01" className="lg:col-span-3">
          {loading ? <Skeleton rows={6} /> : (
            <div className="grid grid-cols-2 md:grid-cols-4">
              {kpis.map(([label, v, c]) => (
                <div key={label} className="p-3 border-b border-r" style={{ borderColor: "#161C26" }}>
                  <div className="micro">{label}</div>
                  <div className="mono text-2xl font-bold mt-1" style={{ color: c }}>{v}</div>
                </div>
              ))}
            </div>
          )}
          {!!usageRows.length && <div className="grid sm:grid-cols-2 gap-4 mt-5">
            {usageRows.map(([label, u, l]) => <Meter key={label} label={label} used={u} limit={l} />)}
          </div>}
          <div className="flex flex-wrap gap-3 mt-5">
            <Link href="/app/firewall#simulate" className="btn">Run simulation</Link>
            <Link href="/app/nhi" className="btn btn-ghost">NHI radar</Link>
            <Link href="/app/audit" className="btn btn-ghost">Verify audit chain</Link>
          </div>
        </Panel>
      </div>
      <div className="grid lg:grid-cols-5 gap-4 mt-4">
        <Panel title="Recent inspections" coord="TRACE.01" className="lg:col-span-3"
          right={<Link href="/app/firewall" className="micro" style={{ color: "#00F0FF" }}>Full ledger →</Link>}>
          {loading ? <Skeleton /> : !recent.length ? <Empty msg="No inspections yet. Run a simulation or call POST /v1/guard/inspect with an API key." /> : (
            <div className="overflow-x-auto"><table>
              <thead><tr><th>Time</th><th>Verdict</th><th>Score</th><th>Direction</th><th>Latency</th><th>Source</th></tr></thead>
              <tbody>{recent.map((r, i) => (
                <tr key={s(r.id, String(i))}>
                  <td className="mono text-xs whitespace-nowrap">{dt(pick(r, "created_at", "timestamp", "at"))}</td>
                  <td><Stamp value={pick(r, "action", "verdict")} /></td>
                  <td className="mono">{n(pick(r, "score", "risk_score")).toFixed(0)}</td>
                  <td className="mono text-xs">{s(pick(r, "direction"))}</td>
                  <td className="mono text-xs">{n(pick(r, "latency_ms", "latency")).toFixed(0)}ms</td>
                  <td className="mono text-xs">{s(pick(r, "source", "actor", "api_key_name"))}</td>
                </tr>))}</tbody>
            </table></div>
          )}
        </Panel>
        <Panel title="Top NHI findings" coord="NHI.01" className="lg:col-span-2"
          right={<Link href="/app/nhi" className="micro" style={{ color: "#00F0FF" }}>Radar →</Link>}>
          {loading ? <Skeleton /> : <Findings items={findings} />}
        </Panel>
      </div>
    </div>
  );
}
