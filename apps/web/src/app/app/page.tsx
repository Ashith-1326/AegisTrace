"use client";
import dynamic from "next/dynamic";
import Link from "next/link";
import { api } from "@/lib/api";
import { dt, n, pick, s } from "@/lib/format";
import { asArray, asRec, type Rec } from "@/lib/types";
import { useLoad } from "@/lib/useLoad";
import { Empty, ErrorBanner, Findings, Meter, PageHead, Panel, Skeleton, Sparkline, Stamp } from "@/components/ui";

const RadarCanvas = dynamic(() => import("@/components/RadarCanvas"), { ssr: false });

export default function Overview() {
  const { data, error, loading, reload } = useLoad(() => api<Rec>("/overview"));
  const d = asRec(data);
  const counts = asRec(d.counts);
  const mix = asRec(d.action_mix);
  const latency = asRec(d.latency);
  const usage = asRec(d.usage); const limits = asRec(usage.limits);
  const recent = asArray(d.recent_inspections);
  const findings = d.top_findings;
  const rotation = asRec(d.nhi_rotation);
  const trend = asArray(d.nhi_risk_trend);
  const allow = n(mix.ALLOW ?? counts.allowed);
  const redact = n(mix.REDACT ?? counts.redacted);
  const quarantine = n(mix.QUARANTINE ?? counts.quarantined);
  const block = n(mix.BLOCK ?? counts.blocked);
  const total = n(counts.inspections_24h, allow + redact + quarantine + block);
  const ms = (v: unknown) => `${n(v).toFixed(n(v) < 10 ? 2 : 0)}ms`;
  const kpis: [string, string, string][] = [
    ["Inspections 24h", total.toLocaleString("en-IN"), "#E6EDF3"],
    ["Allowed", allow.toLocaleString("en-IN"), "#00F0FF"],
    ["Redacted", redact.toLocaleString("en-IN"), "#FFB020"],
    ["Quarantined", quarantine.toLocaleString("en-IN"), "#A78BFA"],
    ["Blocked", block.toLocaleString("en-IN"), "#FF2A5F"],
    ["NHIs on scope", n(counts.nhis).toLocaleString("en-IN"), "#39FF14"],
    ["Critical NHIs", n(counts.nhi_critical).toLocaleString("en-IN"), "#FF2A5F"],
    ["Pending approvals", n(counts.pending_approvals).toLocaleString("en-IN"), "#FFB020"],
    ["Latency p50", ms(latency.p50_ms), "#E6EDF3"],
    ["Latency p95", ms(latency.p95_ms), "#FFB020"],
  ];
  const usageRows: [string, unknown, unknown][] = [
    ["Inspected requests (month)", usage.inspected_requests, limits.inspected_requests],
    ["Protected NHIs", usage.protected_nhis, limits.protected_nhis],
    ["Seats", usage.seats, limits.seats],
  ];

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
            <span style={{ color: "#A78BFA" }}>● QUARANTINE {quarantine}</span>
            <span style={{ color: "#FF2A5F" }}>● BLOCK {block}</span>
          </div>
        </Panel>
        <Panel title="KPI ledger" coord="LEDGER.01" className="lg:col-span-3">
          {loading ? <Skeleton rows={6} /> : (
            <div className="grid grid-cols-2 md:grid-cols-5">
              {kpis.map(([label, v, c]) => (
                <div key={label} className="p-3 border-b border-r" style={{ borderColor: "#161C26" }}>
                  <div className="micro">{label}</div>
                  <div className="mono text-2xl font-bold mt-1" style={{ color: c }}>{v}</div>
                </div>
              ))}
            </div>
          )}
          <div className="grid sm:grid-cols-3 gap-4 mt-5">
            {usageRows.map(([label, u, l]) => <Meter key={label} label={label} used={u} limit={l} />)}
          </div>
          <div className="flex flex-wrap gap-3 mt-5">
            <Link href="/app/firewall#simulate" className="btn">Run simulation</Link>
            <Link href="/app/nhi" className="btn btn-ghost">NHI radar</Link>
            <Link href="/app/audit" className="btn btn-ghost">Verify audit chain</Link>
          </div>
        </Panel>
      </div>
      <div className="grid lg:grid-cols-5 gap-4 mt-4">
        <Panel title="NHI rotation posture" coord="NHI.ROT" className="lg:col-span-2"
          right={<Link href="/app/nhi" className="micro" style={{ color: "#00F0FF" }}>Radar →</Link>}>
          {loading ? <Skeleton rows={3} /> : (
            <div className="grid grid-cols-2 gap-2">
              {([["ok", "Rotation OK", "#39FF14"], ["due_soon", "Due soon", "#FFB020"],
                 ["overdue", "Overdue", "#FF2A5F"], ["never_rotated", "Never rotated", "#FF2A5F"]] as const)
                .map(([key, label, c]) => (
                  <div key={key} className="border p-3" style={{ borderColor: "#161C26" }}>
                    <div className="micro">{label}</div>
                    <div className="mono text-2xl font-bold mt-1" style={{ color: c }}>
                      {n(rotation[key]).toLocaleString("en-IN")}</div>
                  </div>
                ))}
            </div>)}
        </Panel>
        <Panel title="NHI average risk — 14 days" coord="NHI.TREND" className="lg:col-span-3"
          right={<Link href="/app/nhi" className="micro" style={{ color: "#00F0FF" }}>Full trend →</Link>}>
          {loading ? <Skeleton rows={3} /> : !trend.length
            ? <Empty msg="No daily risk snapshots yet. They are recorded on overview loads and NHI changes." />
            : <>
                <Sparkline label="NHI average risk trend" values={trend.map((r) => n(r.avg_risk))} />
                <div className="flex justify-between mono text-[11px]" style={{ color: "#93A5BB" }}>
                  <span>{s(trend[0]?.date)}</span>
                  <span>avg {n(trend[trend.length - 1]?.avg_risk).toFixed(1)} · max {n(trend[trend.length - 1]?.max_risk).toFixed(0)}</span>
                  <span>{s(trend[trend.length - 1]?.date)}</span>
                </div>
              </>}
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
                  <td className="mono text-xs">{n(r.latency_ms).toFixed(1)}ms</td>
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
