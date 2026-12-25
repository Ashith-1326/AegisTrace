"use client";
import { useEffect, useState } from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { api } from "@/lib/api";
import { dt, findingLabel, n, pick, s, verdictHeadline } from "@/lib/format";
import { asArray, asRec, type Rec } from "@/lib/types";
import { useLoad } from "@/lib/useLoad";
import { CopyBtn, Empty, ErrorBanner, Findings, Meter, Panel, Skeleton, Sparkline, Stamp } from "@/components/ui";

const RadarCanvas = dynamic(() => import("@/components/RadarCanvas"), { ssr: false });

const CONNECT_SNIPPET = `curl -X POST https://YOUR-API-HOST/v1/guard/inspect \\
  -H "Authorization: Bearer at_live_YOUR_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"input": "the prompt to check", "direction": "input"}'`;

const CHECKLIST: [string, string, string][] = [
  ["prompt", "Try a blocked prompt", "/app/firewall#simulate"],
  ["keys", "Check your risky keys", "/app/nhi"],
  ["audit", "Verify the audit chain", "/app/audit"],
];

export default function Overview() {
  const { data, error, loading, reload } = useLoad(() => api<Rec>("/overview"));
  const [done, setDone] = useState<Record<string, boolean>>({});
  useEffect(() => {
    try { setDone(JSON.parse(localStorage.getItem("aegis-checklist") || "{}")); } catch { /* fresh start */ }
  }, []);
  const toggleCheck = (id: string) => {
    const next = { ...done, [id]: !done[id] };
    setDone(next);
    try { localStorage.setItem("aegis-checklist", JSON.stringify(next)); } catch { /* private mode */ }
  };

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
  const critical = n(counts.nhi_critical);
  const pending = n(counts.pending_approvals);
  const rotationDue = n(rotation.overdue) + n(rotation.never_rotated);
  const attention = critical + pending + rotationDue;
  const riskyKeys = critical + rotationDue;
  const events = recent.filter((r) => /BLOCK|REDACT|QUARANTINE/.test(s(r.action, ""))).slice(0, 5);
  const ms = (v: unknown) => `${n(v).toFixed(n(v) < 10 ? 2 : 0)}ms`;
  const kpis: [string, string][] = [
    ["Checked (24h)", total.toLocaleString("en-IN")],
    ["Allowed", allow.toLocaleString("en-IN")],
    ["Redacted", redact.toLocaleString("en-IN")],
    ["Held for review", quarantine.toLocaleString("en-IN")],
    ["Blocked", block.toLocaleString("en-IN")],
    ["Keys & identities", n(counts.nhis).toLocaleString("en-IN")],
    ["Critical identities", critical.toLocaleString("en-IN")],
    ["Pending approvals", pending.toLocaleString("en-IN")],
    ["Typical check time", ms(latency.p50_ms)],
    ["Slowest checks (p95)", ms(latency.p95_ms)],
  ];
  const usageRows: [string, unknown, unknown][] = [
    ["Inspected requests (month)", usage.inspected_requests, limits.inspected_requests],
    ["Protected identities", usage.protected_nhis, limits.protected_nhis],
    ["Seats", usage.seats, limits.seats],
  ];
  const actions: { title: string; body: string; href: string; cta: string; urgent?: boolean }[] = [];
  if (riskyKeys > 0) actions.push({
    title: `${riskyKeys} key${riskyKeys === 1 ? "" : "s"} need${riskyKeys === 1 ? "s" : ""} attention`,
    body: "Some credentials are critical, exposed, or overdue for rotation. Review them and rotate or revoke.",
    href: "/app/nhi", cta: "Review keys", urgent: critical > 0,
  });
  if (pending > 0) actions.push({
    title: `${pending} approval${pending === 1 ? "" : "s"} waiting`,
    body: "An agent asked to do something that needs a human yes or no.",
    href: "/app/policies", cta: "Review approvals", urgent: true,
  });
  actions.push({
    title: "Verify nothing was tampered with",
    body: "Check the audit chain and export signed evidence for compliance.",
    href: "/app/audit", cta: "Verify audit",
  });
  if (!riskyKeys && !pending) actions.push({
    title: "Try the firewall",
    body: "Paste a prompt with a fake secret or a jailbreak and watch it get stopped.",
    href: "/app/firewall#simulate", cta: "Check a prompt",
  });

  return (
    <div>
      <h1 className="sr-only">Overview</h1>
      {error && <ErrorBanner msg={error} retry={reload} />}

      {/* The one thing to read: am I safe right now? */}
      <section className="panel p-5 sm:p-7" aria-live="polite">
        {loading ? <Skeleton rows={3} /> : (
          <>
            <p className="text-3xl sm:text-4xl font-bold leading-tight"
              style={{ color: attention > 0 ? "#FFB020" : "#E6EDF3" }}>
              {attention > 0
                ? `${attention} thing${attention === 1 ? "" : "s"} need${attention === 1 ? "s" : ""} your attention`
                : "You're protected"}
            </p>
            <p className="text-base mt-2 max-w-2xl" style={{ color: "#93A5BB" }}>
              {attention > 0
                ? "The firewall is running. The items below are the ones worth your time — everything else is handled."
                : "The firewall is running and nothing needs you right now. Blocked and redacted traffic is handled automatically."}
            </p>
            <div className="grid grid-cols-3 gap-3 sm:gap-6 mt-6 max-w-xl">
              <div>
                <div className="text-3xl font-bold" style={{ color: block > 0 ? "#FF2A5F" : "#E6EDF3" }}>
                  {block.toLocaleString("en-IN")}</div>
                <div className="text-sm mt-1" style={{ color: "#93A5BB" }}>blocked today</div>
              </div>
              <div>
                <div className="text-3xl font-bold" style={{ color: riskyKeys > 0 ? "#FFB020" : "#E6EDF3" }}>
                  {riskyKeys.toLocaleString("en-IN")}</div>
                <div className="text-sm mt-1" style={{ color: "#93A5BB" }}>risky keys</div>
              </div>
              <div>
                <div className="text-3xl font-bold" style={{ color: "#39FF14" }}>On</div>
                <div className="text-sm mt-1" style={{ color: "#93A5BB" }}>firewall status</div>
              </div>
            </div>
          </>
        )}
      </section>

      {/* What to do next */}
      <h2 className="text-xl font-semibold mt-8 mb-3">What to do next</h2>
      <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {actions.map((a) => (
          <section key={a.title} className="panel p-5 flex flex-col">
            <h3 className="text-base font-semibold" style={a.urgent ? { color: "#FFB020" } : undefined}>{a.title}</h3>
            <p className="text-sm mt-2 flex-1" style={{ color: "#93A5BB" }}>{a.body}</p>
            <Link href={a.href} className={a.urgent ? "btn mt-4" : "btn btn-ghost mt-4"}>{a.cta}</Link>
          </section>
        ))}
      </div>

      <div className="grid lg:grid-cols-2 gap-4 mt-4">
        {/* First-time checklist */}
        <Panel title="New here? Start with these three">
          <ul className="space-y-1">
            {CHECKLIST.map(([id, label, href]) => (
              <li key={id} className="flex items-center gap-3 min-h-[44px]">
                <input type="checkbox" checked={Boolean(done[id])} onChange={() => toggleCheck(id)}
                  aria-label={`Mark done: ${label}`} className="!w-5 !min-h-0 h-5 shrink-0" />
                <Link href={href} className="text-base underline-offset-4 hover:underline"
                  style={done[id] ? { color: "#93A5BB", textDecoration: "line-through" } : undefined}>
                  {label}</Link>
              </li>
            ))}
          </ul>
          <p className="text-sm mt-2" style={{ color: "#93A5BB" }}>
            Tick them off as you go — it takes about two minutes total.
          </p>
        </Panel>

        {/* Recent events in plain English */}
        <Panel title="Recently stopped" right={
          <Link href="/app/firewall" className="text-sm underline-offset-4 hover:underline" style={{ color: "#B9C6D6" }}>
            See all checks</Link>}>
          {loading ? <Skeleton /> : !events.length
            ? <Empty msg="Nothing blocked or redacted recently. When the firewall stops something, it will show up here in plain English." />
            : (
              <ul className="divide-y" style={{ borderColor: "#161C26" }}>
                {events.map((r, i) => {
                  const f = asArray(r.findings)[0];
                  return (
                    <li key={s(r.id, String(i))} className="py-3">
                      <p className="text-base font-medium">{verdictHeadline(r.action, r.findings)}</p>
                      <p className="text-sm mt-0.5" style={{ color: "#93A5BB" }}>
                        {f ? `${findingLabel(pick(f, "type"))} · ` : ""}
                        {s(r.direction, "input") === "output" ? "in a model reply" : "in a prompt"}
                        {" · "}{dt(r.created_at)}
                      </p>
                    </li>
                  );
                })}
              </ul>
            )}
        </Panel>
      </div>

      {/* Connect your app */}
      <Panel title="Connect your app" className="mt-4">
        <ol className="list-decimal ml-5 space-y-2 text-base">
          <li>Create an API key in <Link href="/app/firewall#keys" className="underline underline-offset-4">Firewall → API keys</Link> and copy it once.</li>
          <li>Before sending a prompt to your model, call the guard and only continue if it says <span className="mono text-sm">ALLOW</span> (or use the redacted text it returns).</li>
        </ol>
        <div className="flex justify-end mt-3"><CopyBtn text={CONNECT_SNIPPET} label="Copy snippet" /></div>
        <pre className="mono text-xs sm:text-sm p-4 border overflow-x-auto whitespace-pre"
          style={{ borderColor: "#161C26", background: "#07090D" }}>{CONNECT_SNIPPET}</pre>
      </Panel>

      {/* Everything detailed, tucked away */}
      <details className="calm panel mt-4 px-5 py-2">
        <summary>Detailed metrics</summary>
        <div className="pb-5 pt-2 space-y-6">
          <div className="grid lg:grid-cols-5 gap-4">
            <div className="lg:col-span-2">
              <h3 className="text-base font-semibold mb-2">Traffic radar</h3>
              <div className="h-[280px] border" style={{ borderColor: "#161C26" }}>
                <RadarCanvas mini mix={{ allow, redact, block }} /></div>
              <p className="text-sm mt-2" style={{ color: "#93A5BB" }}>
                Allowed {allow} · Redacted {redact} · Held {quarantine} · Blocked {block} (last 24 hours)
              </p>
            </div>
            <div className="lg:col-span-3">
              <h3 className="text-base font-semibold mb-2">Numbers</h3>
              {loading ? <Skeleton rows={6} /> : (
                <div className="grid grid-cols-2 md:grid-cols-5">
                  {kpis.map(([label, v]) => (
                    <div key={label} className="p-3 border-b border-r" style={{ borderColor: "#161C26" }}>
                      <div className="text-sm" style={{ color: "#93A5BB" }}>{label}</div>
                      <div className="mono text-xl font-bold mt-1">{v}</div>
                    </div>
                  ))}
                </div>
              )}
              <div className="grid sm:grid-cols-3 gap-4 mt-5">
                {usageRows.map(([label, u, l]) => <Meter key={label} label={label} used={u} limit={l} />)}
              </div>
            </div>
          </div>

          <div className="grid lg:grid-cols-5 gap-4">
            <div className="lg:col-span-2">
              <h3 className="text-base font-semibold mb-2">Key rotation</h3>
              <ul className="text-sm space-y-1" style={{ color: "#B9C6D6" }}>
                <li>Up to date: {n(rotation.ok).toLocaleString("en-IN")}</li>
                <li>Due soon: {n(rotation.due_soon).toLocaleString("en-IN")}</li>
                <li style={n(rotation.overdue) ? { color: "#FFB020" } : undefined}>
                  Overdue: {n(rotation.overdue).toLocaleString("en-IN")}</li>
                <li style={n(rotation.never_rotated) ? { color: "#FFB020" } : undefined}>
                  Never rotated: {n(rotation.never_rotated).toLocaleString("en-IN")}</li>
              </ul>
              <Link href="/app/nhi" className="text-sm underline-offset-4 hover:underline inline-block mt-2" style={{ color: "#B9C6D6" }}>
                Open keys</Link>
            </div>
            <div className="lg:col-span-3">
              <h3 className="text-base font-semibold mb-2">Key risk over 14 days</h3>
              {loading ? <Skeleton rows={3} /> : !trend.length
                ? <Empty msg="No daily risk snapshots yet. They are recorded on overview loads and key changes." />
                : <>
                    <Sparkline label="Average key risk trend" values={trend.map((r) => n(r.avg_risk))} />
                    <div className="flex justify-between text-sm" style={{ color: "#93A5BB" }}>
                      <span>{s(trend[0]?.date)}</span>
                      <span>latest average {n(trend[trend.length - 1]?.avg_risk).toFixed(1)}</span>
                      <span>{s(trend[trend.length - 1]?.date)}</span>
                    </div>
                  </>}
            </div>
          </div>

          <div className="grid lg:grid-cols-5 gap-4">
            <div className="lg:col-span-3">
              <h3 className="text-base font-semibold mb-2">Recent checks</h3>
              {loading ? <Skeleton /> : !recent.length
                ? <Empty msg="No checks yet. Try one in the Firewall, or connect your app above." />
                : (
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
            </div>
            <div className="lg:col-span-2">
              <h3 className="text-base font-semibold mb-2">Top key findings</h3>
              {loading ? <Skeleton /> : <Findings items={findings} />}
            </div>
          </div>
        </div>
      </details>
    </div>
  );
}
