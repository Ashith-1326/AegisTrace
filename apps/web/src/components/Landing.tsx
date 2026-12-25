"use client";
import dynamic from "next/dynamic";
import Link from "next/link";
import { motion } from "framer-motion";
import { CopyBtn } from "./ui";
import { MotionToggle } from "./Providers";

const RadarCanvas = dynamic(() => import("./RadarCanvas"), { ssr: false });

const PLANS = [
  { name: "Sentinel", price: "₹4,999", coord: "TR.01", feats: ["50k guard inspections / mo", "Prompt firewall + redaction", "NHI inventory & risk scores", "Audit ledger, 30-day retention"] },
  { name: "Aegis", price: "₹19,999", coord: "TR.02", hot: true, feats: ["500k guard inspections / mo", "Tool policies + approval queue", "Blast-radius graph & revocation", "Evidence export (SOC 2 / ISO)", "MFA + RBAC, 1-year retention"] },
  { name: "Citadel", price: "₹79,999", coord: "TR.03", feats: ["5M guard inspections / mo", "Custom thresholds & homoglyph defence", "Unlimited NHIs & API keys", "Priority support (IST hours)", "7-year audit retention"] },
];
const LAYERS = [
  ["L1 / NORMALISE", "Unicode confusables & homoglyphs folded before any rule runs — evasion by lookalike glyph dies here.", "#00F0FF"],
  ["L2 / SECRETS & PII", "AWS keys, tokens, Aadhaar/PAN patterns, emails — redacted in-flight, never logged raw.", "#FFB020"],
  ["L3 / INJECTION", "Jailbreak & prompt-injection heuristics score every payload; over threshold, blocked at the node.", "#FF2A5F"],
  ["L4 / TOOL POLICY", "Per-tool allow / deny / approve rules evaluated on arguments + source trust before execution.", "#8B5CF6"],
  ["L5 / NHI WATCH", "Non-human identities inventoried, risk-scored, rotation-tracked; blast radius mapped before you revoke.", "#39FF14"],
  ["L6 / EVIDENCE", "Hash-chained audit ledger with one-click verification and framework evidence bundles.", "#E6EDF3"],
] as const;

export default function Landing() {
  return (
    <main>
      <header className="fixed top-0 inset-x-0 z-50 border-b backdrop-blur" style={{ borderColor: "#161C26", background: "rgba(7,9,13,.9)" }}>
        <div className="flex items-center gap-4 px-4 sm:px-6 h-12 max-w-[1440px] mx-auto">
          <span className="font-black tracking-[.18em]">AEGIS<span style={{ color: "#00F0FF" }}>TRACE</span></span>
          <span className="micro hidden md:inline">SYS.00 / PERIMETER</span>
          <span className="flex-1" />
          <div className="hidden sm:block"><MotionToggle compact /></div>
          <Link href="/login" className="mono text-[11px] uppercase tracking-[.14em]" style={{ color: "#7D8B9F" }}>Sign in</Link>
          <Link href="/register" className="btn !py-2">Open station</Link>
        </div>
      </header>

      {/* Hero: full-viewport radar */}
      <section className="relative min-h-screen flex flex-col justify-end overflow-hidden">
        <div className="absolute inset-0 pt-12"><RadarCanvas /></div>
        <div className="relative px-4 sm:px-6 pb-10 pt-[46vh] max-w-[1440px] mx-auto w-full pointer-events-none">
          <motion.div initial={{ opacity: 0, y: 24 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.7 }}>
            <div className="micro" style={{ color: "#39FF14" }}>● Perimeter live — prompt firewall + NHI radar</div>
            <h1 className="font-black uppercase leading-[.92] tracking-tight mt-3" style={{ fontSize: "clamp(2.6rem,8vw,6.5rem)" }}>
              Inspect every<br />packet. Trace<br /><span style={{ color: "#00F0FF" }}>every identity.</span>
            </h1>
            <p className="mt-4 max-w-xl text-base sm:text-lg" style={{ color: "#B9C6D6" }}>
              AegisTrace sits between your agents and the world: secrets redacted, jailbreaks deflected,
              tool calls policy-checked, and every non-human identity on scope — with a hash-chained
              audit trail to prove it.
            </p>
            <div className="flex flex-wrap gap-3 mt-6 pointer-events-auto">
              <Link href="/register" className="btn">Deploy the firewall →</Link>
              <Link href="/login" className="btn btn-ghost">Enter demo console</Link>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-4 border mt-10 pointer-events-auto" style={{ borderColor: "#161C26", background: "rgba(7,9,13,.85)" }}>
              {[["6", "inspection layers, one pass"], ["3", "verdicts: allow · redact · block"], ["₹0", "sandbox station, no card"], ["IST", "billing, GST invoices, support"]].map(([v, l]) => (
                <div key={l} className="p-4 border-r last:border-r-0" style={{ borderColor: "#161C26" }}>
                  <div className="mono text-2xl font-bold" style={{ color: "#00F0FF" }}>{v}</div>
                  <div className="micro mt-1 normal-case tracking-normal" style={{ fontSize: 11 }}>{l}</div>
                </div>
              ))}
            </div>
            <p className="micro mt-3">Sandbox metrics shown are architectural, not SLA claims. Latency is measured per-inspection in your console.</p>
          </motion.div>
        </div>
      </section>

      {/* Layers */}
      <section className="px-4 sm:px-6 py-16 max-w-[1440px] mx-auto">
        <div className="micro" style={{ color: "#00F0FF" }}>SYS.02 / DEFENCE STACK</div>
        <h2 className="text-3xl sm:text-5xl font-black uppercase mt-2">Six layers. One sweep.</h2>
        <div className="grid md:grid-cols-2 lg:grid-cols-3 border mt-8" style={{ borderColor: "#161C26" }}>
          {LAYERS.map(([t, d, c], i) => (
            <motion.article key={t} initial={{ opacity: 0, y: 16 }} whileInView={{ opacity: 1, y: 0 }} viewport={{ once: true }} transition={{ delay: i * 0.06 }}
              className="p-5 border-b md:border-r" style={{ borderColor: "#161C26", background: "rgba(10,14,20,.8)" }}>
              <div className="mono text-xs tracking-[.16em]" style={{ color: c }}>{t}</div>
              <p className="text-sm mt-2 leading-relaxed" style={{ color: "#B9C6D6" }}>{d}</p>
            </motion.article>
          ))}
        </div>
        <div className="panel scanlines p-5 mt-8 overflow-x-auto">
          <div className="micro mb-2" style={{ color: "#39FF14" }}>Integration — one call at the perimeter</div>
          <pre className="mono text-xs leading-relaxed whitespace-pre">{`curl -X POST https://<api-host>/v1/guard/inspect \\
  -H "Authorization: Bearer aeg_live_…" \\
  -H "Content-Type: application/json" \\
  -d '{"input":"…agent payload…","direction":"inbound"}'
# → { "action": "redact", "score": 62, "redacted_input": "…", "trace": […] }`}</pre>
        </div>
      </section>

      {/* Pricing */}
      <section className="px-4 sm:px-6 py-16 max-w-[1440px] mx-auto">
        <div className="micro" style={{ color: "#00F0FF" }}>SYS.03 / TARIFF</div>
        <h2 className="text-3xl sm:text-5xl font-black uppercase mt-2">Priced in rupees.<br />Billed with GST.</h2>
        <div className="grid md:grid-cols-3 border mt-8" style={{ borderColor: "#161C26" }}>
          {PLANS.map((p) => (
            <article key={p.name} className="p-6 border-b md:border-b-0 md:border-r last:border-r-0 relative"
              style={{ borderColor: "#161C26", background: p.hot ? "rgba(0,240,255,.05)" : "rgba(10,14,20,.8)" }}>
              {p.hot && <span className="mono absolute top-0 right-0 text-[10px] px-2 py-1 uppercase tracking-[.14em]" style={{ background: "#00F0FF", color: "#07090D" }}>Most deployed</span>}
              <div className="micro">{p.coord}</div>
              <h3 className="text-xl font-black uppercase mt-1">{p.name}</h3>
              <div className="mono text-4xl font-bold mt-3">{p.price}<span className="text-sm" style={{ color: "#7D8B9F" }}>/mo</span></div>
              <div className="micro mt-1">excl. GST · UPI / Razorpay</div>
              <ul className="mt-5 space-y-2 text-sm" style={{ color: "#B9C6D6" }}>
                {p.feats.map((f) => <li key={f}><span style={{ color: "#39FF14" }}>▸</span> {f}</li>)}
              </ul>
              <Link href="/register" className={`btn w-full mt-6 ${p.hot ? "" : "btn-ghost"}`}>Start with {p.name}</Link>
            </article>
          ))}
        </div>
        <div className="panel p-5 mt-8 flex flex-wrap items-center gap-4">
          <div className="flex-1 min-w-[240px]">
            <div className="micro" style={{ color: "#39FF14" }}>Sandbox demo station — seeded sample data, disclosed</div>
            <div className="mono text-sm mt-1">demo@aegistrace.dev / aegistrace-demo</div>
          </div>
          <CopyBtn text="demo@aegistrace.dev" label="Copy email" />
          <CopyBtn text="aegistrace-demo" label="Copy password" />
          <Link href="/login" className="btn">Enter console →</Link>
        </div>
      </section>

      <footer className="border-t px-4 sm:px-6 py-8" style={{ borderColor: "#161C26" }}>
        <div className="max-w-[1440px] mx-auto flex flex-wrap gap-3 items-center">
          <span className="font-black tracking-[.18em]">AEGIS<span style={{ color: "#00F0FF" }}>TRACE</span></span>
          <span className="micro">Prompt firewall · NHI radar · Hash-chained audit</span>
          <span className="flex-1" /><span className="micro">Made in India · IST · ₹ + GST</span>
        </div>
      </footer>
    </main>
  );
}
