"use client";
import dynamic from "next/dynamic";
import Link from "next/link";
import { motion } from "framer-motion";
import { CopyBtn } from "./ui";
import { MotionToggle } from "./Providers";
import { Signature } from "./Signature";

const RadarCanvas = dynamic(() => import("./RadarCanvas"), { ssr: false });

const PLANS = [
  { name: "Starter", price: "₹4,999", coord: "TR.01", feats: ["10,000 guard inspections / mo", "25 protected NHIs · 5 seats", "Guard inspect API + NHI inventory", "Tool policies · email support"] },
  { name: "Growth", price: "₹19,999", coord: "TR.02", hot: true, feats: ["100,000 guard inspections / mo", "200 protected NHIs · 25 seats", "Approval workflows + evidence exports", "TOTP MFA + scoped API keys", "Priority support"] },
  { name: "Enterprise", price: "₹79,999", coord: "TR.03", feats: ["1,000,000 guard inspections / mo", "2,000 protected NHIs · 200 seats", "Ed25519-signed SOC 2 / ISO 27001 evidence", "Custom guard policy", "Dedicated support"] },
];
const LAYERS = [
  ["L1 / NORMALISE", "Zero-width, bidi-control and tag characters stripped; Cyrillic/Greek homoglyphs folded to Latin before any rule runs — evasion by lookalike glyph dies here.", "#00F0FF"],
  ["L2 / SECRETS & PII", "Provider key patterns plus a Shannon-entropy gate; Aadhaar (Verhoeff) and cards (Luhn) checksum-validated. Only the redacted form and a SHA-256 of the original are stored.", "#FFB020"],
  ["L3 / JAILBREAK + SEMANTIC", "Weighted instruction-override heuristics plus a local TF-IDF paraphrase scorer (word + char n-grams, margin-adjusted vs benign prototypes) catch reworded attacks. Corpus TF-IDF — not transformer ML.", "#FF2A5F"],
  ["L4 / OUTPUT LEAKS", "direction=output scans the model reply instead: leaked secrets and system-prompt disclosure phrases BLOCK, leaked PII is REDACTed before it reaches the user.", "#A78BFA"],
  ["L5 / TOOL POLICY + NHI", "Glob tool rules with conditions; untrusted-source privileged calls escalate to human approval. NHIs are risk-scored, rotation-tracked and mapped for blast radius.", "#39FF14"],
  ["L6 / ALERTS + EVIDENCE", "HMAC-signed alert webhook on BLOCK / QUARANTINE, per-key rate limits and quotas, hash-chained audit ledger, Ed25519-signed evidence bundles.", "#E6EDF3"],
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
          <Link href="/login" className="mono text-[11px] uppercase tracking-[.14em]" style={{ color: "#93A5BB" }}>Sign in</Link>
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
              {[["0.970", "F1 on 96-prompt labeled eval"], ["100%", "recall · 48/48 attacks caught"], ["2.34ms", "p50 pipeline latency, in-process"], ["41", "API tests passing"]].map(([v, l]) => (
                <div key={l} className="p-4 border-r last:border-r-0" style={{ borderColor: "#161C26" }}>
                  <div className="mono text-2xl font-bold" style={{ color: "#00F0FF" }}>{v}</div>
                  <div className="micro mt-1 normal-case tracking-normal" style={{ fontSize: 11 }}>{l}</div>
                </div>
              ))}
            </div>
            <p className="micro mt-3">Measured 2026-12-25 on an author-written eval set — method and limits in docs/BENCHMARKS.md. Not an SLA.</p>
          </motion.div>
        </div>
      </section>

      {/* Layers */}
      <section className="px-4 sm:px-6 py-16 max-w-[1440px] mx-auto">
        <div className="micro" style={{ color: "#00F0FF" }}>SYS.02 / DEFENCE STACK</div>
        <h2 className="text-3xl sm:text-5xl font-black uppercase mt-2">One sweep. Both directions.</h2>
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
  -H "Authorization: Bearer at_live_…" \\
  -H "Content-Type: application/json" \\
  -d '{"input":"…prompt or model reply…","direction":"input"}'
# → { "action": "QUARANTINE", "score": 56, "redacted_input": "…", "trace": […] }
# direction: "input" | "output" | "tool" · 429 rate limit · 402 quota`}</pre>
        </div>
      </section>

      {/* Measured proof — only numbers from docs/BENCHMARKS.md */}
      <section className="px-4 sm:px-6 py-16 max-w-[1440px] mx-auto" aria-labelledby="proof-heading">
        <div className="micro" style={{ color: "#39FF14" }}>SYS.02B / MEASURED, NOT MARKETED</div>
        <h2 id="proof-heading" className="text-3xl sm:text-5xl font-black uppercase mt-2">Proof, with the method attached.</h2>
        <div className="grid grid-cols-2 lg:grid-cols-4 border mt-8" style={{ borderColor: "#161C26", background: "rgba(10,14,20,.85)" }}>
          {[["0.970", "F1 score", "full pipeline, default policy"],
            ["94.1%", "Precision", "48 TP · 3 FP (hard negatives)"],
            ["100%", "Recall", "48/48 attack paraphrases caught"],
            ["2.34 / 2.79ms", "Latency p50 / p95", "in-process pipeline, 1,920 calls"]].map(([v, l, sub]) => (
            <div key={l} className="p-5 border-r border-b lg:border-b-0 last:border-r-0" style={{ borderColor: "#161C26" }}>
              <div className="mono text-3xl font-bold" style={{ color: "#39FF14" }}>{v}</div>
              <div className="micro mt-2">{l}</div>
              <div className="text-xs mt-1" style={{ color: "#93A5BB" }}>{sub}</div>
            </div>
          ))}
        </div>
        <div className="panel scanlines p-5 mt-6">
          <p className="text-sm leading-relaxed" style={{ color: "#B9C6D6" }}>
            Measured 2026-12-25 with <span className="mono">apps/api/scripts/eval_guard.py</span> on a
            96-prompt labeled eval set (48 attack paraphrases across six categories, 48 benign
            prompts including 24 hard negatives). No eval prompt appears verbatim in the semantic
            attack corpus — that is asserted programmatically. Latency is the in-process pipeline
            only and excludes HTTP and database overhead, so it is not an end-to-end API claim.
            The semantic layer is local TF-IDF, not a transformer model, and a 96-prompt
            author-written set is a regression and tuning aid — real-traffic precision and recall
            will differ. 41 API tests pass. Full method, threshold sweep and honest limits:{" "}
            <a className="underline" style={{ color: "#00F0FF" }}
              href="https://github.com/Ashith-1326/AegisTrace/blob/main/docs/BENCHMARKS.md"
              target="_blank" rel="noreferrer">docs/BENCHMARKS.md</a>.
          </p>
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
              <div className="mono text-4xl font-bold mt-3">{p.price}<span className="text-sm" style={{ color: "#93A5BB" }}>/mo</span></div>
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
        <div className="max-w-[1440px] mx-auto mt-6 flex flex-wrap items-end gap-4" title="Built by Ashith Shetty">
          <span className="micro">Built &amp; signed by</span>
          <Signature width={260} />
        </div>
      </footer>
    </main>
  );
}
