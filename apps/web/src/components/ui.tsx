"use client";
import { useEffect, useState, type ReactNode } from "react";
import { motion } from "framer-motion";
import { actionKind, findingLabel, KIND_COLOR, n, s } from "@/lib/format";
import type { Rec } from "@/lib/types";
import { asArray } from "@/lib/types";

export function Stamp({ value, label }: { value: unknown; label?: string }) {
  const c = KIND_COLOR[actionKind(value)];
  return (
    <span className="mono inline-block px-2 py-0.5 text-[11px] uppercase tracking-[.12em] border whitespace-nowrap"
      style={{ color: c, borderColor: c, background: `${c}14` }}>
      {label ?? s(value)}
    </span>
  );
}
export function Panel({ title, coord, showCoord = false, children, right, className = "" }: {
  title?: string; coord?: string; showCoord?: boolean; children: ReactNode; right?: ReactNode; className?: string;
}) {
  return (
    <section className={`panel scanlines p-4 sm:p-5 ${className}`}>
      {(title || coord) && (
        <header className="flex items-center justify-between gap-3 mb-4">
          <div className="flex items-baseline gap-3 min-w-0">
            {showCoord && coord && <span className="micro">{coord}</span>}
            {title && <h2 className="text-base font-semibold truncate">{title}</h2>}
          </div>
          {right}
        </header>
      )}
      {children}
    </section>
  );
}
export function PageHead({ coord, showCoord = false, title, sub }: { coord?: string; showCoord?: boolean; title: string; sub?: string }) {
  return (
    <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="mb-6">
      {showCoord && coord && <div className="micro">{coord}</div>}
      <h1 className="text-3xl sm:text-4xl font-bold tracking-tight leading-tight mt-1">{title}</h1>
      {sub && <p className="text-base mt-2 max-w-2xl" style={{ color: "#93A5BB" }}>{sub}</p>}
    </motion.div>
  );
}
export function Skeleton({ rows = 4 }: { rows?: number }) {
  return <div className="space-y-2" role="status" aria-label="Loading"><span className="sr-only">Loading…</span>{Array.from({ length: rows }).map((_, i) => (
    <div key={i} className="skel" style={{ width: `${92 - i * 11}%` }} />))}</div>;
}
export function ErrorBanner({ msg, retry }: { msg: string; retry?: () => void }) {
  return (
    <div className="border p-4 flex flex-wrap items-center gap-3" role="alert"
      style={{ borderColor: "#FF2A5F", background: "rgba(255,42,95,.07)" }}>
      <span className="font-semibold" style={{ color: "#FF2A5F" }}>Something went wrong</span>
      <span className="text-sm flex-1">{msg}</span>
      {retry && <button className="btn btn-ghost" onClick={retry}>Retry</button>}
    </div>
  );
}
export function Empty({ msg }: { msg: string }) {
  return <div className="border border-dashed p-6 text-center" style={{ borderColor: "#161C26" }}>
    <p className="text-sm" style={{ color: "#93A5BB" }}>{msg}</p></div>;
}
export function Meter({ label, used, limit, color = "#93A5BB" }: { label: string; used: unknown; limit: unknown; color?: string }) {
  const u = n(used), l = n(limit);
  const pct = l > 0 ? Math.min(100, (u / l) * 100) : 0;
  const c = pct >= 90 ? "#FF2A5F" : pct >= 70 ? "#FFB020" : color;
  return (
    <div>
      <div className="flex justify-between gap-2"><span className="micro">{label}</span>
        <span className="mono text-xs">{u.toLocaleString("en-IN")}{l > 0 ? ` / ${l.toLocaleString("en-IN")}` : ""}</span></div>
      <div className="h-[6px] mt-1 border" role="progressbar" aria-label={label}
        aria-valuenow={Math.round(pct)} aria-valuemin={0} aria-valuemax={100}
        style={{ borderColor: "#161C26", background: "#07090D" }}>
        <motion.div className="h-full" style={{ background: c }} initial={{ width: 0 }} animate={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}
export function ScoreGauge({ score, label = "Risk score" }: { score: number; label?: string }) {
  const pct = Math.max(0, Math.min(100, score));
  const c = pct >= 80 ? "#FF2A5F" : pct >= 25 ? "#FFB020" : "#93A5BB";
  return (
    <div role="img" aria-label={`${label}: ${pct.toFixed(0)} of 100`}>
      <div className="flex justify-between"><span className="micro">{label}</span>
        <span className="mono text-2xl font-bold" style={{ color: c }}>{pct.toFixed(0)}<span className="text-xs" style={{ color: "#93A5BB" }}>/100</span></span></div>
      <div className="flex gap-[3px] mt-2" aria-hidden>
        {Array.from({ length: 20 }).map((_, i) => (
          <motion.div key={i} className="h-4 flex-1" initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: i * 0.02 }}
            style={{ background: (i + 1) * 5 <= pct ? c : "#161C26" }} />
        ))}
      </div>
    </div>
  );
}
export function CopyBtn({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return <button className="btn btn-ghost" onClick={async () => {
    try { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1600); } catch { /* clipboard blocked */ }
  }}>{done ? "Copied ✓" : label}</button>;
}
export function Findings({ items }: { items: unknown }) {
  const list = asArray(items);
  if (!list.length && Array.isArray(items) && items.length)
    return <ul className="space-y-1">{(items as unknown[]).map((f, i) => <li key={i} className="mono text-xs">{s(f)}</li>)}</ul>;
  if (!list.length) return <Empty msg="No findings recorded for this contact." />;
  return (
    <ul className="divide-y" style={{ borderColor: "#161C26" }}>
      {list.map((f: Rec, i: number) => (
        <li key={i} className="py-2 flex flex-wrap items-center gap-2">
          <Stamp value={f.severity ?? f.type ?? f.category ?? "finding"} label={s(f.severity ?? f.type ?? "finding")} />
          <span className="text-sm">{findingLabel(f.type ?? f.name ?? f.rule ?? f.id)}</span>
          {!!f.nhi_name && <span className="mono text-xs" style={{ color: "#B9C6D6" }}>{s(f.nhi_name)}</span>}
          {!!f.category && <span className="mono text-xs" style={{ color: "#93A5BB" }}>
            {s(f.category).replace(/_/g, " ")}{f.similarity !== undefined ? ` · sim ${n(f.similarity).toFixed(3)}` : ""}</span>}
          <span className="text-xs flex-1" style={{ color: "#93A5BB" }}>{s(f.message ?? f.description ?? f.detail ?? f.evidence, "")}</span>
          {f.score !== undefined && <span className="mono text-xs">{n(f.score).toFixed(0)}</span>}
        </li>
      ))}
    </ul>
  );
}
export function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label><span className="block mb-1 text-sm font-medium" style={{ color: "#B9C6D6" }}>{label}</span>{children}</label>;
}
export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-[70] flex items-center justify-center p-4" style={{ background: "rgba(7,9,13,.82)" }}
      onClick={onClose} role="dialog" aria-modal="true" aria-label={title}>
      <motion.div initial={{ opacity: 0, scale: 0.97 }} animate={{ opacity: 1, scale: 1 }}
        className="panel scanlines w-full max-w-md p-5" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between mb-4">
          <h3 className="font-bold uppercase tracking-[.12em] text-sm">{title}</h3>
          <button className="mono cursor-pointer" onClick={onClose} aria-label="Close dialog">✕</button>
        </div>
        {children}
      </motion.div>
    </div>
  );
}
export const inputCls = "mono text-sm";

export function Sparkline({ values, label, color = "#93A5BB" }: {
  values: number[]; label: string; color?: string;
}) {
  if (!values.length) return <Empty msg="No snapshots recorded yet." />;
  const W = 320, H = 72, pad = 6;
  const max = Math.max(100, ...values);
  const x = (i: number) => pad + (values.length === 1 ? (W - 2 * pad) / 2 : (i / (values.length - 1)) * (W - 2 * pad));
  const y = (v: number) => H - pad - (Math.max(0, Math.min(max, v)) / max) * (H - 2 * pad);
  const last = values[values.length - 1]!;
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img"
      aria-label={`${label}: ${values.length} points, latest ${last.toFixed(1)}`}>
      <polyline points={values.map((v, i) => `${x(i)},${y(v)}`).join(" ")}
        fill="none" stroke={color} strokeWidth={2} />
      {values.map((v, i) => <circle key={i} cx={x(i)} cy={y(v)} r={2.6} fill={color} />)}
    </svg>
  );
}
