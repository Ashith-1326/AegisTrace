"use client";
import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { AnimatePresence, motion } from "framer-motion";
import { api, logout } from "@/lib/api";
import { n, pick, s } from "@/lib/format";
import { asRec, type Rec, type Session } from "@/lib/types";
import { MotionToggle, useMotionMode } from "./Providers";

export interface SessionCtx { session: Session | null; role: string; org: Rec; user: Rec; plan: string; }
const Ctx = createContext<SessionCtx>({ session: null, role: "", org: {}, user: {}, plan: "" });
export const useSession = () => useContext(Ctx);

const ROUTES = [
  { href: "/app", label: "Overview", short: "Home", coord: "SYS.01", icon: "◎" },
  { href: "/app/firewall", label: "Firewall", short: "Fire", coord: "SYS.02", icon: "▦" },
  { href: "/app/nhi", label: "NHI Radar", short: "NHI", coord: "SYS.03", icon: "⌖" },
  { href: "/app/policies", label: "Policies", short: "Pol", coord: "SYS.04", icon: "⬡" },
  { href: "/app/audit", label: "Audit", short: "Audit", coord: "SYS.05", icon: "≡" },
  { href: "/app/billing", label: "Billing", short: "Bill", coord: "SYS.06", icon: "₹" },
  { href: "/app/settings", label: "Settings", short: "Set", coord: "SYS.07", icon: "⚙" },
];

function useIstClock() {
  const [now, setNow] = useState("");
  useEffect(() => {
    const tick = () => setNow(new Date().toLocaleTimeString("en-IN",
      { timeZone: "Asia/Kolkata", hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" }) + " IST");
    tick(); const id = setInterval(tick, 1000); return () => clearInterval(id);
  }, []);
  return now;
}

export default function Shell({ children }: { children: ReactNode }) {
  const pathname = usePathname(); const router = useRouter();
  const clock = useIstClock(); const { mode } = useMotionMode();
  const [session, setSession] = useState<Session | null>(null);
  const [threats, setThreats] = useState<Rec | null>(null);
  const [palette, setPalette] = useState(false);
  const [query, setQuery] = useState("");

  useEffect(() => {
    let live = true;
    api<Session>("/auth/me").then((d) => { if (live) setSession(d); })
      .catch(() => { if (live) router.replace("/login"); });
    api<Rec>("/overview").then((d) => { if (live) setThreats(asRec(d.counts ?? d)); }).catch(() => {});
    return () => { live = false; };
  }, [router]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((p) => !p); }
      if (e.key === "Escape") setPalette(false);
    };
    window.addEventListener("keydown", onKey); return () => window.removeEventListener("keydown", onKey);
  }, []);

  const org = asRec(session?.org ?? session?.organization);
  const user = asRec(session?.user);
  const role = s(pick(user, "role") ?? session?.role, "");
  const plan = s(pick(org, "plan", "tier") ?? session?.plan, "sandbox");
  const ctx = useMemo<SessionCtx>(() => ({ session, role, org, user, plan }), [session, role, org, user, plan]);

  const actions = [
    ...ROUTES.map((r) => ({ label: `Go to ${r.label}`, coord: r.coord, run: () => router.push(r.href) })),
    { label: "Run guard simulation", coord: "ACT.01", run: () => router.push("/app/firewall#simulate") },
    { label: "Create API key", coord: "ACT.02", run: () => router.push("/app/firewall#keys") },
    { label: "Verify audit chain", coord: "ACT.03", run: () => router.push("/app/audit") },
    { label: "Export evidence bundle", coord: "ACT.04", run: () => router.push("/app/audit#evidence") },
    { label: "Sign out", coord: "ACT.05", run: () => { void logout().then(() => router.push("/login")); } },
  ].filter((a) => a.label.toLowerCase().includes(query.toLowerCase()));

  const blocked = threats ? n(pick(threats, "blocked", "blocks", "block")) : null;
  const redacted = threats ? n(pick(threats, "redacted", "redactions", "redact")) : null;

  return (
    <Ctx.Provider value={ctx}>
      {/* TOP telemetry ticker rail */}
      <header className="fixed top-0 inset-x-0 z-50 border-b backdrop-blur" style={{ borderColor: "#161C26", background: "rgba(7,9,13,.92)" }}>
        <div className="flex items-center gap-3 sm:gap-5 px-3 sm:px-5 h-11 overflow-x-auto whitespace-nowrap">
          <Link href="/app" className="flex items-center gap-2 shrink-0">
            <span className="inline-block w-2.5 h-2.5 blink" style={{ background: "#39FF14" }} />
            <span className="font-black tracking-[.18em] text-sm">AEGIS<span style={{ color: "#00F0FF" }}>TRACE</span></span>
          </Link>
          <span className="micro hidden md:inline">PERIMETER·LIVE</span>
          <span className="mono text-xs" style={{ color: "#00F0FF" }}>{clock || "--:--:-- IST"}</span>
          <span className="micro hidden sm:inline">{s(pick(org, "name"), "ORG")}</span>
          <span className="mono hidden sm:inline-block text-[10px] uppercase tracking-[.14em] border px-2 py-0.5" style={{ borderColor: "#A78BFA", color: "#A78BFA" }}>{plan}</span>
          {role && <span className="micro hidden sm:inline">{role}</span>}
          <span className="flex-1" />
          {blocked !== null && <span className="mono text-xs" style={{ color: "#FF2A5F" }} aria-label={`${blocked} blocked in last 24 hours`}>▲ <span className="hidden sm:inline">BLOCKED </span>{blocked}</span>}
          {redacted !== null && <span className="mono text-xs hidden sm:inline" style={{ color: "#FFB020" }}>◆ REDACTED {redacted}</span>}
          <span className="micro hidden lg:inline">MOTION:{mode.toUpperCase()}</span>
          <button onClick={() => setPalette(true)} className="mono text-[11px] border px-2 py-1 cursor-pointer shrink-0"
            style={{ borderColor: "#2A3446", color: "#93A5BB" }} aria-label="Open command palette">⌘K</button>
          <button onClick={() => { void logout().then(() => router.push("/login")); }}
            className="mono text-[11px] uppercase tracking-[.14em] cursor-pointer shrink-0" style={{ color: "#93A5BB" }} aria-label="Sign out">Sign out</button>
        </div>
        <div className="h-[2px]" style={{ background: "linear-gradient(90deg,#00F0FF,#39FF14 40%,#FFB020 70%,#FF2A5F)" }} />
      </header>

      <main className="pt-[72px] pb-32 px-3 sm:px-6 max-w-[1440px] mx-auto w-full">{children}</main>

      {/* BOTTOM floating command dock */}
      <nav aria-label="Console" className="fixed bottom-4 inset-x-0 z-50 flex justify-center px-2 pointer-events-none">
        <div className="pointer-events-auto flex items-stretch border backdrop-blur w-full sm:w-auto max-w-full"
          style={{ borderColor: "#2A3446", background: "rgba(10,14,20,.94)" }}>
          {ROUTES.map((r) => {
            const active = r.href === "/app" ? pathname === "/app" : pathname.startsWith(r.href);
            return (
              <Link key={r.href} href={r.href} aria-current={active ? "page" : undefined}
                aria-label={r.label}
                className="relative flex-1 sm:flex-none min-w-0 px-1 sm:px-4 py-2.5 text-center group">
                {active && <motion.span layoutId="dock-active" className="absolute inset-0"
                  style={{ background: "rgba(0,240,255,.10)", borderTop: "2px solid #00F0FF" }}
                  transition={{ type: "spring", stiffness: 480, damping: 38 }} />}
                <motion.span className="relative block" whileHover={{ y: -3 }} whileTap={{ scale: 0.94 }}>
                  <span aria-hidden="true" className="block text-base leading-none" style={{ color: active ? "#00F0FF" : "#93A5BB" }}>{r.icon}</span>
                  <span aria-hidden="true" className="mono block text-[8px] sm:text-[9px] uppercase tracking-[.08em] sm:tracking-[.14em] mt-1 truncate" style={{ color: active ? "#E6EDF3" : "#93A5BB" }}>
                    <span className="sm:hidden">{r.short}</span><span className="hidden sm:inline">{r.label}</span>
                  </span>
                  <span className="micro hidden sm:block" style={{ fontSize: 8 }}>{r.coord}</span>
                </motion.span>
              </Link>
            );
          })}
        </div>
      </nav>

      {/* Cmd+K reticle palette */}
      <AnimatePresence>
        {palette && (
          <motion.div className="fixed inset-0 z-[80] flex items-start justify-center pt-[14vh] px-4"
            style={{ background: "rgba(7,9,13,.8)" }} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
            onClick={() => setPalette(false)}>
            <motion.div initial={{ scale: 0.96, y: -8 }} animate={{ scale: 1, y: 0 }} exit={{ scale: 0.96, opacity: 0 }}
              className="panel scanlines w-full max-w-lg" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Command palette">
              <div className="flex items-center gap-3 p-3 border-b" style={{ borderColor: "#161C26" }}>
                <span style={{ color: "#00F0FF" }}>⌖</span>
                <input autoFocus value={query} aria-label="Search routes and actions" onChange={(e) => setQuery(e.target.value)}
                  placeholder="Acquire target — route or action…" className="border-0 !p-0 mono text-sm" style={{ background: "transparent" }}
                  onKeyDown={(e) => { if (e.key === "Enter" && actions[0]) { actions[0].run(); setPalette(false); setQuery(""); } }} />
                <span className="micro">ESC</span>
              </div>
              <ul className="max-h-[50vh] overflow-auto">
                {actions.map((a) => (
                  <li key={a.coord + a.label}>
                    <button className="w-full flex items-center gap-3 px-4 py-3 text-left cursor-pointer hover:bg-[rgba(0,240,255,.06)]"
                      onClick={() => { a.run(); setPalette(false); setQuery(""); }}>
                      <span className="micro" style={{ color: "#00F0FF" }}>{a.coord}</span>
                      <span className="text-sm">{a.label}</span>
                    </button>
                  </li>
                ))}
                {!actions.length && <li className="px-4 py-6 text-sm" style={{ color: "#93A5BB" }}>No target matches that sweep.</li>}
              </ul>
              <div className="p-3 border-t flex justify-between items-center" style={{ borderColor: "#161C26" }}>
                <span className="micro">Motion</span><MotionToggle compact />
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </Ctx.Provider>
  );
}
