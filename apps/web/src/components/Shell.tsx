"use client";
import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { AnimatePresence, motion } from "framer-motion";
import { api, logout } from "@/lib/api";
import { n, pick, s } from "@/lib/format";
import { asRec, type Rec, type Session } from "@/lib/types";
import { MotionToggle } from "./Providers";

export interface SessionCtx { session: Session | null; role: string; org: Rec; user: Rec; plan: string; }
const Ctx = createContext<SessionCtx>({ session: null, role: "", org: {}, user: {}, plan: "" });
export const useSession = () => useContext(Ctx);

const ROUTES = [
  { href: "/app", label: "Overview", short: "Home", icon: "◎" },
  { href: "/app/firewall", label: "Firewall", short: "Fire", icon: "▦" },
  { href: "/app/nhi", label: "NHI Radar", short: "NHI", icon: "⌖" },
  { href: "/app/policies", label: "Policies", short: "Pol", icon: "⬡" },
  { href: "/app/audit", label: "Audit", short: "Audit", icon: "≡" },
  { href: "/app/billing", label: "Billing", short: "Bill", icon: "₹" },
  { href: "/app/settings", label: "Settings", short: "Set", icon: "⚙" },
];

export default function Shell({ children }: { children: ReactNode }) {
  const pathname = usePathname(); const router = useRouter();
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
    ...ROUTES.map((r) => ({ label: `Go to ${r.label}`, run: () => router.push(r.href) })),
    { label: "Check a prompt", run: () => router.push("/app/firewall#simulate") },
    { label: "Create API key", run: () => router.push("/app/firewall#keys") },
    { label: "Verify audit chain", run: () => router.push("/app/audit") },
    { label: "Export evidence bundle", run: () => router.push("/app/audit#evidence") },
    { label: "Sign out", run: () => { void logout().then(() => router.push("/login")); } },
  ].filter((a) => a.label.toLowerCase().includes(query.toLowerCase()));

  const blocked = threats ? n(pick(threats, "blocked", "blocks", "block")) : null;
  
  return (
    <Ctx.Provider value={ctx}>
      {/* TOP telemetry ticker rail */}
      <header className="fixed top-0 inset-x-0 z-50 border-b backdrop-blur" style={{ borderColor: "#161C26", background: "rgba(7,9,13,.94)" }}>
        <div className="flex items-center gap-3 sm:gap-4 px-3 sm:px-5 min-h-[52px]">
          <Link href="/app" className="flex items-center gap-2 shrink-0 min-h-[44px]" aria-label="AegisTrace home">
            <span className="inline-block w-2.5 h-2.5" style={{ background: "#39FF14" }} aria-hidden="true" />
            <span className="font-bold tracking-wide text-base">Aegis<span style={{ color: "#00F0FF" }}>Trace</span></span>
          </Link>
          <span className="text-sm truncate hidden sm:inline" style={{ color: "#93A5BB" }}>{s(pick(org, "name"), "")}</span>
          <span className="flex-1" />
          {blocked !== null && blocked > 0 && (
            <Link href="/app/firewall" className="text-sm shrink-0 min-h-[44px] flex items-center" style={{ color: "#FF2A5F" }}>
              {blocked} blocked today
            </Link>)}
          <button onClick={() => setPalette(true)} className="text-sm border px-3 min-h-[44px] cursor-pointer shrink-0"
            style={{ borderColor: "#2A3446", color: "#B9C6D6" }} aria-label="Open quick actions">⌘K</button>
          <button onClick={() => { void logout().then(() => router.push("/login")); }}
            className="text-sm cursor-pointer shrink-0 min-h-[44px] px-1" style={{ color: "#B9C6D6" }} aria-label="Sign out">Sign out</button>
        </div>
      </header>

      <main className="pt-[76px] pb-32 px-3 sm:px-6 max-w-[1440px] mx-auto w-full">{children}</main>

      {/* BOTTOM floating command dock */}
      <nav aria-label="Console" className="fixed bottom-4 inset-x-0 z-50 flex justify-center px-2 pointer-events-none">
        <div className="pointer-events-auto flex items-stretch border backdrop-blur w-full sm:w-auto max-w-full"
          style={{ borderColor: "#2A3446", background: "rgba(10,14,20,.94)" }}>
          {ROUTES.map((r) => {
            const active = r.href === "/app" ? pathname === "/app" : pathname.startsWith(r.href);
            return (
              <Link key={r.href} href={r.href} aria-current={active ? "page" : undefined}
                aria-label={r.label}
                className="relative flex-1 sm:flex-none min-w-0 px-1 sm:px-4 min-h-[56px] flex items-center justify-center text-center group">
                {active && <motion.span layoutId="dock-active" className="absolute inset-0"
                  style={{ background: "rgba(185,198,214,.08)", borderTop: "2px solid #00F0FF" }}
                  transition={{ type: "spring", stiffness: 480, damping: 38 }} />}
                <motion.span className="relative block" whileHover={{ y: -3 }} whileTap={{ scale: 0.94 }}>
                                    <span aria-hidden="true" className="block text-[11px] sm:text-sm font-medium truncate" style={{ color: active ? "#E6EDF3" : "#93A5BB" }}>
                    <span className="sm:hidden">{r.short}</span><span className="hidden sm:inline">{r.label}</span>
                  </span>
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
                <span aria-hidden="true" style={{ color: "#93A5BB" }}>⌖</span>
                <input autoFocus value={query} aria-label="Search routes and actions" onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search pages and actions…" className="border-0 !p-0 mono text-sm" style={{ background: "transparent" }}
                  onKeyDown={(e) => { if (e.key === "Enter" && actions[0]) { actions[0].run(); setPalette(false); setQuery(""); } }} />
                <span className="micro">ESC</span>
              </div>
              <ul className="max-h-[50vh] overflow-auto">
                {actions.map((a) => (
                  <li key={a.label}>
                    <button className="w-full flex items-center gap-3 px-4 py-3 text-left cursor-pointer hover:bg-[rgba(185,198,214,.06)] min-h-[44px]"
                      onClick={() => { a.run(); setPalette(false); setQuery(""); }}>
                      <span className="text-sm">{a.label}</span>
                    </button>
                  </li>
                ))}
                {!actions.length && <li className="px-4 py-6 text-sm" style={{ color: "#93A5BB" }}>Nothing matches that search.</li>}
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
