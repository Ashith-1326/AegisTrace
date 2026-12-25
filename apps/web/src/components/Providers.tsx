"use client";
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { LayoutGroup, MotionConfig } from "framer-motion";

export type MotionMode = "full" | "kinetic" | "reduced";
const KEY = "aegistrace-motion-v1";
const Ctx = createContext<{ mode: MotionMode; setMode: (m: MotionMode) => void }>({ mode: "full", setMode: () => {} });
export const useMotionMode = () => useContext(Ctx);

export function MotionToggle({ compact = false }: { compact?: boolean }) {
  const { mode, setMode } = useMotionMode();
  const modes: MotionMode[] = ["full", "kinetic", "reduced"];
  return (
    <div className="flex items-center gap-1" role="group" aria-label="Motion mode">
      {!compact && <span className="micro mr-1">Motion</span>}
      {modes.map((m) => (
        <button key={m} onClick={() => setMode(m)} aria-pressed={mode === m}
          className="mono px-2 py-1 text-[10px] uppercase tracking-[.14em] border cursor-pointer"
          style={mode === m
            ? { borderColor: "#00F0FF", color: "#00F0FF", background: "rgba(0,240,255,.08)" }
            : { borderColor: "#161C26", color: "#93A5BB", background: "transparent" }}>
          {m}
        </button>
      ))}
    </div>
  );
}

export default function Providers({ children }: { children: ReactNode }) {
  const [mode, setModeState] = useState<MotionMode>("full");
  useEffect(() => {
    try {
      const saved = localStorage.getItem(KEY);
      if (saved === "full" || saved === "kinetic" || saved === "reduced") setModeState(saved);
      else if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) setModeState("reduced");
    } catch { /* storage unavailable */ }
  }, []);
  const setMode = useCallback((m: MotionMode) => {
    setModeState(m);
    try { localStorage.setItem(KEY, m); } catch { /* ignore */ }
  }, []);
  return (
    <Ctx.Provider value={{ mode, setMode }}>
      <MotionConfig reducedMotion={mode === "reduced" ? "always" : "user"}
        transition={mode === "kinetic" ? { type: "spring", stiffness: 420, damping: 32 } : { duration: 0.35, ease: [0.22, 1, 0.36, 1] }}>
        <LayoutGroup>{children}</LayoutGroup>
      </MotionConfig>
    </Ctx.Provider>
  );
}
