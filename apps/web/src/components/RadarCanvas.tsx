"use client";
import { useEffect, useRef } from "react";
import { useMotionMode } from "./Providers";

// Canvas2D radar sweep + Bezier packet arcs: source agents (left) ->
// firewall node (centre) -> endpoints (right). Cyan packets pass, amber
// packets are redacted (shrink + continue), crimson deflect off the node.
type Packet = { t: number; speed: number; kind: "allow" | "redact" | "block"; src: number; dst: number; bend: number };
const COL = { allow: "#00F0FF", redact: "#FFB020", block: "#FF2A5F" } as const;

export default function RadarCanvas({ mini = false, mix }: { mini?: boolean; mix?: { allow: number; redact: number; block: number } }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const { mode } = useMotionMode();
  const mixRef = useRef(mix); mixRef.current = mix;

  useEffect(() => {
    const canvas = ref.current; if (!canvas) return;
    const ctx = canvas.getContext("2d"); if (!ctx) return;
    let raf = 0, running = true, visible = true;
    const reduced = mode === "reduced" || window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const speedMul = mode === "kinetic" ? 1.7 : 1;
    let W = 0, H = 0;
    const resize = () => {
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      const r = canvas.getBoundingClientRect();
      W = r.width; H = r.height;
      canvas.width = Math.max(1, W * dpr); canvas.height = Math.max(1, H * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    const ro = new ResizeObserver(resize); ro.observe(canvas);
    const io = new IntersectionObserver(([e]) => { visible = !!e?.isIntersecting; }, { threshold: 0.05 });
    io.observe(canvas);

    const packets: Packet[] = [];
    const blips = Array.from({ length: 26 }, () => ({ a: Math.random() * Math.PI * 2, r: 0.15 + Math.random() * 0.8, k: Math.random() }));
    const spawn = (): Packet => {
      const m = mixRef.current;
      const total = m ? Math.max(1, m.allow + m.redact + m.block) : 10;
      const roll = Math.random() * total;
      const kind = m ? (roll < m.allow ? "allow" : roll < m.allow + m.redact ? "redact" : "block")
        : (roll < 6 ? "allow" : roll < 8.4 ? "redact" : "block");
      return { t: 0, speed: (0.0016 + Math.random() * 0.0016) * speedMul, kind,
        src: Math.random(), dst: Math.random(), bend: (Math.random() - 0.5) * 0.5 };
    };
    for (let i = 0; i < (mini ? 10 : 22); i++) { const p = spawn(); p.t = Math.random(); packets.push(p); }
    let sweep = 0, frame = 0;

    const bez = (p0: number[], p1: number[], p2: number[], t: number) => {
      const u = 1 - t;
      return [u * u * p0[0]! + 2 * u * t * p1[0]! + t * t * p2[0]!,
              u * u * p0[1]! + 2 * u * t * p1[1]! + t * t * p2[1]!];
    };

    const draw = () => {
      if (!running) return;
      raf = requestAnimationFrame(draw);
      if (!visible || W === 0) return;
      frame++;
      ctx.clearRect(0, 0, W, H);
      const cx = W / 2, cy = H / 2, R = Math.min(W, H) * (mini ? 0.46 : 0.42);
      // grid hairlines
      ctx.strokeStyle = "rgba(22,28,38,.8)"; ctx.lineWidth = 1;
      for (let x = 0; x < W; x += 48) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke(); }
      for (let y = 0; y < H; y += 48) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke(); }
      // rings + spokes
      for (let i = 1; i <= 4; i++) {
        ctx.beginPath(); ctx.arc(cx, cy, (R * i) / 4, 0, Math.PI * 2);
        ctx.strokeStyle = i === 4 ? "rgba(0,240,255,.35)" : "rgba(22,28,38,1)"; ctx.stroke();
      }
      for (let i = 0; i < 12; i++) {
        const a = (i / 12) * Math.PI * 2;
        ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(cx + Math.cos(a) * R, cy + Math.sin(a) * R);
        ctx.strokeStyle = "rgba(22,28,38,.7)"; ctx.stroke();
      }
      // sweep wedge
      sweep += reduced ? 0 : 0.006 * speedMul;
      const grad = ctx.createConicGradient ? ctx.createConicGradient(sweep, cx, cy) : null;
      if (grad) {
        grad.addColorStop(0, "rgba(0,240,255,.20)"); grad.addColorStop(0.12, "rgba(0,240,255,0)"); grad.addColorStop(1, "rgba(0,240,255,0)");
        ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, R, 0, Math.PI * 2); ctx.fillStyle = grad; ctx.fill();
      }
      ctx.beginPath(); ctx.moveTo(cx, cy);
      ctx.lineTo(cx + Math.cos(sweep) * R, cy + Math.sin(sweep) * R);
      ctx.strokeStyle = "rgba(0,240,255,.85)"; ctx.stroke();
      // blips lit by sweep proximity
      for (const b of blips) {
        let d = Math.abs(((sweep - b.a) % (Math.PI * 2) + Math.PI * 2) % (Math.PI * 2));
        if (d > Math.PI) d = Math.PI * 2 - d;
        const lit = Math.max(0, 1 - d / 1.1);
        const x = cx + Math.cos(b.a) * R * b.r, y = cy + Math.sin(b.a) * R * b.r;
        ctx.beginPath(); ctx.arc(x, y, 1.6 + lit * 1.6, 0, Math.PI * 2);
        ctx.fillStyle = b.k > 0.85 ? `rgba(255,42,95,${0.25 + lit * 0.75})`
          : b.k > 0.65 ? `rgba(255,176,32,${0.25 + lit * 0.75})` : `rgba(0,240,255,${0.2 + lit * 0.8})`;
        ctx.fill();
      }
      // packet arcs
      const srcX = W * 0.06, dstX = W * 0.94;
      for (let i = packets.length - 1; i >= 0; i--) {
        const p = packets[i]!;
        if (!reduced) p.t += p.speed * 16;
        if (p.t >= 1) { packets[i] = spawn(); continue; }
        const sy = H * (0.15 + p.src * 0.7), dy = H * (0.15 + p.dst * 0.7);
        let x: number, y: number;
        if (p.t < 0.5) { // source -> firewall node
          [x, y] = bez([srcX, sy], [W * 0.28, sy + p.bend * H], [cx, cy], p.t * 2) as [number, number];
        } else if (p.kind === "block") { // deflect up-right off node, fade
          const u = (p.t - 0.5) * 2;
          [x, y] = bez([cx, cy], [cx + W * 0.1, cy - H * 0.34], [cx + W * 0.2, cy - H * 0.46], u) as [number, number];
          ctx.globalAlpha = 1 - u;
        } else { // node -> endpoint
          [x, y] = bez([cx, cy], [W * 0.72, dy - p.bend * H], [dstX, dy], (p.t - 0.5) * 2) as [number, number];
        }
        // trail
        ctx.beginPath(); ctx.arc(x, y, p.kind === "redact" && p.t > 0.5 ? 2 : 3, 0, Math.PI * 2);
        ctx.fillStyle = COL[p.kind]; ctx.shadowColor = COL[p.kind]; ctx.shadowBlur = 10; ctx.fill();
        ctx.shadowBlur = 0; ctx.globalAlpha = 1;
      }
      // source / endpoint nodes
      ctx.font = "9px ui-monospace, monospace"; ctx.fillStyle = "#7D8B9F";
      for (let i = 0; i < 4; i++) {
        const y = H * (0.18 + i * 0.21);
        ctx.strokeStyle = "#2A3446"; ctx.strokeRect(srcX - 5, y - 5, 10, 10);
        ctx.strokeRect(dstX - 5, y - 5, 10, 10);
        if (!mini) { ctx.fillText(`AGT.0${i + 1}`, srcX - 4, y - 10); ctx.fillText(`END.0${i + 1}`, dstX - 22, y - 10); }
      }
      // firewall node reticle
      const pulse = reduced ? 0 : Math.sin(frame / 18) * 3;
      ctx.strokeStyle = "#00F0FF"; ctx.lineWidth = 1.5;
      ctx.strokeRect(cx - 14 - pulse, cy - 14 - pulse, 28 + pulse * 2, 28 + pulse * 2);
      ctx.beginPath();
      ctx.moveTo(cx - 26, cy); ctx.lineTo(cx - 18, cy); ctx.moveTo(cx + 18, cy); ctx.lineTo(cx + 26, cy);
      ctx.moveTo(cx, cy - 26); ctx.lineTo(cx, cy - 18); ctx.moveTo(cx, cy + 18); ctx.lineTo(cx, cy + 26);
      ctx.stroke();
      ctx.beginPath(); ctx.arc(cx, cy, 4, 0, Math.PI * 2); ctx.fillStyle = "#39FF14"; ctx.fill();
      if (!mini) { ctx.fillStyle = "#E6EDF3"; ctx.fillText("AEGIS.FW", cx - 20, cy + 42); }
      // oscilloscope strip
      const oy = H - (mini ? 26 : 44), oh = mini ? 16 : 28;
      ctx.strokeStyle = "rgba(22,28,38,1)"; ctx.strokeRect(0, oy - oh / 2, W, oh);
      ctx.beginPath();
      for (let x = 0; x <= W; x += 3) {
        const ph = reduced ? 0 : frame / 9;
        const spike = Math.pow(Math.abs(Math.sin(x / 130 + ph * 0.4)), 14) * (Math.sin(x / 7 + ph) > 0 ? 1 : -1);
        const y = oy + Math.sin(x / 46 + ph) * oh * 0.22 + spike * oh * 0.42;
        if (x === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = "rgba(57,255,20,.8)"; ctx.lineWidth = 1.2; ctx.stroke(); ctx.lineWidth = 1;
    };
    draw();
    return () => { running = false; cancelAnimationFrame(raf); ro.disconnect(); io.disconnect(); };
  }, [mode, mini]);

  return <canvas ref={ref} className="block w-full h-full" aria-hidden="true" />;
}
