"use client";
import { useState, type FormEvent } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { motion } from "framer-motion";
import { ApiError, errMsg, post } from "@/lib/api";
import { CopyBtn, Field } from "./ui";
import RadarCanvas from "./RadarCanvas";

export default function AuthForm({ mode }: { mode: "login" | "register" }) {
  const router = useRouter();
  const [email, setEmail] = useState(mode === "login" ? "demo@aegistrace.dev" : "");
  const [password, setPassword] = useState(mode === "login" ? "aegistrace-demo" : "");
  const [name, setName] = useState(""); const [org, setOrg] = useState("");
  const [totp, setTotp] = useState(""); const [needMfa, setNeedMfa] = useState(false);
  const [err, setErr] = useState<string | null>(null); const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setErr(null);
    try {
      const body: Record<string, string> = { email, password };
      if (mode === "register") { if (name) body.name = name; if (org) body.org_name = org; }
      if (totp) body.totp_code = totp;
      const r = await post<{ mfa_required?: boolean }>(
        mode === "login" ? "/auth/login" : "/auth/register", body);
      if (r?.mfa_required) {
        setNeedMfa(true);
        setErr("MFA is enabled on this account — enter the 6-digit code from your authenticator.");
        return;
      }
      router.push("/app"); router.refresh();
    } catch (ex) {
      if (ex instanceof ApiError && (ex.code === "mfa_required" || /mfa|totp|two.factor/i.test(ex.message))) {
        setNeedMfa(true); setErr("MFA is enabled on this account — enter the 6-digit code from your authenticator.");
      } else setErr(errMsg(ex));
    } finally { setBusy(false); }
  }

  return (
    <main className="min-h-screen grid lg:grid-cols-2">
      <div className="relative hidden lg:block border-r" style={{ borderColor: "#161C26" }}>
        <div className="absolute inset-0"><RadarCanvas /></div>
        <div className="absolute bottom-8 left-8">
          <div className="micro" style={{ color: "#00F0FF" }}>SYS.01 / PERIMETER</div>
          <p className="text-2xl font-black uppercase leading-tight mt-1">Every packet<br />inspected. Every<br />identity traced.</p>
        </div>
      </div>
      <div className="flex items-center justify-center p-6">
        <motion.div initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} className="w-full max-w-md">
          <Link href="/" className="micro" style={{ color: "#00F0FF" }}>← AEGISTRACE</Link>
          <h1 className="text-3xl font-black uppercase mt-3">{mode === "login" ? "Enter console" : "Open a station"}</h1>
          <p className="text-sm mt-1 mb-6" style={{ color: "#93A5BB" }}>
            {mode === "login" ? "Authenticate to the signal console." : "Create your organisation and first operator account."}
          </p>
          <form onSubmit={submit} className="panel scanlines p-5 space-y-4">
            {mode === "register" && <>
              <Field label="Operator name"><input value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" placeholder="A. Operator" /></Field>
              <Field label="Organisation"><input value={org} onChange={(e) => setOrg(e.target.value)} placeholder="Acme Security" /></Field>
            </>}
            <Field label="Email"><input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" /></Field>
            <Field label="Password"><input type="password" required value={password} onChange={(e) => setPassword(e.target.value)}
              autoComplete={mode === "login" ? "current-password" : "new-password"} minLength={mode === "register" ? 8 : undefined} /></Field>
            {needMfa && <Field label="MFA code (TOTP)"><input inputMode="numeric" autoFocus value={totp}
              onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="000000" className="mono tracking-[.4em]" /></Field>}
            {err && <p className="text-sm border p-3" role="alert" style={{ borderColor: "#FFB020", color: "#FFB020", background: "rgba(255,176,32,.06)" }}>{err}</p>}
            <button className="btn w-full" disabled={busy}>{busy ? "Transmitting…" : mode === "login" ? "Authenticate →" : "Create station →"}</button>
          </form>
          <div className="panel p-4 mt-4 flex flex-wrap items-center gap-3">
            <div className="flex-1 min-w-[200px]">
              <div className="micro" style={{ color: "#39FF14" }}>Sandbox demo station</div>
              <div className="mono text-xs mt-1">demo@aegistrace.dev / aegistrace-demo</div>
            </div>
            <CopyBtn text="demo@aegistrace.dev" label="Copy email" />
            <CopyBtn text="aegistrace-demo" label="Copy password" />
          </div>
          <p className="text-sm mt-5" style={{ color: "#93A5BB" }}>
            {mode === "login" ? <>No station yet? <Link href="/register" style={{ color: "#00F0FF" }}>Register</Link></>
              : <>Already registered? <Link href="/login" style={{ color: "#00F0FF" }}>Sign in</Link></>}
          </p>
        </motion.div>
      </div>
    </main>
  );
}
