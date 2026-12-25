"use client";
import { useEffect, useState } from "react";
import { api, errMsg, patch, post } from "@/lib/api";
import { canMutate, dt, pick, s } from "@/lib/format";
import { asArray, asRec, type Rec } from "@/lib/types";
import { useLoad } from "@/lib/useLoad";
import { CopyBtn, Empty, ErrorBanner, Field, PageHead, Panel, Skeleton, Stamp } from "@/components/ui";
import { MotionToggle } from "@/components/Providers";
import { useSession } from "@/components/Shell";

export default function Settings() {
  const { role, org: sessionOrg, user } = useSession(); const mutate = canMutate(role);
  const orgQ = useLoad(() => api<Rec>("/org").catch(() => sessionOrg));
  const members = useLoad(() => api<unknown>("/members"));
  const [form, setForm] = useState({ name: "", gstin: "", state_code: "", webhook_url: "" });
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [mfa, setMfa] = useState<Rec | null>(null);
  const [totp, setTotp] = useState("");
  const mfaOn = Boolean(pick(user, "mfa_enabled", "totp_enabled", "mfa"));

  useEffect(() => {
    const o = asRec(orgQ.data);
    if (Object.keys(o).length) setForm({
      name: s(pick(o, "name"), ""), gstin: s(pick(o, "gstin"), ""),
      state_code: s(pick(o, "state_code", "state"), ""), webhook_url: s(pick(o, "webhook_url"), ""),
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [orgQ.data]);

  async function saveOrg() {
    setErr(null); setMsg(null);
    try { await patch("/org", form); setMsg("Organisation profile committed."); void orgQ.reload(); }
    catch (e) { setErr(errMsg(e)); }
  }
  async function mfaAction(path: string, body?: unknown, ok?: string) {
    setErr(null); setMsg(null);
    try {
      const r = asRec(await post(path, body));
      if (path.endsWith("enroll")) setMfa(r);
      else { setMfa(null); setTotp(""); }
      if (ok) setMsg(ok);
    } catch (e) { setErr(errMsg(e)); }
  }
  const memberRows = asArray(members.data);

  return (
    <div>
      <PageHead coord="SYS.07 / SETTINGS" title="Station settings"
        sub="Organisation identity for GST invoicing, alert webhook, members, MFA and console motion." />
      {err && <div className="mb-4"><ErrorBanner msg={err} /></div>}
      {msg && <p className="border p-4 mb-4 text-sm" style={{ borderColor: "#39FF14", background: "rgba(57,255,20,.05)" }}>{msg}</p>}
      <div className="grid lg:grid-cols-2 gap-4">
        <Panel title="Organisation" coord="ORG.01">
          {orgQ.loading ? <Skeleton /> : (
            <div className="space-y-3">
              <Field label="Name"><input disabled={!mutate} value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label="GSTIN"><input disabled={!mutate} value={form.gstin} className="mono uppercase"
                  placeholder="29ABCDE1234F1Z5" onChange={(e) => setForm({ ...form, gstin: e.target.value.toUpperCase() })} /></Field>
                <Field label="State code"><input disabled={!mutate} value={form.state_code} className="mono"
                  placeholder="29 (Karnataka)" onChange={(e) => setForm({ ...form, state_code: e.target.value })} /></Field>
              </div>
              <Field label="Alert webhook URL"><input disabled={!mutate} value={form.webhook_url} className="mono"
                placeholder="https://hooks.example.in/aegistrace"
                onChange={(e) => setForm({ ...form, webhook_url: e.target.value })} /></Field>
              <button className="btn" disabled={!mutate} onClick={saveOrg}>Commit profile</button>
              {!mutate && role && <p className="micro" style={{ color: "#FFB020" }}>Read-only role ({role})</p>}
            </div>)}
        </Panel>

        <Panel title="Operator & MFA" coord="AUTH.01">
          <div className="mono text-sm space-y-1">
            <div>{s(pick(user, "name"))} <span style={{ color: "#7D8B9F" }}>· {s(pick(user, "email"))}</span></div>
            <div className="flex items-center gap-2"><span className="micro">Role</span><Stamp value={role || "operator"} />
              <span className="micro ml-2">MFA</span>
              <Stamp value={mfaOn ? "verified" : "drift"} label={mfaOn ? "ENABLED" : "OFF"} /></div>
          </div>
          {!mfaOn && !mfa && (
            <button className="btn mt-4" onClick={() => mfaAction("/auth/mfa/enroll")}>Enroll TOTP MFA</button>
          )}
          {mfa && (
            <div className="border p-4 mt-4 space-y-3" style={{ borderColor: "#8B5CF6" }}>
              <div className="micro" style={{ color: "#8B5CF6" }}>Scan / enter in authenticator, then confirm</div>
              {!!pick(mfa, "otpauth_url", "uri") &&
                <div className="mono text-xs break-all">{s(pick(mfa, "otpauth_url", "uri"))}</div>}
              {!!pick(mfa, "secret") && <div className="flex items-center gap-2">
                <span className="mono text-sm break-all">{s(pick(mfa, "secret"))}</span>
                <CopyBtn text={s(pick(mfa, "secret"), "")} /></div>}
              <Field label="6-digit code"><input inputMode="numeric" value={totp} className="mono tracking-[.4em]"
                onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="000000" /></Field>
              <button className="btn" disabled={totp.length !== 6}
                onClick={() => mfaAction("/auth/mfa/verify", { totp_code: totp }, "MFA enabled. Future sign-ins will demand a code.")}>
                Verify & enable</button>
            </div>
          )}
          {mfaOn && (
            <div className="flex flex-wrap gap-2 mt-4 items-end">
              <div className="flex-1 min-w-[160px]"><Field label="Code to disable MFA">
                <input inputMode="numeric" value={totp} className="mono tracking-[.4em]"
                  onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="000000" /></Field></div>
              <button className="btn btn-danger" disabled={totp.length !== 6}
                onClick={() => mfaAction("/auth/mfa/disable", { totp_code: totp }, "MFA disabled for this operator.")}>
                Disable MFA</button>
            </div>
          )}
          <div className="border-t mt-6 pt-4 flex items-center justify-between" style={{ borderColor: "#161C26" }}>
            <div><div className="micro">Console motion</div>
              <p className="text-xs mt-1" style={{ color: "#7D8B9F" }}>Persisted locally. Reduced honours prefers-reduced-motion.</p></div>
            <MotionToggle compact />
          </div>
        </Panel>
      </div>

      <Panel title="Members" coord="ORG.02" className="mt-4">
        {members.loading ? <Skeleton /> : members.error ? <ErrorBanner msg={members.error} retry={members.reload} />
          : !memberRows.length ? <Empty msg="No members returned for this organisation." /> : (
          <div className="overflow-x-auto"><table>
            <thead><tr><th>Operator</th><th>Email</th><th>Role</th><th>MFA</th><th>Joined</th></tr></thead>
            <tbody>{memberRows.map((m, i) => (
              <tr key={s(m.id, String(i))}>
                <td className="font-semibold">{s(pick(m, "name"))}</td>
                <td className="mono text-xs">{s(pick(m, "email"))}</td>
                <td><Stamp value={pick(m, "role")} /></td>
                <td><Stamp value={pick(m, "mfa_enabled", "mfa") ? "verified" : "drift"}
                  label={pick(m, "mfa_enabled", "mfa") ? "ON" : "OFF"} /></td>
                <td className="mono text-xs">{dt(pick(m, "created_at", "joined_at"))}</td>
              </tr>))}</tbody>
          </table></div>)}
      </Panel>
    </div>
  );
}
