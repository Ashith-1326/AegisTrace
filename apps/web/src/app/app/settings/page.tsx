"use client";
import { useEffect, useState } from "react";
import { api, del, errMsg, patch, post, put } from "@/lib/api";
import { dt, pick, roleAtLeast, s } from "@/lib/format";
import { asArray, asRec, type Rec } from "@/lib/types";
import { useLoad } from "@/lib/useLoad";
import { CopyBtn, Empty, ErrorBanner, Field, PageHead, Panel, Skeleton, Stamp } from "@/components/ui";
import { MotionToggle } from "@/components/Providers";
import { useSession } from "@/components/Shell";


function AlertWebhookPanel({ canLead, role }: { canLead: boolean; role: string }) {
  const cfg = useLoad(() => api<Rec>("/alert-webhook"));
  const attempts = useLoad(() => api<unknown>("/alert-webhook/attempts?limit=20"));
  const [url, setUrl] = useState("");
  const [secret, setSecret] = useState("");
  const [secretOnce, setSecretOnce] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const c = asRec(cfg.data);
  const rows = asArray(attempts.data);

  async function save() {
    setErr(null); setMsg(null); setBusy(true);
    try {
      const body: Rec = { url: url.trim() };
      if (secret.trim()) body.secret = secret.trim();
      const r = asRec(await put("/alert-webhook", body));
      setSecretOnce(s(r.secret_once, "") || null);
      setUrl(""); setSecret("");
      setMsg("Alert webhook committed. Real BLOCK / QUARANTINE inspections will POST here.");
      void cfg.reload(); void attempts.reload();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  }
  async function remove() {
    setErr(null); setMsg(null); setBusy(true);
    try {
      await del("/alert-webhook");
      setSecretOnce(null);
      setMsg("Alert webhook removed. No further alert deliveries will be attempted.");
      void cfg.reload(); void attempts.reload();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  }

  return (
    <Panel title="Alert webhook" coord="HOOK.01" className="mt-4">
      <div id="alert-webhook">
        {cfg.loading ? <Skeleton rows={3} /> : cfg.error ? <ErrorBanner msg={cfg.error} retry={cfg.reload} /> : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-3">
              <Stamp value={c.configured ? "active" : "disabled"} label={c.configured ? "CONFIGURED" : "NOT CONFIGURED"} />
              {Boolean(c.configured) && <span className="mono text-sm break-all">{s(c.url_masked)}</span>}
              <span className="mono text-xs" style={{ color: "#93A5BB" }}>
                signing secret {c.secret_set ? "set" : "not set"} · events {asArray(c.events).join(", ") || "guard.inspection"}
                {" "}· actions {(Array.isArray(c.actions) ? c.actions : []).join(" / ") || "BLOCK / QUARANTINE"}
              </span>
            </div>
            <p className="text-sm" style={{ color: "#B9C6D6" }}>
              Fires on real (non-simulation) BLOCK and QUARANTINE inspections. Delivery is
              best-effort with no retry queue; every attempt is recorded below. The URL is
              SSRF-validated before each send and only the masked form is ever shown back.
            </p>
            <div className="mono text-xs border p-3 overflow-x-auto whitespace-pre" style={{ borderColor: "#161C26" }}>
              {`Header: ${s(c.signature_header, "X-AegisTrace-Signature")}
Scheme: ${s(c.signature_scheme, "sha256=HMAC_SHA256(secret, timestamp + '.' + body)")}
Verify with your secret and reject stale X-AegisTrace-Timestamp values.`}
            </div>
            {secretOnce && (
              <div className="border p-4" style={{ borderColor: "#39FF14", background: "rgba(57,255,20,.05)" }}>
                <div className="micro" style={{ color: "#39FF14" }}>Generated signing secret — shown once</div>
                <div className="mono text-sm break-all mt-2">{secretOnce}</div>
                <div className="flex gap-2 mt-3"><CopyBtn text={secretOnce} label="Copy secret" />
                  <button className="btn btn-ghost" onClick={() => setSecretOnce(null)}>Dismiss</button></div>
              </div>
            )}
            <div className="grid lg:grid-cols-2 gap-3">
              <Field label={c.configured ? "Replace webhook URL (https)" : "Webhook URL (https)"}>
                <input disabled={!canLead} value={url} className="mono" inputMode="url"
                  placeholder="https://hooks.example.in/aegistrace-alerts"
                  onChange={(e) => setUrl(e.target.value)} /></Field>
              <Field label="Signing secret (optional — blank keeps existing / generates one)">
                <input disabled={!canLead} value={secret} className="mono" type="password" autoComplete="new-password"
                  placeholder="leave blank to auto-generate"
                  onChange={(e) => setSecret(e.target.value)} /></Field>
            </div>
            <div className="flex flex-wrap gap-2">
              <button className="btn" disabled={!canLead || busy || !url.trim()} onClick={save}>
                {busy ? "Committing…" : c.configured ? "Replace webhook" : "Set webhook"}</button>
              {Boolean(c.configured) && (
                <button className="btn btn-danger" disabled={!canLead || busy} onClick={remove}>Delete webhook</button>)}
            </div>
            {!canLead && role && <p className="micro" style={{ color: "#FFB020" }}>
              Alert webhook changes need secops_lead or above (you are {role}).</p>}
            {msg && <p className="text-sm" role="status" style={{ color: "#39FF14" }}>{msg}</p>}
            {err && <ErrorBanner msg={err} />}
            <div>
              <div className="micro mb-2">Recent delivery attempts</div>
              {attempts.loading ? <Skeleton rows={3} />
                : attempts.error ? <ErrorBanner msg={attempts.error} retry={attempts.reload} />
                : !rows.length ? <Empty msg="No delivery attempts yet. They appear when a real inspection is blocked or quarantined." />
                : <div className="overflow-x-auto"><table>
                    <thead><tr><th>Time</th><th>Action</th><th>Status</th><th>HTTP</th><th>Detail</th></tr></thead>
                    <tbody>{rows.map((r, i) => (
                      <tr key={s(r.id, String(i))}>
                        <td className="mono text-xs whitespace-nowrap">{dt(r.created_at)}</td>
                        <td><Stamp value={r.action} /></td>
                        <td><Stamp value={r.status} /></td>
                        <td className="mono text-xs">{r.http_status == null ? "—" : s(r.http_status)}</td>
                        <td className="mono text-xs">{s(r.detail, "")}</td>
                      </tr>))}</tbody>
                  </table></div>}
            </div>
          </div>)}
      </div>
    </Panel>
  );
}

export default function Settings() {
  const { role, org: sessionOrg, user } = useSession();
  const canLead = roleAtLeast(role, "secops_lead");
  const isOwner = roleAtLeast(role, "owner");
  const orgQ = useLoad(() => api<Rec>("/org").catch(() => sessionOrg));
  const members = useLoad(() => api<unknown>("/members"));
  const [form, setForm] = useState({ name: "", gstin: "", state_code: "", webhook_url: "" });
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [mfa, setMfa] = useState<Rec | null>(null);
  const [totp, setTotp] = useState("");
  const [mfaPassword, setMfaPassword] = useState("");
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
              <Field label="Name"><input disabled={!isOwner} value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label="GSTIN"><input disabled={!isOwner} value={form.gstin} className="mono uppercase"
                  placeholder="29ABCDE1234F1Z5" onChange={(e) => setForm({ ...form, gstin: e.target.value.toUpperCase() })} /></Field>
                <Field label="State code"><input disabled={!isOwner} value={form.state_code} className="mono"
                  placeholder="29 (Karnataka)" onChange={(e) => setForm({ ...form, state_code: e.target.value })} /></Field>
              </div>
              <Field label="NHI revocation webhook URL"><input disabled={!isOwner} value={form.webhook_url} className="mono"
                placeholder="https://hooks.example.in/aegistrace"
                onChange={(e) => setForm({ ...form, webhook_url: e.target.value })} /></Field>
              <p className="text-xs" style={{ color: "#93A5BB" }}>
                The revocation webhook is attempted when an NHI revocation is approved. Guard
                BLOCK / QUARANTINE alerts use the separate alert webhook below.
              </p>
              <button className="btn" disabled={!isOwner} onClick={saveOrg}>Commit profile</button>
              {!isOwner && role && <p className="micro" style={{ color: "#FFB020" }}>Organisation profile edits need the owner role (you are {role}).</p>}
            </div>)}
        </Panel>

        <Panel title="Operator & MFA" coord="AUTH.01">
          <div className="mono text-sm space-y-1">
            <div>{s(pick(user, "name"))} <span style={{ color: "#93A5BB" }}>· {s(pick(user, "email"))}</span></div>
            <div className="flex items-center gap-2"><span className="micro">Role</span><Stamp value={role || "operator"} />
              <span className="micro ml-2">MFA</span>
              <Stamp value={mfaOn ? "verified" : "drift"} label={mfaOn ? "ENABLED" : "OFF"} /></div>
          </div>
          {!mfaOn && !mfa && (
            <button className="btn mt-4" onClick={() => mfaAction("/auth/mfa/enroll")}>Enroll TOTP MFA</button>
          )}
          {mfa && (
            <div className="border p-4 mt-4 space-y-3" style={{ borderColor: "#A78BFA" }}>
              <div className="micro" style={{ color: "#A78BFA" }}>Scan / enter in authenticator, then confirm</div>
              {!!pick(mfa, "otpauth_url", "uri") &&
                <div className="mono text-xs break-all">{s(pick(mfa, "otpauth_url", "uri"))}</div>}
              {!!pick(mfa, "secret") && <div className="flex items-center gap-2">
                <span className="mono text-sm break-all">{s(pick(mfa, "secret"))}</span>
                <CopyBtn text={s(pick(mfa, "secret"), "")} /></div>}
              {Array.isArray(mfa.recovery_codes) && mfa.recovery_codes.length > 0 && (
                <div>
                  <div className="micro" style={{ color: "#FFB020" }}>Recovery codes — shown once, store offline</div>
                  <div className="mono text-xs mt-1 break-all">{(mfa.recovery_codes as unknown[]).map(String).join("  ")}</div>
                </div>)}
              <Field label="6-digit code"><input inputMode="numeric" value={totp} className="mono tracking-[.4em]"
                onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="000000" /></Field>
              <button className="btn" disabled={totp.length !== 6}
                onClick={() => mfaAction("/auth/mfa/verify", { code: totp }, "MFA enabled. Future sign-ins will demand a code.")}>
                Verify & enable</button>
            </div>
          )}
          {mfaOn && (<>
            <div className="grid sm:grid-cols-2 gap-2 mt-4">
              <Field label="Password to disable MFA">
                <input type="password" autoComplete="current-password" value={mfaPassword}
                  onChange={(e) => setMfaPassword(e.target.value)} /></Field>
              <Field label="Code to disable MFA">
                <input inputMode="numeric" value={totp} className="mono tracking-[.4em]"
                  onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="000000" /></Field>
            </div>
            <button className="btn btn-danger mt-3" disabled={totp.length !== 6 || !mfaPassword}
              onClick={() => mfaAction("/auth/mfa/disable", { password: mfaPassword, code: totp }, "MFA disabled for this operator.")}>
              Disable MFA</button>
          </>)}
          <div className="border-t mt-6 pt-4 flex items-center justify-between" style={{ borderColor: "#161C26" }}>
            <div><div className="micro">Console motion</div>
              <p className="text-xs mt-1" style={{ color: "#93A5BB" }}>Persisted locally. Reduced honours prefers-reduced-motion.</p></div>
            <MotionToggle compact />
          </div>
        </Panel>
      </div>

      <AlertWebhookPanel canLead={canLead} role={role} />

      <Panel title="Members" coord="ORG.02" className="mt-4">
        {members.loading ? <Skeleton /> : members.error ? <ErrorBanner msg={members.error} retry={members.reload} />
          : !memberRows.length ? <Empty msg="No members returned for this organisation." /> : (
          <div className="overflow-x-auto"><table>
            <thead><tr><th>Operator</th><th>Email</th><th>Role</th></tr></thead>
            <tbody>{memberRows.map((m, i) => (
              <tr key={s(m.id, String(i))}>
                <td className="font-semibold">{s(pick(m, "name"))}</td>
                <td className="mono text-xs">{s(pick(m, "email"))}</td>
                <td><Stamp value={pick(m, "role")} /></td>
              </tr>))}</tbody>
          </table></div>)}
      </Panel>
    </div>
  );
}
