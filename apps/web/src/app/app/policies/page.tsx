"use client";
import { useState } from "react";
import { api, del, errMsg, patch, post } from "@/lib/api";
import { canMutate, n, pick, s } from "@/lib/format";
import { asArray, asRec, type Rec } from "@/lib/types";
import { useLoad } from "@/lib/useLoad";
import { Empty, ErrorBanner, Field, PageHead, Panel, Skeleton, Stamp } from "@/components/ui";
import Approvals from "@/components/Approvals";
import { useSession } from "@/components/Shell";

const EFFECTS = ["allow", "deny", "approve", "redact"];
const OPERATORS = ["eq", "neq", "contains", "regex", "gt", "lt", "in", "exists"];

export default function Policies() {
  const { role } = useSession(); const mutate = canMutate(role);
  const list = useLoad(() => api<unknown>("/tool-policies"));
  const [form, setForm] = useState({ tool_pattern: "", effect: "approve", field: "", operator: "contains", value: "", priority: 100, enabled: true });
  const [editing, setEditing] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [evalForm, setEvalForm] = useState({ tool: "shell.exec", args: '{\n  "command": "rm -rf /tmp/cache"\n}', trust: "untrusted" });
  const [evalResult, setEvalResult] = useState<Rec | null>(null);
  const [evalErr, setEvalErr] = useState<string | null>(null);
  const rows = asArray(list.data);

  const payload = () => ({
    tool_pattern: form.tool_pattern, effect: form.effect, priority: form.priority, enabled: form.enabled,
    condition: form.field ? { field: form.field, operator: form.operator, value: form.value } : null,
  });
  async function save() {
    setErr(null);
    try {
      if (editing) await patch(`/tool-policies/${editing}`, payload());
      else await post("/tool-policies", payload());
      setEditing(null);
      setForm({ tool_pattern: "", effect: "approve", field: "", operator: "contains", value: "", priority: 100, enabled: true });
      void list.reload();
    } catch (e) { setErr(errMsg(e)); }
  }
  function edit(r: Rec) {
    const c = asRec(r.condition);
    setEditing(s(r.id, ""));
    setForm({ tool_pattern: s(pick(r, "tool_pattern", "tool"), ""), effect: s(pick(r, "effect", "action"), "approve"),
      field: s(pick(c, "field"), ""), operator: s(pick(c, "operator", "op"), "contains"),
      value: s(pick(c, "value"), ""), priority: n(pick(r, "priority"), 100), enabled: r.enabled !== false });
  }
  async function evaluate() {
    setEvalErr(null); setEvalResult(null);
    let args: unknown;
    try { args = JSON.parse(evalForm.args || "{}"); }
    catch { setEvalErr("Arguments must be valid JSON."); return; }
    try {
      setEvalResult(asRec(await post("/tool-policies/evaluate",
        { tool: evalForm.tool, arguments: args, source_trust: evalForm.trust })));
    } catch (e) { setEvalErr(errMsg(e)); }
  }

  return (
    <div>
      <PageHead coord="SYS.04 / POLICIES" title="Tool policies"
        sub="Decide what agents may execute: allow, deny, redact, or route to a human — matched on tool pattern and argument conditions." />
      {err && <div className="mb-4"><ErrorBanner msg={err} /></div>}
      <div className="grid lg:grid-cols-5 gap-4">
        <Panel title={editing ? "Edit rule" : "New rule"} coord="POL.REG" className="lg:col-span-2">
          <div className="space-y-3">
            <Field label="Tool pattern (glob)"><input disabled={!mutate} value={form.tool_pattern} placeholder="shell.* / payments.refund"
              onChange={(e) => setForm({ ...form, tool_pattern: e.target.value })} className="mono" /></Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Effect"><select disabled={!mutate} value={form.effect} onChange={(e) => setForm({ ...form, effect: e.target.value })}>
                {EFFECTS.map((x) => <option key={x} value={x}>{x}</option>)}</select></Field>
              <Field label="Priority (lower wins)"><input type="number" disabled={!mutate} value={form.priority}
                onChange={(e) => setForm({ ...form, priority: Number(e.target.value) })} className="mono" /></Field>
            </div>
            <div className="micro pt-1" style={{ color: "#8B5CF6" }}>Condition (optional)</div>
            <div className="grid grid-cols-3 gap-2">
              <Field label="Field"><input disabled={!mutate} value={form.field} placeholder="command"
                onChange={(e) => setForm({ ...form, field: e.target.value })} className="mono" /></Field>
              <Field label="Operator"><select disabled={!mutate} value={form.operator} onChange={(e) => setForm({ ...form, operator: e.target.value })}>
                {OPERATORS.map((x) => <option key={x} value={x}>{x}</option>)}</select></Field>
              <Field label="Value"><input disabled={!mutate} value={form.value} placeholder="rm -rf"
                onChange={(e) => setForm({ ...form, value: e.target.value })} className="mono" /></Field>
            </div>
            <label className="flex items-center gap-2 text-sm cursor-pointer">
              <input type="checkbox" disabled={!mutate} checked={form.enabled}
                onChange={(e) => setForm({ ...form, enabled: e.target.checked })} /> Rule enabled
            </label>
            <div className="flex gap-2">
              <button className="btn flex-1" disabled={!mutate || !form.tool_pattern.trim()} onClick={save}>
                {editing ? "Commit edit" : "Arm rule →"}</button>
              {editing && <button className="btn btn-ghost" onClick={() => setEditing(null)}>Cancel</button>}
            </div>
            {!mutate && role && <p className="micro" style={{ color: "#FFB020" }}>Read-only role ({role})</p>}
          </div>
        </Panel>

        <Panel title="Evaluate sandbox" coord="POL.EVAL" className="lg:col-span-3">
          <div className="grid sm:grid-cols-2 gap-3">
            <Field label="Tool"><input value={evalForm.tool} className="mono"
              onChange={(e) => setEvalForm({ ...evalForm, tool: e.target.value })} /></Field>
            <Field label="Source trust"><select value={evalForm.trust}
              onChange={(e) => setEvalForm({ ...evalForm, trust: e.target.value })}>
              {["trusted", "internal", "untrusted", "external"].map((x) => <option key={x} value={x}>{x}</option>)}
            </select></Field>
          </div>
          <div className="mt-3"><Field label="Arguments (JSON)">
            <textarea rows={4} value={evalForm.args} className="mono text-sm"
              onChange={(e) => setEvalForm({ ...evalForm, args: e.target.value })} /></Field></div>
          <button className="btn mt-3" onClick={evaluate}>Evaluate →</button>
          {evalErr && <div className="mt-3"><ErrorBanner msg={evalErr} /></div>}
          {evalResult && (
            <div className="border p-4 mt-4" style={{ borderColor: "#8B5CF6", background: "rgba(139,92,246,.06)" }}>
              <div className="flex flex-wrap items-center gap-3">
                <Stamp value={pick(evalResult, "decision", "effect", "action")} />
                <span className="mono text-xs" style={{ color: "#7D8B9F" }}>
                  matched: {s(pick(evalResult, "matched_policy", "policy", "rule_id"), "default")}</span>
              </div>
              {!!pick(evalResult, "reason", "explanation") &&
                <p className="text-sm mt-2">{s(pick(evalResult, "reason", "explanation"))}</p>}
              <pre className="mono text-xs mt-3 overflow-x-auto whitespace-pre-wrap break-words" style={{ color: "#7D8B9F" }}>
                {JSON.stringify(evalResult, null, 2)}</pre>
            </div>
          )}
        </Panel>
      </div>

      <Panel title="Rule ledger" coord="POL.02" className="mt-4">
        {list.loading ? <Skeleton /> : list.error ? <ErrorBanner msg={list.error} retry={list.reload} />
          : !rows.length ? <Empty msg="No tool policies armed. Default posture applies until you add a rule." /> : (
          <div className="overflow-x-auto"><table>
            <thead><tr><th>Priority</th><th>Tool pattern</th><th>Effect</th><th>Condition</th><th>State</th><th /></tr></thead>
            <tbody>{[...rows].sort((a, b) => n(a.priority) - n(b.priority)).map((r, i) => {
              const c = asRec(r.condition);
              return <tr key={s(r.id, String(i))} style={{ opacity: r.enabled === false ? 0.45 : 1 }}>
                <td className="mono">{n(pick(r, "priority"), 100)}</td>
                <td className="mono text-sm">{s(pick(r, "tool_pattern", "tool"))}</td>
                <td><Stamp value={pick(r, "effect", "action")} /></td>
                <td className="mono text-xs">{c.field ? `${s(c.field)} ${s(pick(c, "operator", "op"))} ${s(c.value)}` : "— always"}</td>
                <td><Stamp value={r.enabled === false ? "disabled" : "active"} label={r.enabled === false ? "DISABLED" : "ARMED"} /></td>
                <td><div className="flex gap-1 justify-end">
                  {mutate && <button className="btn btn-ghost !px-2 !py-1" onClick={() => edit(r)}>Edit</button>}
                  {mutate && <button className="btn btn-ghost !px-2 !py-1" onClick={async () => {
                    try { await patch(`/tool-policies/${s(r.id, "")}`, { enabled: r.enabled === false }); void list.reload(); }
                    catch (e) { setErr(errMsg(e)); }
                  }}>{r.enabled === false ? "Arm" : "Safe"}</button>}
                  {mutate && <button className="btn btn-danger !px-2 !py-1" onClick={async () => {
                    try { await del(`/tool-policies/${s(r.id, "")}`); void list.reload(); } catch (e) { setErr(errMsg(e)); }
                  }}>Delete</button>}
                </div></td>
              </tr>;
            })}</tbody>
          </table></div>)}
      </Panel>

      <Panel title="Approvals queue" coord="APR.02" className="mt-4">
        <Approvals mutate={mutate} />
      </Panel>
    </div>
  );
}
