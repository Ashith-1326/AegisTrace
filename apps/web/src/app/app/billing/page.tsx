"use client";
import { useState } from "react";
import { ApiError, api, errMsg, post } from "@/lib/api";
import { dt, inr, n, pick, roleAtLeast, s } from "@/lib/format";
import { asArray, asRec, type Rec } from "@/lib/types";
import { useLoad } from "@/lib/useLoad";
import { Empty, ErrorBanner, Meter, PageHead, Panel, Skeleton, Stamp } from "@/components/ui";
import { useSession } from "@/components/Shell";

declare global { interface Window { Razorpay?: new (opts: Rec) => { open: () => void } } }

const FALLBACK_PLANS: Rec[] = [
  { id: "starter", name: "Starter", price_inr: 4999 },
  { id: "growth", name: "Growth", price_inr: 19999 },
  { id: "enterprise", name: "Enterprise", price_inr: 79999 },
];

function loadRazorpay(): Promise<boolean> {
  return new Promise((resolve) => {
    if (window.Razorpay) return resolve(true);
    const el = document.createElement("script");
    el.src = "https://checkout.razorpay.com/v1/checkout.js";
    el.onload = () => resolve(true); el.onerror = () => resolve(false);
    document.body.appendChild(el);
  });
}

export default function Billing() {
  const { role, plan: currentPlan } = useSession(); const isOwner = roleAtLeast(role, "owner");
  const billing = useLoad(() => api<Rec>("/billing"));
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const d = asRec(billing.data);
  const plans = asArray(d.plans).length ? asArray(d.plans) : FALLBACK_PLANS;
  const usage = asRec(d.usage);
  const invoices = asArray(d.invoices);
  const planNow = s(pick(d, "plan", "current_plan"), currentPlan).toLowerCase();

  async function checkout(plan: Rec, provider: "razorpay" | "stripe") {
    const id = s(pick(plan, "id", "slug", "name"), "");
    setBusy(id + provider); setErr(null); setMsg(null);
    try {
      const r = asRec(await post("/billing/checkout", { plan: id, provider }));
      if (provider === "stripe") {
        const url = pick(r, "checkout_url", "url");
        if (url) { window.location.href = String(url); return; }
        setMsg("Stripe checkout session created but no redirect URL was returned. Razorpay (UPI) is the primary rail for India.");
        return;
      }
      const keyId = pick(r, "key_id", "razorpay_key_id", "key");
      const orderId = pick(r, "order_id", "razorpay_order_id", "id");
      if (!keyId || !(await loadRazorpay()) || !window.Razorpay) {
        setMsg("Razorpay checkout could not initialise in this browser. Check connectivity and retry — no charge was made.");
        return;
      }
      const rzp = new window.Razorpay({
        key: keyId, order_id: orderId, amount: pick(r, "amount"), currency: s(pick(r, "currency"), "INR"),
        name: "AegisTrace", description: `${s(pick(plan, "name"))} plan (excl. GST)`,
        handler: async (resp: Rec) => {
          try {
            await post("/billing/verify", { provider: "razorpay", ...resp });
            setMsg("Payment verified. Plan upgrade is live on your station.");
            void billing.reload();
          } catch (e) { setErr(`Payment captured but verification failed: ${errMsg(e)}`); }
        },
        modal: { ondismiss: () => setMsg("Checkout dismissed — no charge was made.") },
      });
      rzp.open();
    } catch (e) {
      if (e instanceof ApiError && e.status === 503)
        setMsg(`Payments are not configured on this deployment yet (${e.message}). The sandbox station remains fully usable; an operator must add Razorpay keys server-side to enable checkout.`);
      else setErr(errMsg(e));
    } finally { setBusy(null); }
  }

  return (
    <div>
      <PageHead coord="SYS.06 / BILLING" title="Tariff & invoices"
        sub="Rupee pricing, GST-compliant invoices, UPI via Razorpay as the primary rail. Prices exclude GST." />
      {err && <div className="mb-4"><ErrorBanner msg={err} /></div>}
      {msg && <p className="border p-4 mb-4 text-sm" style={{ borderColor: "#FFB020", background: "rgba(255,176,32,.06)" }}>{msg}</p>}
      {billing.error && <div className="mb-4"><ErrorBanner msg={billing.error} retry={billing.reload} /></div>}

      <div className="grid md:grid-cols-3 border" style={{ borderColor: "#161C26" }}>
        {plans.map((p) => {
          const id = s(pick(p, "id", "slug", "name"), "");
          const active = planNow.includes(id.toLowerCase()) || planNow === s(pick(p, "name"), "").toLowerCase();
          const price = pick(p, "price_inr", "price", "amount_inr", "monthly_inr");
          return (
            <article key={id} className="p-6 border-b md:border-b-0 md:border-r last:border-r-0 relative"
              style={{ borderColor: "#161C26", background: active ? "rgba(0,240,255,.05)" : "rgba(10,14,20,.85)" }}>
              {active && <span className="mono absolute top-0 right-0 text-[10px] px-2 py-1 uppercase tracking-[.14em]"
                style={{ background: "#39FF14", color: "#07090D" }}>Current station</span>}
              <div className="micro">TR / {id.toUpperCase()}</div>
              <h3 className="text-xl font-black uppercase mt-1">{s(pick(p, "name"))}</h3>
              <div className="mono text-4xl font-bold mt-3">{inr(price)}<span className="text-sm" style={{ color: "#93A5BB" }}>/mo</span></div>
              <div className="micro mt-1">excl. GST · +18% GST on invoice</div>
              {!!pick(p, "description") && <p className="text-sm mt-3" style={{ color: "#B9C6D6" }}>{s(pick(p, "description"))}</p>}
              <div className="space-y-2 mt-5">
                <button className="btn w-full" disabled={!isOwner || active || busy !== null}
                  onClick={() => checkout(p, "razorpay")}>
                  {active ? "Active" : busy === id + "razorpay" ? "Opening…" : "Pay via UPI / Razorpay"}</button>
                <button className="btn btn-ghost w-full" disabled={!isOwner || active || busy !== null}
                  onClick={() => checkout(p, "stripe")}>Card via Stripe (secondary)</button>
              </div>
            </article>
          );
        })}
      </div>
      {!isOwner && role && <p className="micro mt-3" style={{ color: "#FFB020" }}>Checkout needs the owner role (you are {role}).</p>}

      <div className="grid lg:grid-cols-5 gap-4 mt-4">
        <Panel title="Usage vs limits" coord="USE.01" className="lg:col-span-2">
          {billing.loading ? <Skeleton /> : (
            <div className="space-y-4">
              {([["Inspected requests (month)", "inspected_requests"], ["Protected NHIs", "protected_nhis"], ["Seats", "seats"]] as const)
                .map(([label, k]) => {
                  const current = plans.find((pl) => s(pl.id, "") === planNow);
                  return <Meter key={k} label={label} used={usage[k]} limit={asRec(current?.limits)[k]} />;
                })}
              {!Object.keys(usage).length && <Empty msg="No usage recorded this cycle yet." />}
              {!!pick(d, "period_end", "renews_at") &&
                <p className="mono text-xs" style={{ color: "#93A5BB" }}>Cycle ends {dt(pick(d, "period_end", "renews_at"))}</p>}
            </div>)}
        </Panel>
        <Panel title="Invoices (GST)" coord="INV.01" className="lg:col-span-3">
          {billing.loading ? <Skeleton /> : !invoices.length
            ? <Empty msg="No invoices yet. Paid plans generate GST invoices here (CGST/SGST or IGST by state)." /> : (
            <div className="overflow-x-auto"><table>
              <thead><tr><th>Invoice</th><th>Date</th><th>Plan</th><th>Base</th><th>GST</th><th>Total</th><th>Status</th></tr></thead>
              <tbody>{invoices.map((inv, i) => {
                const base = n(pick(inv, "amount_inr", "subtotal_inr"));
                const gst = n(pick(inv, "gst_inr", "tax_inr", "gst", "tax"), base * 0.18);
                const total = n(pick(inv, "total_inr", "total", "amount_inr"), base + gst);
                const cgst = pick(inv, "cgst_inr", "cgst"), sgst = pick(inv, "sgst_inr", "sgst"), igst = pick(inv, "igst_inr", "igst");
                return <tr key={s(inv.id, String(i))}>
                  <td className="mono text-xs">{s(pick(inv, "number", "invoice_number", "id"))}</td>
                  <td className="mono text-xs whitespace-nowrap">{dt(pick(inv, "created_at", "issued_at"))}</td>
                  <td className="mono text-xs">{s(pick(inv, "plan"))}</td>
                  <td className="mono">{inr(base)}</td>
                  <td className="mono text-xs">{inr(gst)}
                    <div style={{ color: "#93A5BB" }}>
                      {igst !== undefined ? `IGST ${inr(igst)}` : cgst !== undefined ? `CGST ${inr(cgst)} + SGST ${inr(sgst)}` : "18%"}
                    </div></td>
                  <td className="mono font-bold">{inr(total)}</td>
                  <td><Stamp value={pick(inv, "status")} /></td>
                </tr>;
              })}</tbody>
            </table></div>)}
        </Panel>
      </div>
    </div>
  );
}
