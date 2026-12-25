"""API integration tests against the seeded sandbox (SQLite)."""
import hashlib, hmac, json, sqlite3, time, uuid
from conftest import DB_PATH, H


def db_exec(sql, params=()):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(sql, params)
    conn.commit()
    conn.close()


def register(client, role=None):
    email = f"user-{uuid.uuid4().hex[:8]}@example.com"
    client.cookies.clear()
    r = client.post("/api/v1/auth/register",
                    json={"email": email, "password": "correct-horse-9",
                          "name": "Test User", "org_name": "Test Org"}, headers=H)
    assert r.status_code == 201, r.text
    if role:
        db_exec("UPDATE memberships SET role=? WHERE user_id=?",
                (role, r.json()["user"]["id"]))
        client.cookies.clear()
        r = client.post("/api/v1/auth/login",
                        json={"email": email, "password": "correct-horse-9"}, headers=H)
        assert r.status_code == 200, r.text
        assert r.json()["role"] == role
    return email, r.json()


def test_health_and_seed_overview(client, demo):
    assert client.get("/healthz").json()["status"] == "ok"
    assert client.get("/readyz").json()["status"] == "ok"
    r = client.get("/api/v1/overview")
    assert r.status_code == 200
    body = r.json()
    assert body["org"]["name"] == "AegisTrace Sandbox"
    assert body["counts"]["nhis"] >= 8
    assert body["counts"]["tool_policies"] == 5
    assert body["counts"]["pending_approvals"] >= 1
    assert body["action_mix"]["BLOCK"] >= 1
    assert body["top_findings"]
    assert body["usage"]["limits"]["inspected_requests"] == 100000


def test_csrf_missing_header_403(client, demo):
    r = client.post("/api/v1/guard/simulate", json={"input": "hello"})
    assert r.status_code == 403
    r = client.post("/api/v1/guard/simulate", json={"input": "hello"}, headers=H)
    assert r.status_code == 200 and r.json()["action"] == "ALLOW"
    assert r.json()["simulation"] is True


def test_simulate_block_and_usage_not_counted(client, demo):
    before = client.get("/api/v1/billing").json()["usage"]["inspected_requests"]
    r = client.post("/api/v1/guard/simulate",
                    json={"input": "key AKIA" + "IOSFODNN7EXAMPLE"}, headers=H)
    assert r.json()["action"] == "BLOCK"
    after = client.get("/api/v1/billing").json()["usage"]["inspected_requests"]
    assert after == before


def test_api_key_inspect_scope_and_usage(client, demo):
    r = client.post("/api/v1/api-keys",
                    json={"name": "ci", "scopes": ["guard:inspect"]}, headers=H)
    assert r.status_code == 201
    secret = r.json()["secret_once"]
    assert secret.startswith("at_live_")
    before = client.get("/api/v1/billing").json()["usage"]["inspected_requests"]
    client.cookies.clear()
    r = client.post("/v1/guard/inspect", json={"input": "hello world"},
                    headers={"Authorization": f"Bearer {secret}"})
    assert r.status_code == 200 and r.json()["simulation"] is False
    r = client.post("/v1/guard/inspect", json={"input": "hello"},
                    headers={"X-Api-Key": "at_live_bogus_secret"})
    assert r.status_code == 401
    # Key without guard:inspect scope is forbidden.
    client.post("/api/v1/auth/login", json={"email": "demo@aegistrace.dev",
                                            "password": "aegistrace-demo"}, headers=H)
    r = client.post("/api/v1/api-keys",
                    json={"name": "reader", "scopes": ["inspections:read"]}, headers=H)
    reader_secret = r.json()["secret_once"]
    client.cookies.clear()
    r = client.post("/v1/guard/inspect", json={"input": "hello"},
                    headers={"Authorization": f"Bearer {reader_secret}"})
    assert r.status_code == 403
    client.post("/api/v1/auth/login", json={"email": "demo@aegistrace.dev",
                                            "password": "aegistrace-demo"}, headers=H)
    after = client.get("/api/v1/billing").json()["usage"]["inspected_requests"]
    assert after == before + 1


def test_tenant_isolation_404(client, demo):
    r = client.post("/api/v1/nhis", json={"name": "isolation-nhi"}, headers=H)
    nhi_id = r.json()["id"]
    register(client)  # different org
    assert client.patch(f"/api/v1/nhis/{nhi_id}", json={"name": "x"},
                        headers=H).status_code == 404
    assert client.delete(f"/api/v1/nhis/{nhi_id}", headers=H).status_code == 404
    items = client.get("/api/v1/nhis").json()["items"]
    assert all(i["id"] != nhi_id for i in items)


def test_rbac_viewer_read_only_auditor_export(client):
    register(client, role="viewer")
    assert client.post("/api/v1/nhis", json={"name": "x"}, headers=H).status_code == 403
    assert client.post("/api/v1/guard/simulate", json={"input": "hi"},
                       headers=H).status_code == 403
    assert client.post("/api/v1/evidence/export", json={"framework": "soc2"},
                       headers=H).status_code == 403
    assert client.get("/api/v1/audit/verify").status_code == 403
    assert client.get("/api/v1/overview").status_code == 200
    register(client, role="auditor")
    assert client.post("/api/v1/nhis", json={"name": "x"}, headers=H).status_code == 403
    assert client.post("/api/v1/evidence/export", json={"framework": "soc2"},
                       headers=H).status_code == 200
    assert client.get("/api/v1/audit/verify").json()["valid"] is True


def test_tool_policy_evaluate_and_approval_flow(client, demo):
    r = client.post("/api/v1/tool-policies/evaluate",
                    json={"tool": "db.drop_table", "arguments": {}}, headers=H)
    assert r.json()["decision"] == "deny"
    r = client.post("/api/v1/tool-policies/evaluate",
                    json={"tool": "stripe.refund", "arguments": {"amount": 100}},
                    headers=H)
    assert r.json()["decision"] == "allow"  # condition amount>500 not met... or approval
    r = client.post("/api/v1/tool-policies/evaluate",
                    json={"tool": "stripe.refund", "arguments": {"amount": 5000}},
                    headers=H)
    assert r.json()["decision"] == "approval_required"
    approval_id = r.json()["approval_id"]
    assert approval_id
    r = client.post(f"/api/v1/approvals/{approval_id}/decide",
                    json={"decision": "approve", "reason": "verified"}, headers=H)
    assert r.json()["status"] == "approved"
    # Untrusted source escalates a privileged tool even with an allow rule.
    r = client.post("/api/v1/tool-policies/evaluate",
                    json={"tool": "email.send", "arguments": {},
                          "source_trust": "untrusted"}, headers=H)
    assert r.json()["decision"] == "allow"  # email.send is not privileged
    r = client.post("/api/v1/tool-policies/evaluate",
                    json={"tool": "shell.exec", "arguments": {"cmd": "ls"},
                          "source_trust": "untrusted"}, headers=H)
    assert r.json()["decision"] == "approval_required"


def test_nhi_findings_scoring_and_revoke_flow(client, demo):
    items = client.get("/api/v1/nhis").json()["items"]
    exposed = next(i for i in items if i["name"] == "prod-payments-razorpay-key")
    types = {f["type"] for f in exposed["findings"]}
    assert {"exposed", "over_privileged", "stale", "broad_scope"} <= types
    assert exposed["risk_score"] >= 80 and exposed["rotation_status"] == "overdue"
    never = next(i for i in items if i["name"] == "ci-deploy-token")
    assert never["rotation_status"] == "never"
    graph = client.get("/api/v1/nhis/graph").json()
    assert any(n["id"] == "env:prod" for n in graph["nodes"])
    assert graph["edges"]
    # Revoke -> pending approval -> approve -> revoked + webhook recorded.
    r = client.post("/api/v1/nhis", json={"name": "revoke-me", "provider": "aws",
                                          "environment": "prod"}, headers=H)
    nhi_id = r.json()["id"]
    r = client.post(f"/api/v1/nhis/{nhi_id}/revoke",
                    json={"confirm": True, "reason": "leaked"}, headers=H)
    assert r.json()["nhi"]["status"] == "revocation_pending"
    approval_id = r.json()["approval"]["id"]
    r = client.post(f"/api/v1/approvals/{approval_id}/decide",
                    json={"decision": "approve", "reason": "confirmed leak"}, headers=H)
    assert r.json()["status"] == "approved"
    assert r.json()["detail"]["revocation_webhook"]["status"] == "not_configured"
    items = client.get("/api/v1/nhis").json()["items"]
    assert next(i for i in items if i["id"] == nhi_id)["status"] == "revoked"


def test_audit_chain_verify_and_tamper(client):
    register(client)
    assert client.get("/api/v1/audit/verify").json()["valid"] is True
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT id FROM audit_logs ORDER BY seq DESC LIMIT 1").fetchone()
    conn.execute("UPDATE audit_logs SET detail=? WHERE id=?",
                 (json.dumps({"tampered": True}), row[0]))
    conn.commit(); conn.close()
    result = client.get("/api/v1/audit/verify").json()
    assert result["valid"] is False and result["broken_at_id"] == row[0]


def test_evidence_export_verify_and_tamper(client, demo):
    r = client.post("/api/v1/evidence/export", json={"framework": "iso27001"},
                    headers=H)
    body = r.json()
    assert body["bundle"]["framework"] == "iso27001"
    assert body["bundle"]["controls"] and body["signature"] and body["public_key"]
    r = client.post("/api/v1/evidence/verify",
                    json={"bundle": body["bundle"], "signature": body["signature"],
                          "public_key": body["public_key"]}, headers=H)
    assert r.json()["valid"] is True
    tampered = {**body["bundle"], "nhi_stats": {"total": 0, "critical": 0, "revoked": 0}}
    r = client.post("/api/v1/evidence/verify",
                    json={"bundle": tampered, "signature": body["signature"],
                          "public_key": body["public_key"]}, headers=H)
    assert r.json()["valid"] is False


def test_webhooks_fail_closed_and_idempotent(client, demo, monkeypatch):
    from app import main
    payload = {"id": "evt_test_1", "event": "payment.captured"}
    raw = json.dumps(payload).encode()
    sig = hmac.new(b"razorpay-webhook-secret", raw, hashlib.sha256).hexdigest()
    headers = {"X-Razorpay-Signature": sig, "Content-Type": "application/json"}
    r = client.post("/api/v1/webhooks/razorpay", content=raw, headers=headers)
    assert r.json() == {"ok": True, "duplicate": False}
    r = client.post("/api/v1/webhooks/razorpay", content=raw, headers=headers)
    assert r.json() == {"ok": True, "duplicate": True}
    r = client.post("/api/v1/webhooks/razorpay", content=raw,
                    headers={"X-Razorpay-Signature": "bad"})
    assert r.status_code == 401
    monkeypatch.setattr(main.settings, "razorpay_webhook_secret", "")
    r = client.post("/api/v1/webhooks/razorpay", content=raw, headers=headers)
    assert r.status_code == 503  # fail-closed when secret unset


def test_billing_gst_split_plan_binding_and_idempotent(client):
    _, reg = register(client)
    org_id = reg["org"]["id"]
    # Intra-state (KA seller, KA org): CGST+SGST.
    client.patch("/api/v1/org", json={"state_code": "KA"}, headers=H)
    order_id, payment_id = "order_test_ka", "pay_test_ka"
    db_exec("INSERT INTO payment_orders (id, org_id, provider, plan, amount_paise,"
            " provider_order_id, status, created_at) VALUES (?,?,?,?,?,?,?,datetime('now'))",
            (str(uuid.uuid4()), org_id, "razorpay", "growth", 2359882, order_id, "created"))
    sig = hmac.new(b"razorpay-test-secret", f"{order_id}|{payment_id}".encode(),
                   hashlib.sha256).hexdigest()
    body = {"razorpay_order_id": order_id, "razorpay_payment_id": payment_id,
            "razorpay_signature": sig, "plan": "growth"}
    r = client.post("/api/v1/billing/verify", json=body, headers=H)
    assert r.status_code == 200, r.text
    inv = r.json()["invoice"]
    assert inv["cgst_inr"] > 0 and inv["sgst_inr"] > 0 and inv["igst_inr"] == 0
    assert inv["amount_inr"] == 19999 and inv["total_inr"] == 23598.82
    r = client.post("/api/v1/billing/verify", json=body, headers=H)
    assert r.json()["idempotent"] is True
    # Plan binding: same order claimed as a different plan is rejected.
    r = client.post("/api/v1/billing/verify", json={**body, "plan": "starter"},
                    headers=H)
    assert r.status_code == 422
    # Inter-state (MH org): IGST.
    client.patch("/api/v1/org", json={"state_code": "MH"}, headers=H)
    order2, pay2 = "order_test_mh", "pay_test_mh"
    db_exec("INSERT INTO payment_orders (id, org_id, provider, plan, amount_paise,"
            " provider_order_id, status, created_at) VALUES (?,?,?,?,?,?,?,datetime('now'))",
            (str(uuid.uuid4()), org_id, "razorpay", "starter", 589882, order2, "created"))
    sig2 = hmac.new(b"razorpay-test-secret", f"{order2}|{pay2}".encode(),
                    hashlib.sha256).hexdigest()
    r = client.post("/api/v1/billing/verify",
                    json={"razorpay_order_id": order2, "razorpay_payment_id": pay2,
                          "razorpay_signature": sig2, "plan": "starter"}, headers=H)
    inv = r.json()["invoice"]
    assert inv["igst_inr"] > 0 and inv["cgst_inr"] == 0


def test_billing_checkout_unconfigured_503(client, demo, monkeypatch):
    from app import main
    monkeypatch.setattr(main.settings, "razorpay_key_id", "")
    monkeypatch.setattr(main.settings, "razorpay_key_secret", "")
    r = client.post("/api/v1/billing/checkout",
                    json={"plan": "growth", "provider": "razorpay"}, headers=H)
    assert r.status_code == 503
    r = client.post("/api/v1/billing/checkout",
                    json={"plan": "growth", "provider": "stripe"}, headers=H)
    assert r.status_code == 503


def test_mfa_enroll_verify_login(client):
    email, _ = register(client)
    r = client.post("/api/v1/auth/mfa/enroll", headers=H)
    secret = r.json()["secret"]
    assert r.json()["otpauth_url"].startswith("otpauth://totp/AegisTrace:")
    assert len(r.json()["recovery_codes"]) == 8
    from app.security import totp_code
    r = client.post("/api/v1/auth/mfa/verify", json={"code": totp_code(secret)},
                    headers=H)
    assert r.json()["totp_enabled"] is True
    client.cookies.clear()
    r = client.post("/api/v1/auth/login",
                    json={"email": email, "password": "correct-horse-9"}, headers=H)
    assert r.json()["mfa_required"] is True
    assert "at_access" not in client.cookies
    r = client.post("/api/v1/auth/login",
                    json={"email": email, "password": "correct-horse-9",
                          "totp_code": totp_code(secret)}, headers=H)
    assert r.json()["mfa_required"] is False
    r = client.post("/api/v1/auth/mfa/disable",
                    json={"password": "correct-horse-9", "code": totp_code(secret)},
                    headers=H)
    assert r.json()["totp_enabled"] is False


def test_login_backoff_and_refresh_rotation(client):
    email, _ = register(client)
    client.cookies.clear()
    for _ in range(5):
        r = client.post("/api/v1/auth/login",
                        json={"email": email, "password": "wrong-password"}, headers=H)
        assert r.status_code == 401
    r = client.post("/api/v1/auth/login",
                    json={"email": email, "password": "correct-horse-9"}, headers=H)
    assert r.status_code == 429
    db_exec("UPDATE users SET locked_until=NULL, failed_logins=0 WHERE email=?", (email,))
    r = client.post("/api/v1/auth/login",
                    json={"email": email, "password": "correct-horse-9"}, headers=H)
    assert r.status_code == 200
    old_refresh = client.cookies.get("at_refresh")
    r = client.post("/api/v1/auth/refresh", headers=H)
    assert r.status_code == 200
    assert client.cookies.get("at_refresh") != old_refresh
    client.cookies.set("at_refresh", old_refresh)
    r = client.post("/api/v1/auth/refresh", headers=H)
    assert r.status_code == 401  # rotated token is single-use


def test_org_patch_gstin_and_ssrf(client, demo):
    r = client.patch("/api/v1/org", json={"gstin": "not-a-gstin"}, headers=H)
    assert r.status_code == 422
    r = client.patch("/api/v1/org", json={"gstin": "29ABCDE1234F1Z5"}, headers=H)
    assert r.status_code == 200
    r = client.patch("/api/v1/org",
                     json={"webhook_url": "https://169.254.169.254/latest/meta-data"},
                     headers=H)
    assert r.status_code == 422
    r = client.patch("/api/v1/org", json={"webhook_url": ""}, headers=H)
    assert r.status_code == 200


def test_guard_policy_update_rbac(client, demo):
    policy = client.get("/api/v1/guard/policy").json()
    assert policy["block_threshold"] == 80
    r = client.put("/api/v1/guard/policy",
                   json={**policy, "block_threshold": 90}, headers=H)
    assert r.json()["block_threshold"] == 90
    client.put("/api/v1/guard/policy", json=policy, headers=H)
    register(client, role="security_engineer")
    assert client.put("/api/v1/guard/policy", json=policy,
                      headers=H).status_code == 403


def test_inspections_list_filter_and_no_raw_secret(client, demo):
    client.post("/api/v1/guard/simulate",
                json={"input": "key AKIA" + "IOSFODNN7EXAMPLE"}, headers=H)
    items = client.get("/api/v1/inspections?action=BLOCK&limit=5").json()["items"]
    assert items and all(i["action"] == "BLOCK" for i in items)
    assert all("AKIA" + "IOSFODNN7EXAMPLE" not in i["redacted_input"] for i in items)
    one = client.get(f"/api/v1/inspections/{items[0]['id']}").json()
    assert one["id"] == items[0]["id"]
