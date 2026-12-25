import os, tempfile
_tmp = tempfile.mkdtemp(prefix="aegistrace-test-")
DB_PATH = f"{_tmp}/test.db"
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{DB_PATH}"
os.environ["SEED_DEMO"] = "true"
os.environ["JWT_SECRET"] = "test-secret-that-is-at-least-32-chars-long"
os.environ["RAZORPAY_KEY_ID"] = "rzp_test_example"
os.environ["RAZORPAY_KEY_SECRET"] = "razorpay-test-secret"
os.environ["RAZORPAY_WEBHOOK_SECRET"] = "razorpay-webhook-secret"
os.environ["STRIPE_WEBHOOK_SECRET"] = "stripe-webhook-secret"
os.environ.pop("STRIPE_SECRET_KEY", None)
os.environ["WEBHOOK_DELIVERY"] = "disabled"  # never call external URLs in tests
os.environ.pop("BUNDLE_SIGNING_PRIVATE_KEY", None)

import pytest
from fastapi.testclient import TestClient
from app.main import app

H = {"X-Requested-With": "XMLHttpRequest"}


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def demo(client):
    client.cookies.clear()
    r = client.post("/api/v1/auth/login",
                    json={"email": "demo@aegistrace.dev",
                          "password": "aegistrace-demo"}, headers=H)
    assert r.status_code == 200, r.text
    return r.json()
