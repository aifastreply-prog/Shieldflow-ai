"""API tests with FastAPI's TestClient (no real network for scans)."""
from fastapi.testclient import TestClient

from api.main import app
from shieldflow.url_safety import default_resolver  # noqa: F401


def client():
    return TestClient(app)


def login(c, email, pw):
    r = c.post("/api/auth/login", json={"email": email, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_health_and_modules():
    c = client()
    assert c.get("/health").json()["status"] == "ok"
    mods = c.get("/api/modules").json()
    assert len(mods) == 10 and sum(m["status"] == "Working" for m in mods) == 10


def test_plans_in_cad():
    plans = {p["code"]: p["price_cad_cents"] for p in client().get("/api/plans").json()}
    assert plans == {"starter": 2900, "professional": 7900, "business": 14900, "enterprise": None}


def test_register_login_roles_and_isolation(monkeypatch):
    import shieldflow.websites as w
    from tests.conftest import PUBLIC_IP, fake_resolver
    real = w.validate_url
    monkeypatch.setattr(w, "validate_url", lambda url, **k: real(url, resolver=fake_resolver(
        {"a.example.ca": [PUBLIC_IP]})))
    c = client()
    assert c.post("/api/auth/register", json={"email": "a@example.ca", "password": "APassword123"}).status_code == 201
    assert c.post("/api/auth/register", json={"email": "b@example.ca", "password": "BPassword123",
                                              "plan": "professional"}).status_code == 201
    assert c.post("/api/auth/register", json={"email": "c@example.ca", "password": "weak"}).status_code == 400
    assert c.post("/api/auth/login", json={"email": "a@example.ca", "password": "nope12345678"}).status_code == 401

    ha = login(c, "a@example.ca", "APassword123")
    hb = login(c, "b@example.ca", "BPassword123")
    hadmin = login(c, "admin@shieldflow.test", "AdminPass12345")

    assert c.get("/api/me").status_code == 401
    assert c.get("/api/me", headers=ha).json()["role"] == "customer"
    assert c.post("/api/websites", headers=ha, json={"url": "https://a.example.ca", "attest_ownership": False}).status_code == 400
    r = c.post("/api/websites", headers=ha, json={"url": "https://a.example.ca", "attest_ownership": True})
    assert r.status_code == 201, r.text
    site_id = r.json()["id"]
    assert c.post("/api/websites", headers=ha, json={"url": "http://127.0.0.1", "attest_ownership": True}).status_code == 400

    assert c.get("/api/websites", headers=hb).json() == []
    assert c.get(f"/api/websites/{site_id}/verification", headers=hb).status_code == 404
    assert c.post(f"/api/websites/{site_id}/scan", headers=hb).status_code == 404
    assert c.get(f"/api/websites/{site_id}/verification", headers=ha).json()["dns"]["name"] == "_shieldflow-verify.a.example.ca"

    assert c.get("/api/admin/stats", headers=ha).status_code == 403
    assert c.get("/api/admin/audit", headers=ha).status_code == 403
    stats = c.get("/api/admin/stats", headers=hadmin).json()
    assert stats["total_customers"] == 2 and stats["trialing_subscriptions"] == 2 and stats["mrr_cents"] == 0
    assert any(e["action"] == "website.add" for e in c.get("/api/admin/audit", headers=hadmin).json())

    assert c.post("/api/auth/logout", headers=ha).status_code == 200
    assert c.get("/api/me", headers=ha).status_code == 401


def test_phase2_endpoints_and_role_checks(monkeypatch):
    import shieldflow.email_security as es
    import shieldflow.websites as w
    from tests.conftest import PUBLIC_IP, fake_resolver
    from tests.test_email_security import STRONG, dns

    real = w.validate_url
    monkeypatch.setattr(w, "validate_url", lambda url, **k: real(url, resolver=fake_resolver(
        {"shop.example.ca": [PUBLIC_IP]})))
    monkeypatch.setattr(es, "default_lookup", lambda: dns(STRONG))
    c = client()
    c.post("/api/auth/register", json={"email": "a@example.ca", "password": "APassword123"})
    c.post("/api/auth/register", json={"email": "b@example.ca", "password": "BPassword123"})
    ha, hb = login(c, "a@example.ca", "APassword123"), login(c, "b@example.ca", "BPassword123")
    hadmin = login(c, "admin@shieldflow.test", "AdminPass12345")
    sid = c.post("/api/websites", headers=ha, json={"url": "https://shop.example.ca", "attest_ownership": True}).json()["id"]

    r = c.post(f"/api/websites/{sid}/email-check", headers=ha, json={"dkim_selectors": ["custom1"]})
    assert r.status_code == 200 and r.json()["check"]["grade"] == "A", r.text
    assert c.post(f"/api/websites/{sid}/email-check", headers=ha, json={}).status_code == 429   # cooldown
    assert c.post(f"/api/websites/{sid}/email-check", headers=hb, json={}).status_code == 404
    assert c.post(f"/api/websites/{sid}/email-check", headers=ha, json={"domain": "gmail.com"}).status_code in (400, 429)
    assert c.get("/api/email-checks", headers=hb).json() == []

    assert c.put(f"/api/websites/{sid}/schedule", headers=ha, json={"schedule": "weekly"}).json()["schedule"] == "weekly"
    assert c.put(f"/api/websites/{sid}/schedule", headers=hb, json={"schedule": "daily"}).status_code == 404
    assert c.put(f"/api/websites/{sid}/schedule", headers=ha, json={"schedule": "hourly"}).status_code == 422

    assert c.get("/api/vulnerabilities", headers=ha).json()["summary"]["active"] == 0
    r = c.post("/api/risks", headers=ha, json={"title": "Phishing of staff", "likelihood": 4, "impact": 3})
    assert r.status_code == 201 and r.json()["score"] == 12
    rid = r.json()["id"]
    assert c.post("/api/risks", headers=ha, json={"title": "x", "likelihood": 9, "impact": 3}).status_code == 422
    assert c.post("/api/risks", headers=hb, json={"title": "x", "likelihood": 1, "impact": 1,
                                                  "website_id": sid}).status_code == 404
    assert c.patch(f"/api/risks/{rid}", headers=hb, json={"status": "closed"}).status_code == 404
    assert c.patch(f"/api/risks/{rid}", headers=ha, json={"status": "mitigating"}).json()["status"] == "mitigating"
    assert c.get("/api/risks/heatmap", headers=ha).json()["matrix"][2][3] == 1
    assert c.get("/api/risks", headers=hb).json()["items"] == []
    assert c.get("/api/risks", headers=hadmin).json()["summary"]["open"] == 1

    assert c.post("/api/admin/run-due-scans", headers=ha).status_code == 403
    assert c.post("/api/cron/run-due-scans").status_code == 404           # disabled without CRON_TOKEN
    monkeypatch.setenv("CRON_TOKEN", "t" * 32)
    assert c.post("/api/cron/run-due-scans", headers={"X-Cron-Token": "wrong"}).status_code == 403

    stats = c.get("/api/admin/stats", headers=hadmin).json()
    assert stats["email_checks"] == 1 and stats["scheduled_sites"] == 1 and stats["risks_open"] == 1

    assert c.delete(f"/api/websites/{sid}?confirm=nope", headers=ha).status_code == 400
    assert c.delete(f"/api/websites/{sid}?confirm=shop.example.ca", headers=hb).status_code == 404
    assert c.delete(f"/api/websites/{sid}?confirm=shop.example.ca", headers=ha).json() == {"deleted": sid}
    assert c.get("/api/websites", headers=ha).json() == []
