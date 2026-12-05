"""Phase 5 API: RBAC, validation, downloads. No real network or email."""
import smtplib

from shieldflow.scanner import RawResponse, SafeFetcher
from tests.conftest import PUBLIC_IP, FakeTransport, fake_resolver
from tests.test_api import client, login


def _setup(admin, alice, bob):
    c = client()
    return (c, login(c, "alice@example.ca", "AlicePass123"), login(c, "bob@example.ca", "BobPassword1"),
            login(c, "admin@shieldflow.test", "AdminPass12345"))


def test_compliance_api_and_rbac(conn, admin, alice, bob):
    c, a, b, adm = _setup(admin, alice, bob)
    r = c.get("/api/compliance/soc2", headers=a)
    assert r.status_code == 200 and r.json()["total"] == 20 and "NOT a SOC 2 report" in r.json()["disclaimer"]
    assert c.put("/api/compliance/soc2/CC6.1", json={"status": "implemented", "evidence_note": "MFA screenshot"},
                 headers=a).status_code == 200
    assert c.get("/api/compliance/soc2", headers=a).json()["implemented"] == 1
    assert c.get(f"/api/compliance/soc2?owner_id={alice['id']}", headers=b).status_code == 404
    assert c.get(f"/api/compliance/soc2?owner_id={alice['id']}", headers=adm).json()["implemented"] == 1
    assert c.put("/api/compliance/soc2/CC6.1", json={"status": "certified"}, headers=a).status_code == 422
    assert c.put("/api/compliance/soc2/ZZZ", json={"status": "implemented"}, headers=a).status_code == 400
    assert c.get("/api/compliance/pci", headers=a).status_code == 400
    csv = c.get("/api/compliance/iso27001/export.csv", headers=a)
    assert csv.status_code == 200 and "text/csv" in csv.headers["content-type"] and "A.8.8" in csv.text
    assert c.get("/api/compliance/soc2").status_code == 401


def test_cloud_api(conn, admin, alice, bob, monkeypatch):
    c, a, b, adm = _setup(admin, alice, bob)
    q = c.get("/api/cloud/questions").json()
    assert len(q["questions"]) == 14 and "Coming soon" in q["coming_soon"]
    r = c.post("/api/cloud/assessment", json={"provider": "AWS", "answers": {"mfa_admin": "no", "backups_enabled": "yes"}},
               headers=a)
    assert r.status_code == 201 and r.json()["gaps"][0]["question_id"] == "mfa_admin"
    assert c.post("/api/cloud/assessment", json={"answers": {"mfa_admin": "perhaps"}}, headers=a).status_code == 422
    assert c.get("/api/cloud/assessment", headers=b).json()["latest"] is None
    assert c.get(f"/api/cloud/assessment?owner_id={alice['id']}", headers=adm).json()["latest"]["score"] is not None
    # storage check through a fake SSRF-safe fetcher
    from shieldflow import cloud
    body = b"<ListBucketResult></ListBucketResult>"
    monkeypatch.setattr(cloud, "default_fetcher", lambda: SafeFetcher(
        resolver=fake_resolver({"open.s3.amazonaws.com": [PUBLIC_IP]}),
        transport=FakeTransport({"https://open.s3.amazonaws.com/": RawResponse(200, [], 5, len(body), body)})))
    assert c.post("/api/cloud/storage-check", json={"url": "https://open.s3.amazonaws.com/"}, headers=a).status_code == 400
    r = c.post("/api/cloud/storage-check", json={"url": "https://open.s3.amazonaws.com/", "attested": True}, headers=a)
    assert r.status_code == 201 and r.json()["result"] == "public_listing"
    assert c.post("/api/cloud/storage-check", json={"url": "https://10.0.0.1/", "attested": True},
                  headers=a).status_code == 400
    assert len(c.get("/api/cloud/storage-checks", headers=a).json()) == 1
    assert c.get("/api/cloud/storage-checks", headers=b).json() == []


def test_incidents_api(conn, admin, alice, bob):
    c, a, b, adm = _setup(admin, alice, bob)
    r = c.post("/api/incidents", json={"title": "Phishing email", "severity": "high", "playbook": "account_compromise"},
               headers=a)
    assert r.status_code == 201
    iid = r.json()["id"]
    assert c.get(f"/api/incidents/{iid}", headers=b).status_code == 404
    assert c.patch(f"/api/incidents/{iid}", json={"status": "resolved"}, headers=b).status_code == 404
    r = c.patch(f"/api/incidents/{iid}", json={"status": "investigating", "assignee": "Sam", "note": "reset pw"},
                headers=a)
    assert r.status_code == 200 and len(r.json()["timeline"]) == 3
    assert c.patch(f"/api/incidents/{iid}", json={"status": "closed"}, headers=a).status_code == 400
    assert c.post("/api/incidents", json={"title": "x", "severity": "apocalyptic"}, headers=a).status_code == 422
    assert c.post("/api/incidents", json={"title": "x", "severity": "low", "owner_user_id": bob["id"]},
                  headers=a).status_code == 400
    assert c.get("/api/incidents", headers=a).json()["summary"]["active"] == 1
    assert c.get("/api/incidents", headers=b).json()["incidents"] == []
    assert len(c.get("/api/incidents", headers=adm).json()["incidents"]) == 1
    assert "no automatic action" in c.get("/api/incidents/playbooks").json()["note"]


def test_reports_api_downloads_and_rbac(conn, admin, alice, bob):
    c, a, b, adm = _setup(admin, alice, bob)
    assert len(c.get("/api/analytics/trends?period=week&n=4", headers=a).json()) == 4
    assert c.get("/api/analytics/trends?period=decade", headers=a).status_code == 422
    assert c.get("/api/analytics/overview", headers=a).json()["websites"] == 0
    assert c.get("/api/analytics/score-history", headers=a).json() == []
    assert c.get("/api/admin/analytics/customers", headers=a).status_code == 403
    assert len(c.get("/api/admin/analytics/customers", headers=adm).json()) == 2
    assert c.get(f"/api/admin/analytics/customers/{alice['id']}/history", headers=adm).status_code == 200
    r = c.post("/api/reports/generate", json={"kind": "executive", "format": "pdf"}, headers=a)
    assert r.status_code == 201
    rid = r.json()["id"]
    d = c.get(f"/api/reports/generated/{rid}/download", headers=a)
    assert d.status_code == 200 and d.content.startswith(b"%PDF") and "attachment" in d.headers["content-disposition"]
    assert c.get(f"/api/reports/generated/{rid}/download", headers=b).status_code == 404
    assert c.get(f"/api/reports/generated/{rid}/download", headers=adm).status_code == 200
    assert c.get("/api/reports/export/vulnerabilities.csv", headers=a).status_code == 200
    assert c.get("/api/reports/export/customer_scores.csv", headers=a).status_code == 403
    assert c.get("/api/reports/export/customer_scores.csv", headers=adm).status_code == 200
    assert c.get("/api/reports/export/passwords.csv", headers=a).status_code == 400
    assert c.post("/api/reports/generate", json={"format": "csv", "dataset": "customer_scores"}, headers=a).status_code == 403
    assert c.post("/api/reports/generate", json={"owner_id": alice["id"]}, headers=b).status_code == 404


def test_schedules_outbox_api_flow(conn, admin, alice, bob, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("no SMTP")
    monkeypatch.setattr(smtplib, "SMTP", boom)
    c, a, b, adm = _setup(admin, alice, bob)
    assert c.post("/api/report-schedules", json={"frequency": "monthly", "recipient_email": "x@evil.example"},
                  headers=a).status_code == 400
    assert c.post("/api/report-schedules", json={"frequency": "weekly"}, headers=a).status_code == 402
    r = c.post("/api/report-schedules", json={"frequency": "monthly", "kind": "technical"}, headers=a)
    assert r.status_code == 201
    sid = r.json()["id"]
    assert c.post(f"/api/report-schedules/{sid}/run", headers=b).status_code == 404
    run = c.post(f"/api/report-schedules/{sid}/run", headers=a).json()
    assert run["delivery_proposed"] is True
    appr = [x for x in c.get("/api/approvals?status=pending", headers=a).json() if x["action_type"] == "deliver_report"]
    assert len(appr) == 1
    assert c.post(f"/api/approvals/{appr[0]['id']}/decision", json={"decision": "approved"}, headers=a).status_code == 200
    ob = c.get("/api/outbox", headers=a).json()
    assert ob["real_sending_enabled"] is False and ob["items"][0]["status"] == "simulated"
    assert c.get("/api/outbox", headers=b).json()["items"] == []
    assert c.put(f"/api/report-schedules/{sid}/active", json={"active": False}, headers=a).json()["active"] == 0
    assert c.post("/api/admin/run-due-reports", headers=a).status_code == 403
    assert c.post("/api/admin/run-due-reports", headers=adm).status_code == 200
    assert c.post("/api/admin/run-daily-automation", headers=adm).status_code == 200
    assert c.delete(f"/api/report-schedules/{sid}", headers=b).status_code == 404
    assert c.delete(f"/api/report-schedules/{sid}", headers=a).status_code == 200
