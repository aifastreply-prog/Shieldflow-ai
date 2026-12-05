"""Phase 5: compliance readiness, cloud posture, incidents, analytics/PDF/CSV, report schedules, outbox,
incident suggestions. No real network, no real email."""
import json
import smtplib
from datetime import datetime, timedelta, timezone

import pytest

from shieldflow import (accounts, analytics, audit, cloud, compliance, incidents, outbox, plans, risk, websites,
                        workflow)
from shieldflow.agents import PROPOSAL_TYPES, describe_all
from shieldflow.agents import reporting as rs
from shieldflow.modules import LIVE, MODULES
from shieldflow.scanner import CertInfo, RawResponse, SafeFetcher
from tests.conftest import GOOD_HEADERS, PUBLIC_IP, FakeTransport, fake_resolver, good_cert, resp

HOST = "shop.example.ca"
RES = fake_resolver({HOST: [PUBLIC_IP], "bob.example.ca": [PUBLIC_IP]})


def add_site(conn, user, host=HOST):
    return websites.add_website(conn, user, f"https://{host}", attested=True, resolver=fake_resolver({host: [PUBLIC_IP]}))


def site_fetcher(host=HOST, headers=None):
    return SafeFetcher(resolver=RES, transport=FakeTransport({
        f"https://{host}/": resp(200, headers if headers is not None else GOOD_HEADERS),
        f"http://{host}/": resp(301, [("Location", f"https://{host}/")])}))


def expired_cert(_t):
    return CertInfo(valid=True, not_after=datetime.now(timezone.utc) - timedelta(days=2), days_left=-2,
                    issuer="Test CA", tls_version="TLSv1.3")


def scan(conn, settings, user, site, cert=good_cert, headers=None):
    return workflow.run_scan(conn, user, site["id"], settings, fetcher=site_fetcher(site["hostname"], headers),
                             cert_getter=cert, llm=None)


def no_smtp(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("SMTP must not be used")
    monkeypatch.setattr(smtplib, "SMTP", boom)


# ---------------- modules ----------------

def test_all_ten_modules_working_with_honest_labels():
    assert len(MODULES) == 10 and all(m["status"] == LIVE for m in MODULES)
    by = {m["key"]: m for m in MODULES}
    assert "Not a certification" in by["compliance"]["summary"]
    assert "coming soon" in by["cloud"]["summary"].lower() and "never asks for cloud keys" in by["cloud"]["summary"]
    assert "approval" in by["incidents"]["summary"] and "guidance only" in by["incidents"]["summary"]
    assert "simulated outbox" in by["reports"]["summary"]


def test_version_bumped():
    from shieldflow import __version__
    assert __version__ == "0.5.0"


def test_new_proposal_types_are_non_destructive_and_permitted():
    assert {"open_incident", "deliver_report"} <= set(PROPOSAL_TYPES)
    perms = {a["name"]: set(a["permitted_actions"]) for a in describe_all()}
    assert "propose:open_incident" in perms["Security Monitoring Agent"]
    assert "propose:deliver_report" in perms["Business Automation Agent"]


# ---------------- compliance ----------------

def test_compliance_checklists_have_controls_and_disclaimer(conn, alice):
    for fw in ("soc2", "iso27001"):
        c = compliance.checklist(conn, alice, fw)
        assert c["total"] == 20 and c["readiness_pct"] == 0
        assert "NOT a SOC 2 report" in c["disclaimer"] and "NOT an audit" in c["disclaimer"]
        assert len({i["control_id"] for i in c["controls"]}) == 20


def test_compliance_readiness_math_and_not_applicable(conn, alice):
    ids = [c[0] for c in compliance.FRAMEWORKS["soc2"]["controls"]]
    for cid in ids[:5]:
        compliance.update_control(conn, alice, "soc2", cid, status="implemented", evidence_note="Policy v1 in Drive")
    compliance.update_control(conn, alice, "soc2", ids[5], status="in_progress")
    compliance.update_control(conn, alice, "soc2", ids[6], status="not_applicable")
    r = compliance.readiness(conn, alice, "soc2")
    assert r["applicable"] == 19 and r["implemented"] == 5 and r["in_progress"] == 1
    assert r["readiness_pct"] == round(100 * 5.5 / 19)
    c = compliance.checklist(conn, alice, "soc2")
    assert c["controls"][0]["evidence_note"] == "Policy v1 in Drive"
    # updating again overwrites (upsert), no duplicates
    compliance.update_control(conn, alice, "soc2", ids[0], status="in_progress")
    assert conn.execute("SELECT COUNT(*) FROM compliance_controls WHERE user_id=? AND control_id=?",
                        (alice["id"], ids[0])).fetchone()[0] == 1


def test_compliance_validation_and_isolation(conn, alice, bob, admin):
    with pytest.raises(compliance.ComplianceError):
        compliance.update_control(conn, alice, "soc2", "NOPE", status="implemented")
    with pytest.raises(compliance.ComplianceError):
        compliance.update_control(conn, alice, "soc2", "CC6.1", status="done")
    with pytest.raises(compliance.ComplianceError):
        compliance.checklist(conn, alice, "pci")
    compliance.update_control(conn, alice, "soc2", "CC6.1", status="implemented")
    with pytest.raises(compliance.ComplianceError):
        compliance.checklist(conn, bob, "soc2", owner_id=alice["id"])       # customers can't read others
    assert compliance.readiness(conn, bob, "soc2")["implemented"] == 0
    assert compliance.readiness(conn, admin, "soc2", owner_id=alice["id"])["implemented"] == 1
    compliance.update_control(conn, admin, "iso27001", "A.8.5", status="implemented", owner_id=alice["id"])
    assert compliance.readiness(conn, alice, "iso27001")["implemented"] == 1
    assert audit.list_entries(conn, admin)[0]["action"] == "compliance.control_updated"


def test_compliance_auto_evidence_from_scans_email_vulns_risks(conn, settings, alice):
    ev = compliance.auto_evidence(conn, alice["id"])
    assert ev["https"]["status"] == "none" and ev["inventory"]["status"] == "none"
    site = add_site(conn, alice)
    scan(conn, settings, alice, site)                          # well-configured site
    ev = compliance.auto_evidence(conn, alice["id"])
    assert ev["https"]["status"] == "pass" and ev["tls"]["status"] == "pass" and ev["headers"]["status"] == "pass"
    assert ev["inventory"]["status"] == "pass" and ev["monitoring"]["status"] in ("partial", "pass")
    scan(conn, settings, alice, site, cert=expired_cert, headers=[])   # now bad headers + expired cert
    ev = compliance.auto_evidence(conn, alice["id"])
    assert ev["tls"]["status"] in ("partial", "fail") and ev["headers"]["status"] == "fail"
    assert ev["vuln_mgmt"]["status"] in ("pass", "partial")
    risk.create_risk(conn, alice, "Laptop theft", likelihood=2, impact=4)
    conn.execute("INSERT INTO email_checks(website_id, user_id, requested_by, domain, status, checked_at, score, grade) "
                 "VALUES (?,?,?,?, 'completed', ?, 90, 'A')", (site["id"], alice["id"], alice["id"], HOST,
                                                               datetime.now(timezone.utc).isoformat()))
    conn.commit()
    ev = compliance.auto_evidence(conn, alice["id"])
    assert ev["risk_register"]["status"] == "pass" and ev["email_auth"]["status"] == "pass"
    c = compliance.checklist(conn, alice, "soc2")
    cc68 = next(i for i in c["controls"] if i["control_id"] == "CC6.8")
    assert cc68["status"] == "not_started"     # evidence never marks a control implemented by itself
    assert "gap" in cc68["auto_hint"]


def test_compliance_evidence_from_cloud_and_incidents(conn, alice):
    cloud.save_assessment(conn, alice, {"mfa_admin": "yes", "backups_enabled": "yes", "backups_tested": "no",
                                        "logging_enabled": "unsure"})
    incidents.create(conn, alice, "Phish", severity="medium")
    ev = compliance.auto_evidence(conn, alice["id"])
    assert ev["mfa"]["status"] == "pass" and ev["backups"]["status"] == "partial" and ev["logging"]["status"] == "fail"
    assert ev["incident_process"]["status"] == "pass" and ev["training"]["status"] == "none"


def test_compliance_csv_has_disclaimer(conn, alice):
    compliance.update_control(conn, alice, "iso27001", "A.5.1", status="implemented", evidence_note="=cmd|x")
    text = compliance.export_csv(conn, alice, "iso27001")
    assert "NOT an ISO 27001 certificate" in text and "A.5.1" in text and "Implemented" in text


# ---------------- cloud ----------------

def test_cloud_questionnaire_scoring_and_gaps(conn, alice):
    all_yes = {q: "yes" for q in cloud.QIDS}
    r = cloud.save_assessment(conn, alice, all_yes, provider="AWS")
    assert r["score"] == 100 and r["gaps"] == [] and r["level"] == "Good"
    r = cloud.save_assessment(conn, alice, {**all_yes, "mfa_admin": "no", "training": "unsure", "patching": "na"})
    assert r["score"] < 100 and r["gaps"][0]["question_id"] == "mfa_admin" and r["gaps"][0]["severity"] == "critical"
    assert len(r["gaps"]) == 2
    latest = cloud.latest_assessment(conn, alice)
    assert latest["answers"]["mfa_admin"] == "no" and len(cloud.assessment_history(conn, alice)) == 2


def test_cloud_questionnaire_rejects_bad_input_and_secrets(conn, alice, bob):
    with pytest.raises(cloud.CloudError):
        cloud.save_assessment(conn, alice, {"mfa_admin": "maybe"})
    with pytest.raises(cloud.CloudError):
        cloud.save_assessment(conn, alice, {"aws_secret": "yes"})
    with pytest.raises(cloud.CloudError):
        cloud.save_assessment(conn, alice, {})
    with pytest.raises(cloud.CloudError, match="Never enter keys"):
        cloud.save_assessment(conn, alice, {"mfa_admin": "yes"}, provider="AWS secret AKIA...")
    with pytest.raises(cloud.CloudError):
        cloud.latest_assessment(conn, bob, owner_id=alice["id"])


@pytest.mark.parametrize("url,provider", [
    ("https://my-bucket.s3.amazonaws.com/", "AWS S3"),
    ("https://s3.ca-central-1.amazonaws.com/my-bucket", "AWS S3"),
    ("https://my-bucket.s3.ca-central-1.amazonaws.com/", "AWS S3"),
    ("https://storage.googleapis.com/my-bucket", "Google Cloud Storage"),
    ("https://acct.blob.core.windows.net/files", "Azure Blob Storage"),
    ("https://space.tor1.digitaloceanspaces.com/", "DigitalOcean Spaces"),
    ("https://pub-abc.r2.dev/", "Cloudflare R2 (public)"),
])
def test_storage_url_classification(url, provider):
    norm, p = cloud.classify_storage_url(url)
    assert p == provider
    if provider == "Azure Blob Storage":
        assert norm.endswith("/files?restype=container&comp=list")


@pytest.mark.parametrize("url", ["http://my-bucket.s3.amazonaws.com/", "https://example.com/bucket",
                                 "https://127.0.0.1/", "https://localhost/x", "https://s3.amazonaws.com.evil.ca/",
                                 "https://user:pw@my-bucket.s3.amazonaws.com/", "ftp://x.s3.amazonaws.com/"])
def test_storage_url_rejects_non_provider_and_unsafe(url):
    with pytest.raises(cloud.CloudError):
        cloud.classify_storage_url(url)


def _storage_fetcher(url, response, ip=PUBLIC_IP, host="my-bucket.s3.amazonaws.com"):
    t = FakeTransport({url: response})
    return SafeFetcher(resolver=fake_resolver({host: [ip]}), transport=t), t


def test_storage_check_public_listing_is_critical(conn, alice):
    url = "https://my-bucket.s3.amazonaws.com/"
    body = b'<?xml version="1.0"?><ListBucketResult><Name>my-bucket</Name><Contents><Key>a.csv</Key></Contents></ListBucketResult>'
    f, t = _storage_fetcher(url, RawResponse(200, [], 20, len(body), body))
    r = cloud.check_storage_url(conn, alice, url, attested=True, fetcher=f)
    assert r["result"] == "public_listing" and r["severity"] == "critical"
    assert len(t.calls) == 1                                  # exactly one GET, nothing else
    assert cloud.list_storage_checks(conn, alice)[0]["result"] == "public_listing"
    assert compliance.auto_evidence(conn, alice["id"])["storage"]["status"] == "fail"


def test_storage_check_denied_notfound_object(conn, alice):
    url = "https://my-bucket.s3.amazonaws.com/"
    denied = b"<Error><Code>AccessDenied</Code></Error>"
    f, _ = _storage_fetcher(url, RawResponse(403, [], 20, len(denied), denied))
    assert cloud.check_storage_url(conn, alice, url, attested=True, fetcher=f)["result"] == "not_public"
    f, _ = _storage_fetcher(url, RawResponse(404, [], 20, 0, b""))
    assert cloud.check_storage_url(conn, alice, url, attested=True, fetcher=f)["result"] == "not_found"
    f, _ = _storage_fetcher(url, RawResponse(200, [], 20, 5, b"hello"))
    assert cloud.check_storage_url(conn, alice, url, attested=True, fetcher=f)["result"] == "public_object"


def test_storage_check_requires_attestation_and_blocks_private_ip(conn, alice):
    url = "https://my-bucket.s3.amazonaws.com/"
    with pytest.raises(cloud.CloudError, match="confirm"):
        cloud.check_storage_url(conn, alice, url, attested=False)
    f, t = _storage_fetcher(url, RawResponse(200, [], 1, 0, b""), ip="169.254.169.254")   # metadata IP
    r = cloud.check_storage_url(conn, alice, url, attested=True, fetcher=f)
    assert r["result"] == "error" and t.calls == []          # never connected


def test_storage_check_redirect_away_from_provider_not_trusted(conn, alice):
    url = "https://my-bucket.s3.amazonaws.com/"
    t = FakeTransport({url: RawResponse(302, [("Location", "https://other.example.ca/")], 5),
                       "https://other.example.ca/": RawResponse(200, [], 5, 0, b"<ListBucketResult>")})
    f = SafeFetcher(resolver=fake_resolver({"my-bucket.s3.amazonaws.com": [PUBLIC_IP], "other.example.ca": [PUBLIC_IP]}),
                    transport=t)
    r = cloud.check_storage_url(conn, alice, url, attested=True, fetcher=f)
    assert r["result"] == "error" and "redirected away" in r["detail"]


def test_storage_check_plan_limit_per_day(conn, alice):
    url = "https://my-bucket.s3.amazonaws.com/"
    for _ in range(plans.LIMITS["starter"]["cloud_checks_per_day"]):
        f, _ = _storage_fetcher(url, RawResponse(403, [], 1, 0, b""))
        cloud.check_storage_url(conn, alice, url, attested=True, fetcher=f)
    f, _ = _storage_fetcher(url, RawResponse(403, [], 1, 0, b""))
    with pytest.raises(plans.PlanLimitError):
        cloud.check_storage_url(conn, alice, url, attested=True, fetcher=f)


def test_storage_check_read_only_when_past_due(conn, alice):
    conn.execute("UPDATE subscriptions SET status='past_due' WHERE user_id=?", (alice["id"],))
    conn.commit()
    with pytest.raises(plans.PlanLimitError):
        cloud.check_storage_url(conn, alice, "https://my-bucket.s3.amazonaws.com/", attested=True,
                                fetcher=_storage_fetcher("https://my-bucket.s3.amazonaws.com/", RawResponse(403, [], 1))[0])


# ---------------- incidents ----------------

def test_incident_lifecycle_timeline_and_mttr(conn, alice):
    site = add_site(conn, alice)
    inc = incidents.create(conn, alice, "Defaced homepage", severity="high", website_id=site["id"],
                           playbook="website_security", assignee="Dev Shop")
    assert inc["status"] == "open" and [e["kind"] for e in inc["timeline"]] == ["created", "assign"]
    assert inc["playbook_steps"]["name"].startswith("Website security")
    incidents.update(conn, alice, inc["id"], status="investigating", note="Looking at logs")
    incidents.update(conn, alice, inc["id"], severity="critical")
    incidents.update(conn, alice, inc["id"], note="Host restored backup")
    with pytest.raises(incidents.IncidentError, match="Resolve"):
        incidents.update(conn, alice, inc["id"], status="closed")
    done = incidents.update(conn, alice, inc["id"], status="resolved")
    assert done["resolved_at"]
    done = incidents.update(conn, alice, inc["id"], status="closed")
    kinds = [e["kind"] for e in done["timeline"]]
    assert kinds == ["created", "assign", "status", "severity", "note", "status", "status"]
    assert done["timeline"][2]["note"] == "Looking at logs"
    s = incidents.summary(conn, alice)
    assert s["active"] == 0 and s["resolved"] == 1 and s["mean_time_to_resolve_hours"] is not None


def test_incident_validation_and_isolation(conn, alice, bob, admin):
    with pytest.raises(incidents.IncidentError):
        incidents.create(conn, alice, "", severity="low")
    with pytest.raises(incidents.IncidentError):
        incidents.create(conn, alice, "X", severity="extreme")
    with pytest.raises(incidents.IncidentError):
        incidents.create(conn, alice, "X", severity="low", playbook="hack_back")
    bsite = add_site(conn, bob, "bob.example.ca")
    with pytest.raises(incidents.IncidentError):
        incidents.create(conn, alice, "X", severity="low", website_id=bsite["id"])   # not her site
    with pytest.raises(incidents.IncidentError):
        incidents.create(conn, alice, "X", severity="low", owner_user_id=bob["id"])
    inc = incidents.create(conn, alice, "Lost phone", severity="medium", playbook="lost_device")
    with pytest.raises(incidents.IncidentError):
        incidents.get(conn, bob, inc["id"])
    with pytest.raises(incidents.IncidentError):
        incidents.update(conn, bob, inc["id"], status="resolved")
    assert incidents.list_incidents(conn, bob) == []
    assert len(incidents.list_incidents(conn, admin)) == 1
    with pytest.raises(incidents.IncidentError, match="Nothing"):
        incidents.update(conn, alice, inc["id"])
    a2 = incidents.create(conn, admin, "For alice", severity="low", owner_user_id=alice["id"])
    assert a2["user_id"] == alice["id"] and len(incidents.list_incidents(conn, alice)) == 2


def test_playbooks_are_guidance_only_and_mention_pipeda():
    assert "no automatic action" in incidents.GUIDANCE_NOTE
    text = " ".join(" ".join(p["steps"]) for p in incidents.PLAYBOOKS.values())
    assert "Privacy" in text and "24 months" in text
    assert set(incidents.CHECK_PLAYBOOK.values()) <= set(incidents.PLAYBOOKS)


def test_critical_finding_suggests_incident_only_after_approval(conn, settings, alice):
    site = add_site(conn, alice)
    scan(conn, settings, alice, site, cert=expired_cert)
    sugg = [a for a in workflow.list_approvals(conn, alice, "pending") if a["action_type"] == "open_incident"]
    assert len(sugg) == 1 and "TLS certificate expired" in sugg[0]["description"]
    assert sugg[0]["requested_by_agent"] == "Security Monitoring Agent"
    assert incidents.list_incidents(conn, alice) == []                    # nothing opened yet
    # a second scan does not duplicate the pending suggestion
    scan(conn, settings, alice, site, cert=expired_cert)
    assert len([a for a in workflow.list_approvals(conn, alice, "pending") if a["action_type"] == "open_incident"]) == 1
    workflow.decide_approval(conn, alice, sugg[0]["id"], "approved")
    inc = incidents.list_incidents(conn, alice)
    assert len(inc) == 1 and inc[0]["source"] == "suggested" and inc[0]["severity"] == "critical"
    assert inc[0]["playbook"] == "website_security" and inc[0]["website_id"] == site["id"]
    # while the incident is open, new scans don't suggest it again
    scan(conn, settings, alice, site, cert=expired_cert)
    assert not [a for a in workflow.list_approvals(conn, alice, "pending") if a["action_type"] == "open_incident"]


def test_rejected_incident_suggestion_creates_nothing_and_good_scan_suggests_nothing(conn, settings, alice):
    site = add_site(conn, alice)
    scan(conn, settings, alice, site)
    assert not [a for a in workflow.list_approvals(conn, alice, "pending") if a["action_type"] == "open_incident"]
    scan(conn, settings, alice, site, cert=expired_cert)
    s = next(a for a in workflow.list_approvals(conn, alice, "pending") if a["action_type"] == "open_incident")
    workflow.decide_approval(conn, alice, s["id"], "rejected")
    assert incidents.list_incidents(conn, alice) == []


def test_incident_csv(conn, alice):
    incidents.create(conn, alice, "=HYPERLINK(evil)", severity="low")
    text = incidents.export_csv(conn, alice)
    assert "severity" in text.splitlines()[0]


# ---------------- analytics / reports ----------------

def test_trends_history_and_overview(conn, settings, alice):
    site = add_site(conn, alice)
    scan(conn, settings, alice, site, headers=[])
    scan(conn, settings, alice, site)
    hist = analytics.score_history(conn, alice)
    assert len(hist) == 2 and hist[0]["score"] < hist[1]["score"]
    tr = analytics.trends(conn, alice, period="month", n=3)
    assert len(tr) == 3 and tr[-1]["scans"] == 2 and tr[-1]["avg_score"] is not None
    assert tr[-1]["issues_found"] >= 1 and tr[-1]["issues_fixed"] >= 0
    wk = analytics.trends(conn, alice, period="week", n=4)
    assert len(wk) == 4 and wk[-1]["scans"] == 2
    ov = analytics.overview(conn, alice)
    assert ov["websites"] == 1 and ov["avg_score"] == hist[-1]["score"] and ov["soc2_readiness"] == 0
    with pytest.raises(analytics.ReportError):
        analytics.trends(conn, alice, period="year")


def test_score_change_30d(conn, settings, alice):
    site = add_site(conn, alice)
    scan(conn, settings, alice, site, headers=[])
    old = (datetime.now(timezone.utc) - timedelta(days=40)).replace(microsecond=0).isoformat()
    conn.execute("UPDATE scans SET started_at=?", (old,))
    conn.commit()
    scan(conn, settings, alice, site)
    ov = analytics.overview(conn, alice)
    assert ov["score_change_30d"] is not None and ov["score_change_30d"] > 0


def test_customer_scores_admin_only(conn, settings, admin, alice, bob):
    scan(conn, settings, alice, add_site(conn, alice))
    cs = analytics.customer_scores(conn, admin)
    assert {c["email"] for c in cs} == {"alice@example.ca", "bob@example.ca"}
    assert next(c for c in cs if c["email"] == "alice@example.ca")["avg_score"] is not None
    with pytest.raises(analytics.ReportError):
        analytics.customer_scores(conn, alice)
    assert len(analytics.customer_score_history(conn, admin, alice["id"])) == 6


def test_csv_exports_and_formula_injection(conn, settings, alice, bob):
    site = add_site(conn, alice)
    scan(conn, settings, alice, site, headers=[])
    for ds in ("score_history", "vulnerabilities", "findings", "incidents", "trends", "compliance_soc2"):
        assert analytics.export_csv(conn, alice, ds).strip()
    incidents.create(conn, alice, "=cmd|' /C calc'!A0", severity="low")
    assert "'=cmd" in analytics.export_csv(conn, alice, "incidents")
    assert HOST not in analytics.export_csv(conn, bob, "findings")
    with pytest.raises(analytics.ReportError):
        analytics.export_csv(conn, alice, "users")
    with pytest.raises(analytics.ReportError):
        analytics.export_csv(conn, alice, "findings", owner_id=bob["id"])


def test_pdf_reports_executive_and_technical(conn, settings, alice):
    site = add_site(conn, alice)
    scan(conn, settings, alice, site, cert=expired_cert, headers=[])
    incidents.create(conn, alice, "Cert expired — renew → now", severity="critical")   # non-latin-1 chars
    cloud.save_assessment(conn, alice, {"mfa_admin": "no"})
    for kind in ("executive", "technical"):
        title, pdf = analytics.build_pdf(conn, alice, kind)
        assert pdf[:5] == b"%PDF-" and len(pdf) > 1500
        assert kind.capitalize() in title
    with pytest.raises(analytics.ReportError):
        analytics.build_pdf(conn, alice, "marketing")


def test_pdf_with_no_data_still_works(conn, alice):
    _t, pdf = analytics.build_pdf(conn, alice, "executive")
    assert pdf.startswith(b"%PDF-")


def test_generated_reports_stored_scoped_and_downloadable(conn, alice, bob, admin):
    g = analytics.generate(conn, alice, "executive", "pdf")
    c = analytics.generate(conn, alice, "technical", "csv", dataset="vulnerabilities")
    assert g["format"] == "pdf" and c["format"] == "csv"
    assert [r["id"] for r in analytics.list_generated(conn, alice)] == [c["id"], g["id"]]
    assert analytics.list_generated(conn, bob) == []
    with pytest.raises(analytics.ReportError):
        analytics.get_generated(conn, bob, g["id"])
    r = analytics.get_generated(conn, admin, g["id"])
    assert bytes(r["content"]).startswith(b"%PDF") and analytics.filename(r).endswith(".pdf")
    ga = analytics.generate(conn, admin, "executive", "pdf", owner_id=alice["id"])
    assert analytics.get_generated(conn, alice, ga["id"])["user_id"] == alice["id"]
    with pytest.raises(analytics.ReportError):
        analytics.generate(conn, alice, "executive", "docx")
    with pytest.raises(analytics.ReportError):
        analytics.generate(conn, bob, "executive", "pdf", owner_id=alice["id"])


# ---------------- schedules, outbox, automation ----------------

def test_schedule_customer_only_own_email_and_plan_rules(conn, alice, bob, admin):
    with pytest.raises(rs.ScheduleError, match="own account"):
        rs.create_schedule(conn, alice, kind="executive", frequency="monthly", recipient_email="x@evil.example")
    with pytest.raises(plans.PlanLimitError):                      # starter: monthly only
        rs.create_schedule(conn, alice, kind="executive", frequency="weekly")
    s = rs.create_schedule(conn, alice, kind="executive", frequency="monthly")
    assert s["recipient_email"] == "alice@example.ca" and s["active"] == 1
    with pytest.raises(plans.PlanLimitError):                      # starter: 1 schedule
        rs.create_schedule(conn, alice, kind="technical", frequency="monthly")
    rs.create_schedule(conn, bob, kind="technical", frequency="weekly")
    with pytest.raises(rs.ScheduleError):
        rs.create_schedule(conn, alice, kind="weird", frequency="monthly")
    with pytest.raises(rs.ScheduleError):
        rs.get_schedule(conn, bob, s["id"])
    assert len(rs.list_schedules(conn, admin)) == 2 and len(rs.list_schedules(conn, alice)) == 1
    a = rs.create_schedule(conn, admin, kind="executive", frequency="weekly", recipient_email="ceo@alice.example.ca",
                           owner_id=bob["id"])
    assert a["user_id"] == bob["id"]
    rs.set_active(conn, alice, s["id"], False)
    assert rs.get_schedule(conn, alice, s["id"])["active"] == 0
    rs.delete_schedule(conn, alice, s["id"])
    with pytest.raises(rs.ScheduleError):
        rs.get_schedule(conn, alice, s["id"])


def test_due_schedule_builds_pdf_and_proposes_delivery_only(conn, settings, alice, monkeypatch):
    no_smtp(monkeypatch)
    monkeypatch.delenv("EMAIL_SENDING_ENABLED", raising=False)
    scan(conn, settings, alice, add_site(conn, alice))
    s = rs.create_schedule(conn, alice, kind="executive", frequency="monthly")
    out = rs.run_due_reports(conn)
    assert len(out) == 1 and out[0]["delivery_proposed"] is True
    rep = analytics.get_generated(conn, alice, out[0]["report_id"])
    assert rep["source"] == "scheduled" and bytes(rep["content"]).startswith(b"%PDF")
    nxt = rs.get_schedule(conn, alice, s["id"])
    assert nxt["last_run_at"] and nxt["next_run_at"] > nxt["last_run_at"]
    assert rs.run_due_reports(conn) == []                         # not due again until next month
    appr = next(a for a in workflow.list_approvals(conn, alice, "pending") if a["action_type"] == "deliver_report")
    assert appr["requested_by_agent"] == "Business Automation Agent"
    assert outbox.list_outbox(conn, alice) == []                  # nothing delivered before approval
    run = workflow.get_run(conn, alice, out[0]["run_id"])
    assert [st["stage"] for st in run["stages"]] == ["DATA COLLECTION", "ANALYSIS", "RISK DECISION", "HUMAN APPROVAL",
                                                     "REPORT"]
    res = workflow.decide_approval(conn, alice, appr["id"], "approved")
    assert res["status"] == "approved"
    ob = outbox.list_outbox(conn, alice)
    assert len(ob) == 1 and ob[0]["status"] == "simulated" and ob[0]["report_id"] == out[0]["report_id"]
    assert "NOT sent" in outbox.mode_label()


def test_run_now_does_not_duplicate_pending_delivery(conn, alice):
    s = rs.create_schedule(conn, alice, kind="technical", frequency="monthly")
    r1 = rs.run_now(conn, alice, s["id"])
    r2 = rs.run_now(conn, alice, s["id"])
    assert r1["delivery_proposed"] and not r2["delivery_proposed"] and r1["report_id"] != r2["report_id"]


def test_schedule_skipped_when_subscription_past_due(conn, alice):
    s = rs.create_schedule(conn, alice, kind="executive", frequency="monthly")
    conn.execute("UPDATE subscriptions SET status='past_due' WHERE user_id=?", (alice["id"],))
    conn.commit()
    out = rs.run_due_reports(conn)
    assert "skipped" in out[0] and analytics.list_generated(conn, alice) == []
    assert rs.get_schedule(conn, alice, s["id"])["next_run_at"] > datetime.now(timezone.utc).isoformat()


def test_rejected_delivery_sends_nothing(conn, alice, monkeypatch):
    no_smtp(monkeypatch)
    s = rs.create_schedule(conn, alice, kind="executive", frequency="monthly")
    rs.run_now(conn, alice, s["id"])
    appr = next(a for a in workflow.list_approvals(conn, alice, "pending") if a["action_type"] == "deliver_report")
    workflow.decide_approval(conn, alice, appr["id"], "rejected")
    assert outbox.list_outbox(conn, alice) == []


def test_real_sending_only_when_enabled_and_after_approval(conn, alice, monkeypatch):
    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context=None):
            sent.append("starttls")

        def login(self, u, p):
            sent.append("login")

        def send_message(self, msg):
            sent.append(msg)

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setenv("EMAIL_SENDING_ENABLED", "true")
    monkeypatch.setenv("SMTP_HOST", "smtp.example.ca")
    monkeypatch.setenv("SMTP_FROM", "reports@shieldflow.example.ca")
    monkeypatch.setenv("SMTP_USERNAME", "u")
    monkeypatch.setenv("SMTP_PASSWORD", "p")
    assert outbox.sending_enabled()
    s = rs.create_schedule(conn, alice, kind="executive", frequency="monthly")
    rs.run_now(conn, alice, s["id"])
    assert sent == []                                              # nothing before approval
    appr = next(a for a in workflow.list_approvals(conn, alice, "pending") if a["action_type"] == "deliver_report")
    workflow.decide_approval(conn, alice, appr["id"], "approved")
    msg = sent[-1]
    assert msg["To"] == "alice@example.ca" and "starttls" in sent
    assert any(p.get_filename().endswith(".pdf") for p in msg.iter_attachments())
    assert outbox.list_outbox(conn, alice)[0]["status"] == "sent"


def test_sending_failure_recorded_and_daily_cap(conn, alice, monkeypatch):
    def broken(*a, **k):
        raise OSError("connection refused")
    monkeypatch.setattr(smtplib, "SMTP", broken)
    monkeypatch.setenv("EMAIL_SENDING_ENABLED", "true")
    monkeypatch.setenv("SMTP_HOST", "smtp.example.ca")
    monkeypatch.setenv("SMTP_FROM", "r@example.ca")
    s = rs.create_schedule(conn, alice, kind="executive", frequency="monthly")
    rs.run_now(conn, alice, s["id"])
    appr = next(a for a in workflow.list_approvals(conn, alice, "pending") if a["action_type"] == "deliver_report")
    workflow.decide_approval(conn, alice, appr["id"], "approved")
    ob = outbox.list_outbox(conn, alice)[0]
    assert ob["status"] == "failed" and "connection refused" in ob["detail"]
    monkeypatch.setenv("EMAIL_MAX_PER_DAY", "0")
    rs.run_now(conn, alice, s["id"])
    appr = next(a for a in workflow.list_approvals(conn, alice, "pending") if a["action_type"] == "deliver_report")
    workflow.decide_approval(conn, alice, appr["id"], "approved")
    assert "cap" in outbox.list_outbox(conn, alice)[0]["detail"]


def test_enabled_flag_alone_is_not_enough(monkeypatch):
    monkeypatch.setenv("EMAIL_SENDING_ENABLED", "true")
    monkeypatch.delenv("SMTP_HOST", raising=False)
    assert not outbox.sending_enabled()
    monkeypatch.setenv("EMAIL_SENDING_ENABLED", "false")
    monkeypatch.setenv("SMTP_HOST", "x")
    monkeypatch.setenv("SMTP_FROM", "a@b.ca")
    assert not outbox.sending_enabled()


def test_renewal_draft_approval_goes_to_simulated_outbox(conn, admin, alice, monkeypatch):
    from shieldflow.agents.automation import draft_renewal_reminders
    no_smtp(monkeypatch)
    conn.execute("UPDATE subscriptions SET trial_end=? WHERE user_id=?",
                 ((datetime.now(timezone.utc) + timedelta(days=2)).isoformat(), alice["id"]))
    conn.commit()
    assert draft_renewal_reminders(conn, admin)["drafts"] == 1
    d = next(a for a in workflow.list_approvals(conn, admin, "pending") if a["action_type"] == "email_draft")
    workflow.decide_approval(conn, admin, d["id"], "approved")
    ob = outbox.list_outbox(conn, admin)
    assert len(ob) == 1 and ob[0]["status"] == "simulated" and ob[0]["to_email"] == "alice@example.ca"
    assert outbox.list_outbox(conn, alice) == []                  # owned by the admin's approval


def test_invalid_recipient_puts_approval_back(conn, admin):
    conn.execute("INSERT INTO approvals(user_id, action_type, description, requested_by_agent, status, created_at, payload) "
                 "VALUES (?, 'email_draft', 'x', 'test', 'pending', ?, ?)",
                 (admin["id"], datetime.now(timezone.utc).isoformat(),
                  json.dumps({"to": "bad\nBcc: x@y.z", "subject": "s", "body": "b"})))
    conn.commit()
    aid = conn.execute("SELECT MAX(id) FROM approvals").fetchone()[0]
    with pytest.raises(workflow.WorkflowError):
        workflow.decide_approval(conn, admin, aid, "approved")
    assert conn.execute("SELECT status FROM approvals WHERE id=?", (aid,)).fetchone()[0] == "pending"


def test_daily_automation_runs_once_per_day(conn, admin, alice):
    conn.execute("UPDATE subscriptions SET trial_end=? WHERE user_id=?",
                 ((datetime.now(timezone.utc) + timedelta(days=2)).isoformat(), alice["id"]))
    conn.commit()
    r1 = rs.run_daily_automation(conn)
    assert r1["drafts"] == 1
    assert "already ran" in rs.run_daily_automation(conn)["skipped"]
    later = datetime.now(timezone.utc) + timedelta(hours=25)
    r3 = rs.run_daily_automation(conn, now=later)
    assert r3["drafts"] == 0                                      # 25-day de-duplication of drafts


def test_scheduler_loop_calls_phase5_jobs():
    import inspect
    from shieldflow import scheduler
    src = inspect.getsource(scheduler.start_background)
    assert "run_due_reports" in src and "run_daily_automation" in src


# ---------------- account export / deletion include Phase 5 data ----------------

def test_export_and_deletion_cover_phase5_tables(conn, admin, alice):
    compliance.update_control(conn, alice, "soc2", "CC6.1", status="implemented")
    cloud.save_assessment(conn, alice, {"mfa_admin": "yes"})
    inc = incidents.create(conn, alice, "x", severity="low")
    rs.create_schedule(conn, alice, kind="executive", frequency="monthly")
    analytics.generate(conn, alice, "executive", "pdf")
    data = accounts.export_data(conn, alice)
    for k in ("compliance_controls", "cloud_assessments", "incidents", "incident_events", "report_schedules",
              "generated_reports", "outbox", "cloud_storage_checks"):
        assert k in data
    assert data["incidents"][0]["id"] == inc["id"] and "content" not in data["generated_reports"][0]
    aid = accounts.request_deletion(conn, alice, "alice@example.ca")
    workflow.decide_approval(conn, admin, aid, "approved")
    for t in ("compliance_controls", "cloud_assessments", "incidents", "report_schedules", "generated_reports"):
        assert conn.execute(f"SELECT COUNT(*) FROM {t} WHERE user_id=?", (alice["id"],)).fetchone()[0] == 0


def test_website_delete_keeps_incident_but_unlinks(conn, alice):
    site = add_site(conn, alice)
    inc = incidents.create(conn, alice, "x", severity="low", website_id=site["id"])
    websites.delete_website(conn, alice, site["id"], HOST)
    assert incidents.get(conn, alice, inc["id"])["website_id"] is None


def test_admin_unknown_customer_is_clean_error(conn, admin):
    with pytest.raises(compliance.ComplianceError):
        compliance.update_control(conn, admin, "soc2", "CC6.1", status="implemented", owner_id=9999)
    with pytest.raises(cloud.CloudError):
        cloud.save_assessment(conn, admin, {"mfa_admin": "yes"}, owner_id=9999)
    with pytest.raises(incidents.IncidentError):
        incidents.create(conn, admin, "x", severity="low", owner_user_id=9999)
    with pytest.raises(analytics.ReportError):
        analytics.generate(conn, admin, "executive", "pdf", owner_id=9999)
    with pytest.raises(rs.ScheduleError):
        rs.create_schedule(conn, admin, kind="executive", frequency="weekly", owner_id=9999)


def test_md_safe_neutralises_markdown_in_labels():
    import re
    src = open(__import__("pathlib").Path(__file__).resolve().parent.parent / "app.py").read()
    body = src[src.index("def md_safe"):src.index("STATUS_ICON = {")]
    ns = {"re": re}
    exec(body, ns)
    out = ns["md_safe"]("[x](javascript:alert(1)) **b**")
    assert "\\[" in out and "\\(" in out and "\\*" in out


def test_compliance_frameworks_have_unique_ids_and_known_evidence_keys():
    for fw in compliance.FRAMEWORKS.values():
        ids = [c[0] for c in fw["controls"]]
        assert len(ids) == len(set(ids))
        for c in fw["controls"]:
            assert set(c[4]) <= set(compliance.EVIDENCE_LABEL)


def test_pdf_text_sanitiser_handles_unicode():
    assert analytics._t("Fix — now → done “ok” 🚀") == "Fix - now -> done \"ok\" ?"


def test_trends_limits_n():
    assert len(analytics._periods("month", 24)) == 24 and analytics._periods("week", 1)[0].count("-W") == 1


def test_monthly_next_run_handles_year_end_and_short_months():
    d = datetime(2026, 12, 31, 9, 0, tzinfo=timezone.utc)
    assert rs._next("monthly", d) == datetime(2027, 1, 28, 9, 0, tzinfo=timezone.utc)
    assert rs._next("weekly", d) == d + timedelta(days=7)


def test_admin_schedule_any_recipient_but_valid_email(conn, admin, alice):
    with pytest.raises(rs.ScheduleError):
        rs.create_schedule(conn, admin, kind="executive", frequency="weekly", recipient_email="not-an-email",
                           owner_id=alice["id"])
    s = rs.create_schedule(conn, admin, kind="executive", frequency="monthly", recipient_email="Owner@Alice.example.CA",
                           owner_id=alice["id"])        # the customer's plan (Starter: monthly) still applies
    assert s["recipient_email"] == "owner@alice.example.ca"


def test_inactive_owner_schedule_is_switched_off(conn, alice):
    s = rs.create_schedule(conn, alice, kind="executive", frequency="monthly")
    conn.execute("UPDATE users SET is_active=0 WHERE id=?", (alice["id"],))
    conn.commit()
    assert rs.run_due_reports(conn) == []
    assert conn.execute("SELECT active FROM report_schedules WHERE id=?", (s["id"],)).fetchone()[0] == 0


def test_resume_schedule_rechecks_plan_limit(conn, alice):
    s1 = rs.create_schedule(conn, alice, kind="executive", frequency="monthly")
    rs.set_active(conn, alice, s1["id"], False)
    rs.create_schedule(conn, alice, kind="technical", frequency="monthly")     # slot free again
    with pytest.raises(plans.PlanLimitError):
        rs.set_active(conn, alice, s1["id"], True)


def test_outbox_scoping(conn, admin, alice, bob):
    s = rs.create_schedule(conn, alice, kind="executive", frequency="monthly")
    rs.run_now(conn, alice, s["id"])
    a = next(x for x in workflow.list_approvals(conn, alice, "pending") if x["action_type"] == "deliver_report")
    with pytest.raises(workflow.WorkflowError):
        workflow.decide_approval(conn, bob, a["id"], "approved")           # not bob's
    workflow.decide_approval(conn, admin, a["id"], "approved")             # admin may decide
    assert len(outbox.list_outbox(conn, alice)) == 1 and outbox.list_outbox(conn, bob) == []
    assert len(outbox.list_outbox(conn, admin)) == 1


def test_incident_suggestion_audit_and_agent_activity(conn, settings, alice, admin):
    site = add_site(conn, alice)
    scan(conn, settings, alice, site, cert=expired_cert)
    run = workflow.list_runs(conn, alice)[0]
    det = workflow.get_run(conn, alice, run["id"])
    hum = next(s for s in det["stages"] if s["stage"] == "HUMAN APPROVAL")
    assert "1 incident suggestion(s)" in hum["summary"]
    s = next(a for a in workflow.list_approvals(conn, alice, "pending") if a["action_type"] == "open_incident")
    workflow.decide_approval(conn, alice, s["id"], "approved")
    acts = [e["action"] for e in audit.list_entries(conn, admin)]
    assert "incident.created" in acts and "approval.approved" in acts


def test_storage_check_never_sends_credentials_or_cookies(conn, alice):
    url = "https://my-bucket.s3.amazonaws.com/"
    seen = []

    def transport(target, ip, headers, ct, rt, mb):
        seen.append(dict(headers))
        return RawResponse(403, [], 1, 0, b"AccessDenied")
    f = SafeFetcher(resolver=fake_resolver({"my-bucket.s3.amazonaws.com": [PUBLIC_IP]}), transport=transport)
    cloud.check_storage_url(conn, alice, url, attested=True, fetcher=f)
    assert len(seen) == 1 and not any(k.lower() in ("authorization", "cookie", "x-amz-security-token")
                                      for k in seen[0])
