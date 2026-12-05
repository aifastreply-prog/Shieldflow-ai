from datetime import datetime, timedelta, timezone

import pytest

from shieldflow import audit, websites, workflow
from shieldflow.ratelimit import RateLimitError, SlidingWindowLimiter, check_scan_allowed
from shieldflow.scanner import SafeFetcher
from tests.conftest import PUBLIC_IP, FakeTransport, fake_resolver, good_cert, resp

RES = fake_resolver({"shop.example.ca": [PUBLIC_IP]})


def weak_site_fetcher():
    routes = {"https://shop.example.ca/": resp(200, [("Server", "Apache/2.4.1"), ("Set-Cookie", "sid=1")]),
              "http://shop.example.ca/": resp(200, [])}
    return SafeFetcher(resolver=RES, transport=FakeTransport(routes))


def test_sliding_window_limiter():
    now = [0.0]
    lim = SlidingWindowLimiter(3, 60, clock=lambda: now[0])
    for _ in range(3):
        assert not lim.is_blocked("k")
        lim.hit("k")
    assert lim.is_blocked("k") and not lim.is_blocked("other")
    now[0] = 61
    assert not lim.is_blocked("k")


def test_full_workflow_creates_findings_approvals_report_and_audit(conn, settings, alice, admin):
    site = websites.add_website(conn, alice, "https://shop.example.ca", attested=True, resolver=RES)
    scan = workflow.run_scan(conn, alice, site["id"], settings, fetcher=weak_site_fetcher(), cert_getter=good_cert)
    assert scan["status"] == "completed" and scan["score"] < 85
    findings = workflow.list_findings(conn, alice, scan["id"])
    assert any(f["check_id"] == "csp" and not f["passed"] for f in findings)
    stages = [r["stage"] for r in reversed(workflow.list_agent_runs(conn, alice))]
    assert list(dict.fromkeys(stages)) == workflow.STAGES   # several agents may act in one stage
    pending = workflow.list_approvals(conn, alice, "pending")
    assert pending and all(a["status"] == "pending" for a in pending)
    # every pending item is medium or worse
    sev = {f["id"]: f["severity"] for f in findings}
    fix_plans = [a for a in pending if a["action_type"] == "remediation_plan"]
    assert fix_plans and all(sev[a["finding_id"]] in ("critical", "high", "medium") for a in fix_plans)
    html = workflow.get_report(conn, alice, scan["id"])
    assert "ShieldFlow AI" in html and "shop.example.ca" in html
    actions = [e["action"] for e in audit.list_entries(conn, admin)]
    assert {"website.add", "scan.start", "scan.complete"} <= set(actions)


def test_approval_rules(conn, settings, alice, bob, admin):
    site = websites.add_website(conn, alice, "https://shop.example.ca", attested=True, resolver=RES)
    workflow.run_scan(conn, alice, site["id"], settings, fetcher=weak_site_fetcher(), cert_getter=good_cert)
    a1, a2 = [a for a in workflow.list_approvals(conn, alice, "pending") if a["action_type"] == "remediation_plan"][:2]
    with pytest.raises(workflow.WorkflowError):
        workflow.decide_approval(conn, bob, a1["id"], "approved")      # not bob's
    with pytest.raises(workflow.WorkflowError):
        workflow.decide_approval(conn, alice, a1["id"], "delete-site")  # invalid decision
    done = workflow.decide_approval(conn, alice, a1["id"], "approved", "will fix")
    assert done["status"] == "approved" and done["decided_by"] == alice["id"]
    f = conn.execute("SELECT status FROM findings WHERE id=?", (a1["finding_id"],)).fetchone()
    assert f["status"] == "remediation_approved"
    with pytest.raises(workflow.WorkflowError, match="already"):
        workflow.decide_approval(conn, alice, a1["id"], "rejected")
    assert workflow.decide_approval(conn, admin, a2["id"], "rejected")["status"] == "rejected"
    actions = [e["action"] for e in audit.list_entries(conn, admin)]
    assert "approval.approved" in actions and "approval.rejected" in actions


def test_scan_rate_limit_per_user(conn, settings, alice):
    site = websites.add_website(conn, alice, "https://shop.example.ca", attested=True, resolver=RES)
    now = datetime.now(timezone.utc)
    for i in range(5):
        conn.execute("INSERT INTO scans(website_id, user_id, status, started_at) VALUES (?,?, 'completed', ?)",
                     (site["id"], alice["id"], (now - timedelta(minutes=i)).replace(microsecond=0).isoformat()))
    conn.commit()
    with pytest.raises(RateLimitError, match="Scan limit"):
        check_scan_allowed(conn, alice["id"], site["id"], scans_per_window=5, window_minutes=60,
                           site_cooldown_seconds=0)
    # old scans fall out of the window
    later = now + timedelta(minutes=61)
    check_scan_allowed(conn, alice["id"], site["id"], scans_per_window=5, window_minutes=60,
                       site_cooldown_seconds=0, now=later)


def test_site_cooldown(conn, settings, alice):
    site = websites.add_website(conn, alice, "https://shop.example.ca", attested=True, resolver=RES)
    now = datetime.now(timezone.utc)
    conn.execute("INSERT INTO scans(website_id, user_id, status, started_at) VALUES (?,?, 'completed', ?)",
                 (site["id"], alice["id"], now.replace(microsecond=0).isoformat()))
    conn.commit()
    with pytest.raises(RateLimitError, match="recently"):
        check_scan_allowed(conn, alice["id"], site["id"], scans_per_window=50, window_minutes=60,
                           site_cooldown_seconds=300, now=now + timedelta(seconds=10))
    check_scan_allowed(conn, alice["id"], site["id"], scans_per_window=50, window_minutes=60,
                       site_cooldown_seconds=300, now=now + timedelta(seconds=301))


def test_run_scan_enforces_rate_limit(conn, settings, alice, monkeypatch):
    monkeypatch.setenv("SITE_COOLDOWN_SECONDS", "600")
    from shieldflow.config import get_settings
    s = get_settings()
    site = websites.add_website(conn, alice, "https://shop.example.ca", attested=True, resolver=RES)
    workflow.run_scan(conn, alice, site["id"], s, fetcher=weak_site_fetcher(), cert_getter=good_cert)
    with pytest.raises(RateLimitError):
        workflow.run_scan(conn, alice, site["id"], s, fetcher=weak_site_fetcher(), cert_getter=good_cert)


def test_domain_verification_dns_and_file(conn, alice):
    site = websites.add_website(conn, alice, "https://shop.example.ca", attested=True, resolver=RES)
    value = websites.expected_value(site)
    assert websites.verify_website(conn, alice, site["id"], "dns", txt_lookup=lambda n: ["other"]) is False
    seen = []
    assert websites.verify_website(conn, alice, site["id"], "dns",
                                   txt_lookup=lambda n: seen.append(n) or [value]) is True
    assert seen == ["_shieldflow-verify.shop.example.ca"]
    site2 = dict(site, id=site["id"])
    # file method
    conn.execute("UPDATE websites SET verified=0 WHERE id=?", (site2["id"],))
    conn.commit()
    r = resp(200, [])
    r.body = value.encode()
    fetcher = SafeFetcher(resolver=RES, transport=FakeTransport(
        {"https://shop.example.ca/.well-known/shieldflow-verify.txt": r}))
    assert websites.verify_website(conn, alice, site["id"], "file", fetcher=fetcher) is True
