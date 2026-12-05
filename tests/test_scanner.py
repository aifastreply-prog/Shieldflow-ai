import requests

from shieldflow.analysis import analyze, check_cookies, check_headers, risk_score
from shieldflow.scanner import CertInfo, SafeFetcher
from tests.conftest import GOOD_HEADERS, PUBLIC_IP, FakeTransport, fake_resolver, good_cert, resp


def fetcher_for(routes, dns=None):
    dns = dns or {"site.example.com": [PUBLIC_IP]}
    t = FakeTransport(routes)
    return SafeFetcher(resolver=fake_resolver(dns), transport=t), t


def test_follows_safe_redirect_and_sends_shieldflow_user_agent():
    f, t = fetcher_for({
        "http://site.example.com/": resp(301, [("Location", "https://site.example.com/")]),
        "https://site.example.com/": resp(200, GOOD_HEADERS),
    })
    r = f.fetch("http://site.example.com/")
    assert r.error is None and r.final_url == "https://site.example.com/"
    assert len(t.calls) == 2
    assert all("ShieldFlow" in ua for _, _, ua in t.calls)
    assert all(ip == PUBLIC_IP for _, ip, _ in t.calls)  # connected only to the validated IP


def test_blocks_redirect_to_internal_ip():
    f, t = fetcher_for({"https://site.example.com/": resp(302, [("Location", "http://169.254.169.254/latest/meta-data/")])})
    r = f.fetch("https://site.example.com/")
    assert r.response is None and "Blocked unsafe address at redirect step 1" in r.error
    assert len(t.calls) == 1  # the internal address was never requested


def test_blocks_redirect_to_domain_resolving_to_private_ip():
    f, t = fetcher_for(
        {"https://site.example.com/": resp(302, [("Location", "https://internal.example.com/admin")])},
        dns={"site.example.com": [PUBLIC_IP], "internal.example.com": ["10.0.0.7"]})
    r = f.fetch("https://site.example.com/")
    assert r.response is None and "private or internal" in r.error
    assert len(t.calls) == 1


def test_blocks_redirect_to_localhost_and_odd_port():
    for loc in ("http://localhost/", "https://site.example.com:8443/", "file:///etc/passwd",
                "http://user:pw@site.example.com/"):
        f, t = fetcher_for({"https://site.example.com/": resp(302, [("Location", loc)])})
        r = f.fetch("https://site.example.com/")
        assert r.response is None and r.error, loc
        assert len(t.calls) == 1


def test_relative_redirect_is_resolved_and_revalidated():
    f, _ = fetcher_for({
        "https://site.example.com/": resp(302, [("Location", "/home")]),
        "https://site.example.com/home": resp(200, GOOD_HEADERS),
    })
    assert f.fetch("https://site.example.com/").final_url == "https://site.example.com/home"


def test_redirect_loop_is_capped():
    f, t = fetcher_for({"https://site.example.com/": resp(302, [("Location", "https://site.example.com/")])})
    r = f.fetch("https://site.example.com/")
    assert "Too many redirects" in r.error and len(t.calls) == 6  # first request + 5 redirects


def test_timeout_is_reported():
    f, _ = fetcher_for({"https://site.example.com/": requests.exceptions.ConnectTimeout()})
    assert "timeout" in f.fetch("https://site.example.com/").error


def test_well_configured_site_scores_high():
    f, _ = fetcher_for({
        "https://site.example.com/": resp(200, GOOD_HEADERS),
        "http://site.example.com/": resp(301, [("Location", "https://site.example.com/")]),
    })
    findings = analyze(f.fetch("https://site.example.com/"), f.fetch("http://site.example.com/"),
                       good_cert(None))
    issues = [x for x in findings if not x.passed]
    assert issues == []
    assert risk_score(findings) == (100, "Low")


def test_missing_headers_detected():
    r = resp(200, [("Server", "Apache/2.4.41 (Ubuntu)"), ("X-Powered-By", "PHP/7.4.3")])
    ids = {f.check_id: f for f in check_headers(r, is_https=True)}
    for cid in ("hsts", "csp", "clickjacking", "xcto", "referrer_policy", "permissions_policy",
                "version_disclosure"):
        assert ids[cid].passed is False, cid
    assert ids["hsts"].severity == "medium"
    assert "Apache/2.4.41" in ids["version_disclosure"].evidence
    assert ids["csp"].recommendation and ids["csp"].explanation


def test_short_hsts_and_server_without_version():
    r = resp(200, [("Strict-Transport-Security", "max-age=300"), ("Server", "cloudflare")])
    ids = {f.check_id: f for f in check_headers(r, is_https=True)}
    assert ids["hsts"].passed is False and ids["hsts"].severity == "low"
    assert ids["version_disclosure"].passed is True


def test_cookie_flags():
    r = resp(200, [("Set-Cookie", "session=abc; Path=/"),
                   ("Set-Cookie", "good=1; Secure; HttpOnly; SameSite=Lax")])
    out = {f.check_id: f for f in check_cookies(r, is_https=True)}
    assert out["cookie:session"].passed is False and out["cookie:session"].severity == "medium"
    assert "Secure" in out["cookie:session"].explanation
    assert out["cookie:good"].passed is True


def test_no_https_and_no_redirect():
    f, _ = fetcher_for({"http://site.example.com/": resp(200, [])})
    findings = analyze(f.fetch("https://site.example.com/"), f.fetch("http://site.example.com/"),
                       CertInfo(valid=False, error="connection refused"))
    ids = {x.check_id: x for x in findings}
    assert ids["https"].passed is False and ids["https"].severity == "high"
    assert ids["http_redirect"].passed is False
    assert ids["tls_cert"].passed is False
    score, level = risk_score(findings)
    assert level in ("High", "Critical") and score < 65


def test_expiring_and_expired_certificates():
    from datetime import datetime, timezone

    from shieldflow.analysis import check_certificate

    def cert(days):
        return CertInfo(valid=True, days_left=days, not_after=datetime.now(timezone.utc),
                        issuer="x", tls_version="TLSv1.3")
    assert check_certificate(cert(5))[0].severity == "high"
    assert check_certificate(cert(20))[0].severity == "medium"
    assert check_certificate(cert(-1))[0].severity == "critical"
    assert check_certificate(cert(90))[0].passed is True


def test_site_down():
    f, _ = fetcher_for({})
    findings = analyze(f.fetch("https://site.example.com/"), f.fetch("http://site.example.com/"), None)
    assert {x.check_id: x for x in findings}["uptime"].passed is False


def test_server_error_flagged():
    f, _ = fetcher_for({"https://site.example.com/": resp(503, GOOD_HEADERS)})
    findings = analyze(f.fetch("https://site.example.com/"), None, good_cert(None))
    up = {x.check_id: x for x in findings}["uptime"]
    assert up.passed is False and up.severity == "high"


def test_risk_level_follows_worst_issue():
    from shieldflow.analysis import Finding
    med = [Finding("csp", "t", "medium", False, "e", "r")] * 3 + [Finding("x", "t", "low", False, "e", "r")] * 4
    assert risk_score(med)[1] == "Moderate"
    assert risk_score([Finding("h", "t", "high", False, "e", "r")])[1] == "High"
    assert risk_score([Finding("c", "t", "critical", False, "e", "r")])[1] == "Critical"
    assert risk_score([Finding("ok", "t", "info", True, "e", "r")]) == (100, "Low")


def test_redirect_to_ipv6_internal_blocked():
    f, t = fetcher_for({"https://site.example.com/": resp(301, [("Location", "http://[::ffff:10.0.0.1]/")])})
    assert f.fetch("https://site.example.com/").response is None and len(t.calls) == 1
