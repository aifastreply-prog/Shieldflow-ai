"""Turns raw scan data into plain-language findings and a risk score.

This is rule-based (no AI guessing): every finding comes from a concrete,
observable fact such as a missing header or an expiring certificate.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from .scanner import CertInfo, FetchResult, RawResponse

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
PENALTY = {"critical": 40, "high": 20, "medium": 10, "low": 4, "info": 0}


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    passed: bool
    explanation: str
    recommendation: str
    evidence: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _ok(check_id, title, explanation, evidence=""):
    return Finding(check_id, title, "info", True, explanation, "No action needed.", evidence)


def _bad(check_id, title, severity, explanation, recommendation, evidence=""):
    return Finding(check_id, title, severity, False, explanation, recommendation, evidence)


# ---------------- individual checks ----------------

def check_availability(https: FetchResult, http: FetchResult | None) -> list[Finding]:
    """Is the site up, and does it answer quickly?"""
    out = []
    best = https if https.response else http
    if not best or not best.response:
        err = https.error or (http.error if http else "unknown error")
        out.append(_bad("uptime", "Website unreachable", "high",
                        "ShieldFlow could not load the website, so visitors may not be able to either.",
                        "Check that the website and its hosting are online and that the domain's DNS is correct.",
                        err))
        return out
    resp = best.response
    if resp.status >= 500:
        out.append(_bad("uptime", "Website returns a server error", "high",
                        f"The page answered with HTTP {resp.status}, which means the server has a problem.",
                        "Check your hosting/server error logs and fix the error.", f"HTTP {resp.status}"))
    elif resp.status >= 400:
        out.append(_bad("uptime", "Page returns an error status", "low",
                        f"The page answered with HTTP {resp.status}. The registered URL may be wrong or protected.",
                        "Make sure the registered URL is the public home page of your site.", f"HTTP {resp.status}"))
    else:
        out.append(_ok("uptime", "Website is online", f"The page loaded (HTTP {resp.status}).",
                       f"HTTP {resp.status}"))
    total_ms = sum(h.get("ms", 0) for h in best.hops)
    if total_ms > 3000:
        out.append(_bad("response_time", "Slow response time", "low",
                        f"The page took {total_ms} ms to respond. Slow sites lose visitors and can signal overload.",
                        "Consider caching, a CDN, or a faster hosting plan.", f"{total_ms} ms"))
    else:
        out.append(_ok("response_time", "Response time OK", f"The page responded in {total_ms} ms.", f"{total_ms} ms"))
    return out


def check_https(https: FetchResult, http: FetchResult | None) -> list[Finding]:
    out = []
    if https.response and https.final_url and https.final_url.startswith("https://"):
        out.append(_ok("https", "HTTPS available", "The site loads over an encrypted HTTPS connection.",
                       https.final_url))
    else:
        out.append(_bad("https", "HTTPS not available", "high",
                        "The site could not be loaded securely over HTTPS. Data sent by visitors (forms, logins) "
                        "could be read or changed by others on the network.",
                        "Enable HTTPS. Most hosts offer a free certificate (for example Let's Encrypt).",
                        https.error or (https.final_url or "")))
    if http is not None:
        if http.final_url and http.final_url.startswith("https://"):
            out.append(_ok("http_redirect", "HTTP redirects to HTTPS",
                           "Visitors who type http:// are sent to the secure version.", http.final_url))
        elif http.response:
            out.append(_bad("http_redirect", "HTTP does not redirect to HTTPS", "medium",
                            "Visitors who type http:// stay on the unencrypted version of the site.",
                            "Add a permanent (301) redirect from http:// to https:// in your hosting settings.",
                            http.final_url or ""))
        else:
            out.append(_ok("http_redirect", "Plain HTTP not served",
                           "The site does not answer on unencrypted HTTP (port 80).", http.error or ""))
    return out


def check_certificate(cert: CertInfo | None) -> list[Finding]:
    if cert is None:
        return []
    if not cert.valid:
        return [_bad("tls_cert", "TLS certificate problem", "high",
                     "The website's security certificate could not be verified. Browsers will show a warning.",
                     "Renew or fix the certificate (correct domain name, full certificate chain).",
                     cert.error or "")]
    ev = f"Expires {cert.not_after:%Y-%m-%d} ({cert.days_left} days); issuer: {cert.issuer}; {cert.tls_version}"
    if cert.days_left is not None and cert.days_left < 0:
        return [_bad("tls_cert", "TLS certificate expired", "critical",
                     "The certificate has expired. Browsers block visitors with a security warning.",
                     "Renew the certificate immediately and turn on auto-renewal.", ev)]
    if cert.days_left is not None and cert.days_left < 14:
        return [_bad("tls_cert", "TLS certificate expires very soon", "high",
                     f"The certificate expires in {cert.days_left} days.",
                     "Renew it now and turn on automatic renewal.", ev)]
    if cert.days_left is not None and cert.days_left < 30:
        return [_bad("tls_cert", "TLS certificate expires soon", "medium",
                     f"The certificate expires in {cert.days_left} days.",
                     "Plan the renewal and confirm automatic renewal works.", ev)]
    out = [_ok("tls_cert", "TLS certificate valid", "The certificate is valid and trusted.", ev)]
    if cert.tls_version in ("TLSv1", "TLSv1.1"):
        out.append(_bad("tls_version", "Outdated TLS version", "medium",
                        f"The server negotiated {cert.tls_version}, which is outdated.",
                        "Enable TLS 1.2 and 1.3 and disable TLS 1.0/1.1.", cert.tls_version))
    return out


def check_headers(resp: RawResponse, is_https: bool) -> list[Finding]:
    out = []
    hsts = resp.header("Strict-Transport-Security")
    if is_https:
        if not hsts:
            out.append(_bad("hsts", "HSTS header missing", "medium",
                            "Without HSTS, browsers may connect over insecure HTTP first, which can be intercepted.",
                            "Add the header: Strict-Transport-Security: max-age=31536000; includeSubDomains"))
        else:
            m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
            age = int(m.group(1)) if m else 0
            if age < 15552000:
                out.append(_bad("hsts", "HSTS max-age is short", "low",
                                "HSTS is enabled but for less than 6 months, which weakens the protection.",
                                "Use max-age=31536000 (one year).", hsts))
            else:
                out.append(_ok("hsts", "HSTS enabled", "Browsers are told to always use HTTPS.", hsts))

    csp = resp.header("Content-Security-Policy")
    if not csp:
        out.append(_bad("csp", "Content-Security-Policy missing", "medium",
                        "A CSP limits which scripts can run on your pages and reduces the damage of "
                        "cross-site scripting (XSS) attacks.",
                        "Add a Content-Security-Policy header. Start with a report-only policy and tighten it."))
    else:
        out.append(_ok("csp", "Content-Security-Policy present", "A CSP is set.", csp[:200]))

    xfo = resp.header("X-Frame-Options")
    frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
    if xfo or frame_ancestors:
        out.append(_ok("clickjacking", "Clickjacking protection present",
                       "Other sites cannot secretly embed your pages.", xfo or "CSP frame-ancestors"))
    else:
        out.append(_bad("clickjacking", "Clickjacking protection missing", "low",
                        "Other websites could embed your pages in a hidden frame to trick visitors into clicking.",
                        "Add X-Frame-Options: DENY (or SAMEORIGIN), or CSP frame-ancestors 'self'."))

    xcto = (resp.header("X-Content-Type-Options") or "").strip().lower()
    if xcto == "nosniff":
        out.append(_ok("xcto", "X-Content-Type-Options set", "Browsers will not guess file types.", xcto))
    else:
        out.append(_bad("xcto", "X-Content-Type-Options missing", "low",
                        "Browsers may guess file types, which attackers can abuse to run files as scripts.",
                        "Add the header: X-Content-Type-Options: nosniff"))

    rp = resp.header("Referrer-Policy")
    if rp:
        out.append(_ok("referrer_policy", "Referrer-Policy set", "Controls what page addresses leak to other sites.", rp))
    else:
        out.append(_bad("referrer_policy", "Referrer-Policy missing", "low",
                        "Full page addresses (which can contain private details) may be sent to other websites.",
                        "Add the header: Referrer-Policy: strict-origin-when-cross-origin"))

    pp = resp.header("Permissions-Policy")
    if pp:
        out.append(_ok("permissions_policy", "Permissions-Policy set", "Browser features are restricted.", pp[:200]))
    else:
        out.append(_bad("permissions_policy", "Permissions-Policy missing", "low",
                        "Pages (and embedded content) may request camera, microphone or location access.",
                        "Add a Permissions-Policy header, e.g. camera=(), microphone=(), geolocation=()"))

    # Software version disclosure
    leaks = []
    server = resp.header("Server")
    if server and re.search(r"\d", server):
        leaks.append(f"Server: {server}")
    for h in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"):
        v = resp.header(h)
        if v:
            leaks.append(f"{h}: {v}")
    if leaks:
        out.append(_bad("version_disclosure", "Server software version revealed", "low",
                        "The site tells everyone which software and version it runs. Attackers use this to look "
                        "up known weaknesses.",
                        "Hide version details in your web server / framework settings (e.g. server_tokens off).",
                        "; ".join(leaks)[:300]))
    else:
        out.append(_ok("version_disclosure", "No software versions revealed",
                       "Response headers do not show software versions.", server or ""))
    return out


def check_cookies(resp: RawResponse, is_https: bool) -> list[Finding]:
    cookies = resp.header_all("Set-Cookie")
    if not cookies:
        return [_ok("cookies", "No cookies set on this page", "The page does not set cookies.")]
    out = []
    for raw in cookies[:20]:
        name = raw.split("=", 1)[0].strip()[:60]
        attrs = [a.strip().lower() for a in raw.split(";")[1:]]
        missing = []
        if is_https and "secure" not in attrs:
            missing.append("Secure")
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if not any(a.startswith("samesite") for a in attrs):
            missing.append("SameSite")
        if not missing:
            out.append(_ok(f"cookie:{name}", f"Cookie '{name}' is well protected",
                           "Secure, HttpOnly and SameSite flags are set."))
            continue
        severity = "medium" if "Secure" in missing else "low"
        out.append(_bad(f"cookie:{name}", f"Cookie '{name}' is missing security flags", severity,
                        "Missing flags: " + ", ".join(missing) + ". Secure keeps cookies off unencrypted "
                        "connections, HttpOnly hides them from scripts, SameSite helps block cross-site attacks.",
                        "Set the cookie with: Secure; HttpOnly; SameSite=Lax (HttpOnly only if your own "
                        "JavaScript does not need to read it).", f"Set-Cookie: {name}=..."))
    return out


# ---------------- overall ----------------

def analyze(https: FetchResult, http: FetchResult | None, cert: CertInfo | None) -> list[Finding]:
    findings = check_availability(https, http) + check_https(https, http) + check_certificate(cert)
    page = https if (https.response and https.final_url and https.final_url.startswith("https://")) else http
    if page and page.response:
        secure = bool(page.final_url and page.final_url.startswith("https://"))
        findings += check_headers(page.response, secure) + check_cookies(page.response, secure)
    return findings


def risk_score(findings: list[Finding]) -> tuple[int, str]:
    """Security score from 0 (bad) to 100 (good) and a risk level."""
    score = 100
    for f in findings:
        if not f.passed:
            score -= PENALTY.get(f.severity, 0)
    score = max(0, min(100, score))
    # The level follows the worst open issue; a very low score raises it further.
    severities = {f.severity for f in findings if not f.passed}
    if "critical" in severities or score < 25:
        level = "Critical"
    elif "high" in severities or score < 40:
        level = "High"
    elif "medium" in severities or score < 85:
        level = "Moderate"
    else:
        level = "Low"
    return score, level
