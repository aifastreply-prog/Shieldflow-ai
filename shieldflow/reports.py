"""Builds a downloadable HTML security report for one scan."""
from __future__ import annotations

from html import escape

from .analysis import SEVERITY_ORDER

SEV_COLORS = {"critical": "#7f1d1d", "high": "#dc2626", "medium": "#f59e0b", "low": "#2563eb", "info": "#16a34a"}


def _summary_html(summary: dict | None) -> str:
    if not summary:
        return ""
    actions = "".join(f"<li>{escape(a)}</li>" for a in summary.get("top_actions") or [])
    return (f"<div class='exec'><h2>Executive summary <span class='mode'>{escape(summary.get('mode', ''))}</span></h2>"
            f"<p>{escape(summary.get('summary', ''))}</p>"
            + (f"<b>Top actions</b><ol>{actions}</ol>" if actions else "") + "</div>")


def _threat_html(threat: dict | None) -> str:
    if not threat:
        return ""
    feed = escape(threat.get("feed") or "")
    if threat.get("matches"):
        rows_ = "".join(f"<tr><td>{escape(m['cve_id'])}</td><td>{escape(m['vendor'])} {escape(m['product'])}</td>"
                        f"<td>{escape(m['name'])}</td><td>{escape(m['date_added'])}</td></tr>" for m in threat["matches"])
        return ("<h2>Threat intelligence (CISA Known Exploited Vulnerabilities)</h2>"
                f"<p class='note'>Feed: {feed}. Matched by software name seen in your headers "
                f"({escape(', '.join(s['software'] for s in threat.get('software', [])))}). The catalog has no version "
                "ranges, so we cannot confirm your version is affected - check that you run a patched version.</p>"
                f"<table><tr><th>CVE</th><th>Product</th><th>Vulnerability</th><th>Added</th></tr>{rows_}</table>")
    return f"<h2>Threat intelligence</h2><p class='note'>No known-exploited matches. Feed: {feed}.</p>"


def render_html(scan: dict, website: dict, findings: list[dict], summary: dict | None = None,
                threat: dict | None = None) -> str:
    issues = sorted([f for f in findings if not f["passed"]], key=lambda f: SEVERITY_ORDER.index(f["severity"]))
    passed = [f for f in findings if f["passed"]]
    counts = {s: sum(1 for f in issues if f["severity"] == s) for s in SEVERITY_ORDER[:-1]}

    def row(f):
        color = SEV_COLORS.get(f["severity"], "#555")
        label = "PASS" if f["passed"] else f["severity"].upper()
        return (
            f"<tr><td><span class='sev' style='background:{color}'>{label}</span></td>"
            f"<td><b>{escape(f['title'])}</b><br><small>{escape(f['explanation'])}</small>"
            + (f"<br><small class='ev'>Evidence: {escape(f['evidence'] or '')}</small>" if f.get("evidence") else "")
            + f"</td><td>{escape(f['recommendation'])}</td></tr>"
        )

    issue_rows = "".join(row(f) for f in issues) or "<tr><td colspan=3>No issues found.</td></tr>"
    pass_rows = "".join(row(f) for f in passed)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ShieldFlow AI report - {escape(website['hostname'])}</title>
<style>
body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f4f6fb;color:#0f172a}}
.wrap{{max-width:960px;margin:auto;padding:20px}}
.hero{{background:linear-gradient(135deg,#0b1f3a,#1e40af);color:#fff;border-radius:14px;padding:22px}}
.cards{{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0}}
.card{{background:#fff;border-radius:12px;padding:12px 16px;flex:1;min-width:120px;box-shadow:0 1px 3px #0002}}
.card b{{font-size:24px;display:block}}
table{{width:100%;border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden;margin-bottom:20px}}
td,th{{padding:10px;border-bottom:1px solid #e5e7eb;vertical-align:top;text-align:left;font-size:14px}}
.sev{{color:#fff;border-radius:6px;padding:2px 8px;font-size:12px;font-weight:700}}
.ev{{color:#64748b;word-break:break-all}}
.exec{{background:#fff;border-left:5px solid #1e40af;border-radius:12px;padding:6px 18px;margin-bottom:18px}}
.mode{{font-size:12px;background:#e2e8f0;border-radius:6px;padding:2px 8px;font-weight:600;color:#334155}} .note{{font-size:12px;color:#64748b}}
</style></head><body><div class="wrap">
<div class="hero"><h1>ShieldFlow AI - Website Security Report</h1>
<div>{escape(website['url'])}</div>
<div>Scan #{scan['id']} &middot; {escape(scan.get('finished_at') or scan['started_at'])} (UTC)</div></div>
<div class="cards">
<div class="card">Security score<b>{scan.get('score') if scan.get('score') is not None else '-'}/100</b></div>
<div class="card">Risk level<b>{escape(scan.get('risk_level') or '-')}</b></div>
<div class="card">Critical / High<b>{counts['critical']} / {counts['high']}</b></div>
<div class="card">Medium / Low<b>{counts['medium']} / {counts['low']}</b></div>
<div class="card">Checks passed<b>{len(passed)}</b></div>
</div>
{f"<p><b>Scan error:</b> {escape(scan['error'])}</p>" if scan.get('error') else ''}
{_summary_html(summary)}
<h2>Issues to fix</h2>
<table><tr><th>Severity</th><th>Finding</th><th>How to fix</th></tr>{issue_rows}</table>
<h2>Checks passed</h2>
<table><tr><th>Result</th><th>Check</th><th>Note</th></tr>{pass_rows}</table>
{_threat_html(threat)}
<p class="note">This report comes from passive, non-intrusive checks of a single public page
(HTTPS, TLS certificate, security headers, cookies, availability). It is not a penetration test and
does not prove the site is free of vulnerabilities. Remediation is never applied automatically; every
change requires human approval. Generated by ShieldFlow AI (Canada).</p>
</div></body></html>"""
