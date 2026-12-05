"""Security Reports & Analytics (Phase 5).

* Trends over time (by week or month): average passive-scan score, scans, issues found/fixed, incidents.
* Security-score history per website, and per customer (admin).
* Downloadable reports:
  - CSV: score history, vulnerabilities, findings, incidents (+ compliance checklist from compliance.py)
  - PDF (fpdf2): EXECUTIVE (plain language, one or two pages) and TECHNICAL (every open issue with fix steps)
* Generated files are stored in `generated_reports` so scheduled reports can be attached after approval.

All numbers come from ShieldFlow's own passive checks and the customer's own entries. Reports say so:
they are not a penetration test, an audit or a guarantee.
"""
from __future__ import annotations

import csv
import io
import sqlite3
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone

from . import audit, cloud, compliance, incidents
from .db import rows, utcnow

KINDS = ("executive", "technical")
REPORT_DISCLAIMER = ("Based on ShieldFlow's passive, non-intrusive checks and your own entries. Not a penetration "
                     "test, not an audit and not a guarantee of security.")
SEV = ["critical", "high", "medium", "low", "info"]


class ReportError(Exception):
    pass


def owner_for(user: dict, owner_id: int | None) -> int:
    if owner_id is None or int(owner_id) == user["id"]:
        return user["id"]
    if user["role"] != "admin":
        raise ReportError("Not found.")
    return int(owner_id)


def _customer(conn, uid) -> dict:
    r = conn.execute("SELECT id, email, full_name, company FROM users WHERE id=?", (uid,)).fetchone()
    if not r:
        raise ReportError("Customer not found.")
    return dict(r)


# ---------------- analytics ----------------

def score_history(conn, user, owner_id: int | None = None, website_id: int | None = None) -> list[dict]:
    uid = owner_for(user, owner_id)
    sql = ("SELECT s.id AS scan_id, substr(s.started_at,1,10) AS day, s.started_at, w.hostname, s.website_id, s.score, "
           "s.risk_level FROM scans s JOIN websites w ON w.id=s.website_id WHERE s.user_id=? AND s.status='completed' "
           "AND s.score IS NOT NULL")
    p: list = [uid]
    if website_id:
        sql += " AND s.website_id=?"
        p.append(website_id)
    return rows(conn.execute(sql + " ORDER BY s.started_at", p))


def _period_key(ts: str, period: str) -> str:
    d = datetime.fromisoformat(ts[:19]).date()
    if period == "week":
        y, w, _ = d.isocalendar()
        return f"{y}-W{w:02d}"
    return d.strftime("%Y-%m")


def _periods(period: str, n: int) -> list[str]:
    today = date.today()
    keys = []
    for i in range(n - 1, -1, -1):
        if period == "week":
            d = today - timedelta(weeks=i)
            y, w, _ = d.isocalendar()
            keys.append(f"{y}-W{w:02d}")
        else:
            y, m = today.year, today.month - i
            while m <= 0:
                m += 12
                y -= 1
            keys.append(f"{y}-{m:02d}")
    return keys


def trends(conn, user, owner_id: int | None = None, period: str = "month", n: int = 6) -> list[dict]:
    if period not in ("week", "month"):
        raise ReportError("Period must be week or month.")
    n = max(1, min(int(n), 24))
    uid = owner_for(user, owner_id)
    keys = _periods(period, n)
    agg = {k: {"period": k, "avg_score": None, "scans": 0, "issues_found": 0, "issues_fixed": 0,
               "incidents_opened": 0, "incidents_resolved": 0, "email_avg_score": None} for k in keys}
    scores, emails = defaultdict(list), defaultdict(list)
    for s in rows(conn.execute("SELECT started_at, score FROM scans WHERE user_id=? AND status='completed'", (uid,))):
        k = _period_key(s["started_at"], period)
        if k in agg:
            agg[k]["scans"] += 1
            if s["score"] is not None:
                scores[k].append(s["score"])
    for col, field in (("first_seen_at", "issues_found"), ("fixed_at", "issues_fixed")):
        for v in rows(conn.execute(f"SELECT {col} AS ts FROM vulnerabilities WHERE user_id=? AND {col} IS NOT NULL", (uid,))):
            k = _period_key(v["ts"], period)
            if k in agg:
                agg[k][field] += 1
    for col, field in (("created_at", "incidents_opened"), ("resolved_at", "incidents_resolved")):
        for v in rows(conn.execute(f"SELECT {col} AS ts FROM incidents WHERE user_id=? AND {col} IS NOT NULL", (uid,))):
            k = _period_key(v["ts"], period)
            if k in agg:
                agg[k][field] += 1
    for e in rows(conn.execute("SELECT checked_at, score FROM email_checks WHERE user_id=? AND status='completed'", (uid,))):
        k = _period_key(e["checked_at"], period)
        if k in agg and e["score"] is not None:
            emails[k].append(e["score"])
    for k in keys:
        if scores[k]:
            agg[k]["avg_score"] = round(sum(scores[k]) / len(scores[k]))
        if emails[k]:
            agg[k]["email_avg_score"] = round(sum(emails[k]) / len(emails[k]))
    return [agg[k] for k in keys]


def latest_scores(conn, uid) -> list[dict]:
    return rows(conn.execute(
        "SELECT w.id AS website_id, w.hostname, s.score, s.risk_level, s.started_at FROM websites w "
        "LEFT JOIN scans s ON s.id=(SELECT MAX(id) FROM scans WHERE website_id=w.id AND status='completed') "
        "WHERE w.user_id=? ORDER BY w.hostname", (uid,)))


def overview(conn, user, owner_id: int | None = None) -> dict:
    uid = owner_for(user, owner_id)
    sites = latest_scores(conn, uid)
    scored = [s["score"] for s in sites if s["score"] is not None]
    month_ago = (datetime.now(timezone.utc) - timedelta(days=30)).replace(microsecond=0).isoformat()
    prev = rows(conn.execute(
        "SELECT s.score FROM scans s WHERE s.id IN (SELECT MAX(id) FROM scans WHERE user_id=? AND status='completed' "
        "AND started_at<? GROUP BY website_id)", (uid, month_ago)))
    prev_scores = [p["score"] for p in prev if p["score"] is not None]
    today = date.today().isoformat()
    vul = rows(conn.execute("SELECT severity, COUNT(*) n, SUM(CASE WHEN due_date<? THEN 1 ELSE 0 END) overdue "
                            "FROM vulnerabilities WHERE user_id=? AND status IN ('open','in_progress') GROUP BY severity",
                            (today, uid)))
    email = conn.execute("SELECT domain, grade, score FROM email_checks WHERE user_id=? AND status='completed' "
                         "ORDER BY id DESC LIMIT 1", (uid,)).fetchone()
    ca = conn.execute("SELECT score FROM cloud_assessments WHERE user_id=? ORDER BY id DESC LIMIT 1", (uid,)).fetchone()
    inc = conn.execute("SELECT COUNT(*) FROM incidents WHERE user_id=? AND status IN ('open','investigating','contained')",
                       (uid,)).fetchone()[0]
    avg = round(sum(scored) / len(scored)) if scored else None
    prev_avg = round(sum(prev_scores) / len(prev_scores)) if prev_scores else None
    return {"owner_id": uid, "websites": len(sites), "avg_score": avg,
            "score_change_30d": (avg - prev_avg) if avg is not None and prev_avg is not None else None,
            "open_vulns": {v["severity"]: v["n"] for v in vul}, "overdue_vulns": sum(v["overdue"] or 0 for v in vul),
            "email_grade": email["grade"] if email else None, "email_domain": email["domain"] if email else None,
            "cloud_score": ca["score"] if ca else None, "active_incidents": inc,
            "soc2_readiness": compliance.readiness(conn, user, "soc2", uid)["readiness_pct"],
            "iso27001_readiness": compliance.readiness(conn, user, "iso27001", uid)["readiness_pct"],
            "sites": sites}


def customer_scores(conn, admin: dict) -> list[dict]:
    """Admin: latest average score per customer + change over 30 days + scan count."""
    if admin.get("role") != "admin":
        raise ReportError("Admins only.")
    out = []
    for c in rows(conn.execute("SELECT id, email, company FROM users WHERE role='customer' AND is_active=1 ORDER BY email")):
        ov = overview(conn, admin, c["id"])
        n = conn.execute("SELECT COUNT(*) FROM scans WHERE user_id=? AND status='completed'", (c["id"],)).fetchone()[0]
        out.append({"customer_id": c["id"], "email": c["email"], "company": c["company"] or "",
                    "websites": ov["websites"], "avg_score": ov["avg_score"], "change_30d": ov["score_change_30d"],
                    "scans": n, "active_incidents": ov["active_incidents"], "soc2_readiness": ov["soc2_readiness"]})
    return out


def customer_score_history(conn, admin: dict, customer_id: int, period: str = "month", n: int = 6) -> list[dict]:
    if admin.get("role") != "admin":
        raise ReportError("Admins only.")
    return [{"period": t["period"], "avg_score": t["avg_score"], "scans": t["scans"]}
            for t in trends(conn, admin, customer_id, period, n)]


# ---------------- CSV ----------------

CSV_DATASETS = ("score_history", "vulnerabilities", "findings", "incidents", "trends", "compliance_soc2",
                "compliance_iso27001", "customer_scores")


def export_csv(conn, user, dataset: str, owner_id: int | None = None) -> str:
    if dataset not in CSV_DATASETS:
        raise ReportError("Unknown dataset.")
    uid = owner_for(user, owner_id)
    if dataset.startswith("compliance_"):
        return compliance.export_csv(conn, user, dataset.split("_", 1)[1], uid)
    if dataset == "incidents":
        data = [i for i in incidents.list_incidents(conn, user) if i["user_id"] == uid]
        cols = ["id", "hostname", "title", "severity", "status", "assignee", "source", "created_at", "resolved_at"]
    elif dataset == "score_history":
        data = score_history(conn, user, uid)
        cols = ["day", "hostname", "score", "risk_level", "scan_id"]
    elif dataset == "trends":
        data = trends(conn, user, uid)
        cols = list(data[0].keys()) if data else ["period"]
    elif dataset == "customer_scores":
        data = customer_scores(conn, user)
        cols = list(data[0].keys()) if data else ["customer_id"]
    elif dataset == "vulnerabilities":
        data = rows(conn.execute("SELECT v.id, w.hostname, v.title, v.severity, v.status, v.owner, v.due_date, "
                                 "v.first_seen_at, v.fixed_at, v.verified_at, v.recommendation FROM vulnerabilities v "
                                 "LEFT JOIN websites w ON w.id=v.website_id WHERE v.user_id=? ORDER BY v.id", (uid,)))
        cols = ["id", "hostname", "title", "severity", "status", "owner", "due_date", "first_seen_at", "fixed_at",
                "verified_at", "recommendation"]
    else:  # findings from each site's latest completed scan
        data = rows(conn.execute(
            "SELECT w.hostname, f.check_id, f.title, f.severity, f.passed, f.recommendation, f.created_at FROM findings f "
            "JOIN websites w ON w.id=f.website_id WHERE f.scan_id IN (SELECT MAX(id) FROM scans WHERE user_id=? "
            "AND status='completed' GROUP BY website_id) ORDER BY w.hostname, f.id", (uid,)))
        cols = ["hostname", "check_id", "title", "severity", "passed", "recommendation", "created_at"]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for d in data:
        w.writerow([_csv_safe(d.get(c)) for c in cols])
    return buf.getvalue()


def _csv_safe(v):
    """Stop spreadsheet formula injection (=, +, -, @ at the start of text)."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return "" if v is None else v


# ---------------- PDF ----------------

_REPL = {"\u2014": "-", "\u2013": "-", "\u2019": "'", "\u2018": "'", "\u201c": '"', "\u201d": '"', "\u2026": "...",
         "\u2192": "->", "\u2265": ">=", "\u2264": "<=", "\u00a0": " ", "\u2022": "-", "\u00b7": "-", "\u2713": "OK"}


def _t(s) -> str:
    s = "" if s is None else str(s)
    for a, b in _REPL.items():
        s = s.replace(a, b)
    return s.encode("latin-1", "replace").decode("latin-1")


def _pdf_doc(title: str, subtitle: str):
    from fpdf import FPDF

    class Doc(FPDF):
        def header(self):
            self.set_font("Helvetica", "B", 9)
            self.set_text_color(90, 90, 90)
            self.cell(0, 6, _t(f"ShieldFlow AI - {title}"), new_x="LMARGIN", new_y="NEXT")
            self.set_text_color(0, 0, 0)

        def footer(self):
            self.set_y(-12)
            self.set_font("Helvetica", "", 7)
            self.set_text_color(110, 110, 110)
            self.cell(0, 5, _t(f"{REPORT_DISCLAIMER}  Page {self.page_no()}"), align="C")
            self.set_text_color(0, 0, 0)

    pdf = Doc(format="A4")
    pdf.set_auto_page_break(True, margin=16)
    pdf.set_title(_t(title))
    pdf.set_author("ShieldFlow AI")
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 18)
    pdf.multi_cell(0, 9, _t(title), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(0, 5, _t(subtitle), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    return pdf


def _h(pdf, text):
    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, _t(text), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)


def _p(pdf, text, size=10, bold=False):
    pdf.set_font("Helvetica", "B" if bold else "", size)
    pdf.multi_cell(0, 5, _t(text), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)


def _table(pdf, headers: list[str], data: list[list], widths: list[float]):
    pdf.set_font("Helvetica", "B", 8)
    pdf.set_fill_color(230, 236, 245)
    for h, w in zip(headers, widths):
        pdf.cell(w, 6, _t(h), border=1, fill=True)
    pdf.ln()
    pdf.set_font("Helvetica", "", 8)
    for row in data:
        if pdf.get_y() > 270:
            pdf.add_page()
        for v, w in zip(row, widths):
            txt = _t(v)
            max_chars = int(w / 1.6)
            if len(txt) > max_chars:
                txt = txt[:max_chars - 3] + "..."
            pdf.cell(w, 6, txt, border=1)
        pdf.ln()
    pdf.set_font("Helvetica", "", 10)


def _bar_chart(pdf, points: list[tuple[str, int | None]], height=35):
    """Simple bar chart of scores 0-100 drawn with rectangles."""
    if not points:
        return
    x0, y0 = pdf.l_margin, pdf.get_y() + 2
    width = pdf.w - pdf.l_margin - pdf.r_margin
    bw = width / max(len(points), 1)
    pdf.set_font("Helvetica", "", 7)
    for i, (label, val) in enumerate(points):
        x = x0 + i * bw
        if val is not None:
            h = height * max(0, min(100, val)) / 100
            pdf.set_fill_color(46, 125, 50) if val >= 80 else pdf.set_fill_color(249, 168, 37) if val >= 50 \
                else pdf.set_fill_color(198, 40, 40)
            pdf.rect(x + bw * 0.2, y0 + height - h, bw * 0.6, h, style="F")
            pdf.set_xy(x, y0 + height - h - 4)
            pdf.cell(bw, 4, str(val), align="C")
        pdf.set_xy(x, y0 + height + 1)
        pdf.cell(bw, 4, _t(label), align="C")
    pdf.set_y(y0 + height + 7)
    pdf.set_font("Helvetica", "", 10)


def _top_issues(conn, uid, limit=None) -> list[dict]:
    sql = ("SELECT v.title, v.severity, v.status, v.due_date, v.recommendation, w.hostname FROM vulnerabilities v "
           "LEFT JOIN websites w ON w.id=v.website_id WHERE v.user_id=? AND v.status IN ('open','in_progress') "
           "ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, v.due_date")
    if limit:
        sql += f" LIMIT {int(limit)}"
    return rows(conn.execute(sql, (uid,)))


def build_pdf(conn, user, kind: str, owner_id: int | None = None) -> tuple[str, bytes]:
    if kind not in KINDS:
        raise ReportError("Report type must be executive or technical.")
    uid = owner_for(user, owner_id)
    cust = _customer(conn, uid)
    ov = overview(conn, user, uid)
    who = cust["company"] or cust["full_name"] or cust["email"]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    title = f"{'Executive' if kind == 'executive' else 'Technical'} security report - {who}"
    pdf = _pdf_doc(title, f"Prepared {now} for {cust['email']}. {REPORT_DISCLAIMER}")
    vsum = ov["open_vulns"]
    open_total = sum(vsum.values())
    if kind == "executive":
        _h(pdf, "At a glance")
        avg = "no scans yet" if ov["avg_score"] is None else f"{ov['avg_score']}/100"
        chg = "" if ov["score_change_30d"] is None else f" ({ov['score_change_30d']:+d} vs 30 days ago)"
        _table(pdf, ["Measure", "Value"], [
            ["Average website security score", avg + chg],
            ["Websites monitored", ov["websites"]],
            ["Open issues (critical/high/medium/low)",
             f"{open_total} ({vsum.get('critical', 0)}/{vsum.get('high', 0)}/{vsum.get('medium', 0)}/{vsum.get('low', 0)})"],
            ["Overdue issues", ov["overdue_vulns"]],
            ["Active incidents", ov["active_incidents"]],
            ["Email domain protection", f"{ov['email_domain']}: grade {ov['email_grade']}" if ov["email_grade"] else "not checked"],
            ["Cloud posture (self-assessment)", f"{ov['cloud_score']}/100" if ov["cloud_score"] is not None else "not done"],
            ["SOC 2 readiness (self-assessment)", f"{ov['soc2_readiness']}%"],
            ["ISO 27001 readiness (self-assessment)", f"{ov['iso27001_readiness']}%"],
        ], [100, 80])
        _h(pdf, "Security score trend (monthly average)")
        tr = trends(conn, user, uid, "month", 6)
        _bar_chart(pdf, [(t["period"], t["avg_score"]) for t in tr])
        _h(pdf, "Top things to do next")
        top = _top_issues(conn, uid, 5)
        if not top:
            _p(pdf, "No open issues from the latest checks. Keep automatic re-scans on.")
        for i, v in enumerate(top, 1):
            _p(pdf, f"{i}. [{v['severity'].upper()}] {v['title']} ({v['hostname'] or '-'}) - due {v['due_date'] or '-'}", bold=True)
            _p(pdf, f"   {v['recommendation'] or ''}", size=9)
        _h(pdf, "What this means")
        level = ("good" if (ov["avg_score"] or 0) >= 80 else "needs attention" if (ov["avg_score"] or 0) >= 50 else "at risk")
        _p(pdf, f"Overall your public-facing security looks {level} based on passive checks. Fixing the items above in "
                "order of severity gives the biggest improvement. Compliance figures are a self-assessment to help you "
                "prepare; they are not a certification.")
    else:
        _h(pdf, "Websites - latest passive scan")
        _table(pdf, ["Website", "Score", "Risk", "Scanned (UTC)"],
               [[s["hostname"], s["score"] if s["score"] is not None else "-", s["risk_level"] or "-",
                 (s["started_at"] or "-")[:16]] for s in ov["sites"]], [80, 25, 35, 45])
        _h(pdf, f"Open issues ({open_total})")
        for v in _top_issues(conn, uid):
            _p(pdf, f"[{v['severity'].upper()}] {v['title']} - {v['hostname'] or '-'} - status {v['status']}, due {v['due_date'] or '-'}", 9, True)
            _p(pdf, f"Fix: {v['recommendation'] or '-'}", 9)
        _h(pdf, "Failing checks in latest scans")
        f = rows(conn.execute(
            "SELECT w.hostname, f.title, f.severity, f.explanation, f.evidence FROM findings f JOIN websites w ON w.id=f.website_id "
            "WHERE f.passed=0 AND f.scan_id IN (SELECT MAX(id) FROM scans WHERE user_id=? AND status='completed' GROUP BY website_id) "
            "ORDER BY w.hostname", (uid,)))
        if not f:
            _p(pdf, "No failing checks.")
        for x in f:
            _p(pdf, f"{x['hostname']}: [{x['severity']}] {x['title']}", 9, True)
            _p(pdf, f"{x['explanation'] or ''} Evidence: {(x['evidence'] or '-')[:300]}", 8)
        _h(pdf, "Email security")
        ef = rows(conn.execute("SELECT title, severity, recommendation FROM email_findings WHERE passed=0 AND email_check_id="
                               "(SELECT MAX(id) FROM email_checks WHERE user_id=? AND status='completed')", (uid,)))
        _p(pdf, f"Latest grade: {ov['email_grade'] or 'not checked'}")
        for x in ef:
            _p(pdf, f"[{x['severity']}] {x['title']} - {x['recommendation']}", 8)
        _h(pdf, "Cloud security (self-assessment + public storage checks)")
        la = cloud.latest_assessment(conn, user, uid)
        if la:
            _p(pdf, f"Posture score {la['score']}/100 ({la['level']}), answered {la['created_at'][:10]}. Gaps:")
            for g in la["gaps"]:
                _p(pdf, f"- [{g['severity']}] {g['question']} -> {g['recommendation']}", 8)
        else:
            _p(pdf, "Questionnaire not completed.")
        for c in cloud.list_storage_checks(conn, user, uid)[:10]:
            _p(pdf, f"- {c['url']}: {c['result']} ({c['detail']})", 8)
        _h(pdf, "Incidents")
        inc = [i for i in incidents.list_incidents(conn, user) if i["user_id"] == uid]
        if not inc:
            _p(pdf, "No incidents recorded.")
        else:
            _table(pdf, ["#", "Title", "Severity", "Status", "Opened"],
                   [[i["id"], i["title"], i["severity"], i["status"], i["created_at"][:10]] for i in inc[:30]],
                   [12, 95, 25, 28, 25])
        _h(pdf, "Compliance gaps (self-assessment)")
        for fw in ("soc2", "iso27001"):
            c = compliance.checklist(conn, user, fw, uid)
            gaps = [i for i in c["controls"] if i["status"] in ("not_started", "in_progress")]
            _p(pdf, f"{c['name']}: {c['readiness_pct']}% ready, {len(gaps)} control(s) not yet implemented.", 9, True)
            _p(pdf, ", ".join(f"{g['reference']} {g['title']}" for g in gaps[:20]), 8)
        _p(pdf, compliance.DISCLAIMER, 8)
    return title, bytes(pdf.output())


def generate(conn: sqlite3.Connection, user: dict, kind: str, fmt: str = "pdf", *, owner_id: int | None = None,
             dataset: str = "vulnerabilities", source: str = "manual", schedule_id: int | None = None,
             ip: str | None = None) -> dict:
    uid = owner_for(user, owner_id)
    _customer(conn, uid)
    if fmt == "pdf":
        title, content = build_pdf(conn, user, kind, uid)
    elif fmt == "csv":
        title, content = f"{dataset} export", export_csv(conn, user, dataset, uid).encode("utf-8")
        kind = "technical"
    else:
        raise ReportError("Format must be pdf or csv.")
    cur = conn.execute("INSERT INTO generated_reports(user_id, kind, format, title, content, source, schedule_id, created_by, "
                       "created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                       (uid, kind, fmt, title, content, source, schedule_id, user["id"], utcnow()))
    conn.commit()
    audit.log(conn, "report.generated", user=user, target=f"generated_report:{cur.lastrowid}",
              details={"kind": kind, "format": fmt, "owner_id": uid, "source": source}, ip=ip)
    return {"id": cur.lastrowid, "title": title, "format": fmt, "kind": kind, "size": len(content)}


def list_generated(conn, user, owner_id: int | None = None) -> list[dict]:
    if user["role"] == "admin" and owner_id is None:
        return rows(conn.execute("SELECT g.id, g.user_id, u.email, g.kind, g.format, g.title, g.source, g.created_at, "
                                 "length(g.content) AS size FROM generated_reports g JOIN users u ON u.id=g.user_id "
                                 "ORDER BY g.id DESC LIMIT 100"))
    uid = owner_for(user, owner_id)
    return rows(conn.execute("SELECT id, user_id, kind, format, title, source, created_at, length(content) AS size "
                             "FROM generated_reports WHERE user_id=? ORDER BY id DESC LIMIT 100", (uid,)))


def get_generated(conn, user, report_id: int) -> dict:
    r = conn.execute("SELECT * FROM generated_reports WHERE id=?", (report_id,)).fetchone()
    if not r or (user["role"] != "admin" and r["user_id"] != user["id"]):
        raise ReportError("Report not found.")
    return dict(r)


def filename(r: dict) -> str:
    stamp = (r.get("created_at") or utcnow())[:10]
    base = "shieldflow-" + ("".join(ch if ch.isalnum() else "-" for ch in r["title"].lower())[:50]).strip("-")
    return f"{base}-{stamp}.{r['format']}"
