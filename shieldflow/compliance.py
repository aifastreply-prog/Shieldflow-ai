"""Compliance Automation (Phase 5): SOC 2 / ISO 27001 READINESS self-assessment.

IMPORTANT - what this is and is not:
* It is a self-assessment checklist to help a small business get READY for SOC 2 or ISO 27001.
* It is NOT a certification, NOT an audit, NOT an attestation report and NOT legal advice.
  Only a licensed CPA firm (SOC 2) or an accredited certification body (ISO 27001) can issue those.
* Control titles are short plain-language summaries written for ShieldFlow, with a reference to the
  criterion/control they relate to. They do not reproduce the official standards.

Each customer marks every control: not_started / in_progress / implemented / not_applicable, and can
add an evidence note. ShieldFlow also shows AUTOMATIC SUPPORTING EVIDENCE from data it already has
(passive scans, email checks, vulnerability tracking, risk register, incidents, cloud questionnaire).
Automatic evidence never marks a control as implemented on its own - a person decides.

Readiness % = (implemented + 0.5 x in_progress) / (controls that apply) x 100
"""
from __future__ import annotations

import csv
import io
import json
import sqlite3
from datetime import date

from . import audit
from .db import rows, utcnow

DISCLAIMER = ("Self-assessment only - this is NOT a SOC 2 report, NOT an ISO 27001 certificate and NOT an audit. "
              "It helps you prepare. Only an independent CPA firm (SOC 2) or an accredited certification body "
              "(ISO 27001) can audit or certify you.")

STATUSES = ["not_started", "in_progress", "implemented", "not_applicable"]
STATUS_LABEL = {"not_started": "Not started", "in_progress": "In progress", "implemented": "Implemented",
                "not_applicable": "Not applicable"}

# (control_id, reference, plain-language title, what good looks like, evidence keys)
FRAMEWORKS: dict[str, dict] = {
    "soc2": {
        "name": "SOC 2 (Security, Availability, Confidentiality) - readiness",
        "controls": [
            ("CC1.1", "CC1.1", "Code of conduct", "Staff agree to a written code of conduct / acceptable use policy.", []),
            ("CC1.4", "CC1.4", "Security awareness training", "Everyone completes security training at least yearly.", ["training"]),
            ("CC2.1", "CC2.1", "System and asset inventory", "You keep a list of your websites, systems and data.", ["inventory"]),
            ("CC3.2", "CC3.2", "Risk assessment", "Risks are identified, scored and reviewed regularly.", ["risk_register"]),
            ("CC5.3", "CC5.3", "Written security policies", "Security policies exist, are approved and reviewed yearly.", []),
            ("CC6.1", "CC6.1", "Strong access control (MFA)", "MFA on admin and cloud accounts; least privilege.", ["mfa", "least_privilege"]),
            ("CC6.2", "CC6.2", "Joiners and leavers", "Access is granted on approval and removed the day someone leaves.", ["offboarding"]),
            ("CC6.6", "CC6.6", "Protect public endpoints", "Public websites use HTTPS and redirect HTTP to HTTPS.", ["https"]),
            ("CC6.7", "CC6.7", "Encryption in transit", "Valid TLS certificates and modern TLS versions.", ["tls"]),
            ("CC6.8", "CC6.8", "Secure configuration", "Browser security headers and hardened settings are in place.", ["headers"]),
            ("CC7.1", "CC7.1", "Vulnerability detection", "Systems are checked for weaknesses on a schedule and issues tracked.", ["monitoring", "vuln_mgmt"]),
            ("CC7.2", "CC7.2", "Logging and monitoring", "Security-relevant logs are on, kept and reviewed.", ["logging", "audit_log"]),
            ("CC7.3", "CC7.3", "Evaluate security events", "Suspicious events are triaged and recorded.", ["incident_process"]),
            ("CC7.4", "CC7.4", "Incident response", "A documented incident process with owners and a timeline.", ["incident_process"]),
            ("CC7.5", "CC7.5", "Recovery from incidents", "Backups exist and restores are tested.", ["backups"]),
            ("CC8.1", "CC8.1", "Change management", "Changes are reviewed/approved before going live.", []),
            ("CC9.2", "CC9.2", "Vendor risk", "Key suppliers are reviewed for security.", []),
            ("A1.2", "A1.2", "Backups and availability", "Automated backups with tested restores.", ["backups"]),
            ("C1.1", "C1.1", "Protect confidential data", "No storage is publicly listable; data encrypted at rest.", ["storage", "encryption"]),
            ("EMAIL", "CC2.3 / CC6.7", "Email domain protection", "SPF and DMARC protect your domain from spoofing.", ["email_auth"]),
        ],
    },
    "iso27001": {
        "name": "ISO/IEC 27001:2022 - readiness (Annex A selection)",
        "controls": [
            ("6.1", "Clause 6.1", "Risk assessment and treatment", "A risk register with treatment decisions.", ["risk_register"]),
            ("A.5.1", "A.5.1", "Information security policies", "Approved policies, communicated and reviewed.", []),
            ("A.5.9", "A.5.9", "Inventory of assets", "A maintained list of information assets and owners.", ["inventory"]),
            ("A.5.14", "A.5.14", "Information transfer (email)", "Email domain protected (SPF/DMARC); secure transfer rules.", ["email_auth"]),
            ("A.5.15", "A.5.15", "Access control", "Access rules based on need; reviewed regularly.", ["least_privilege"]),
            ("A.5.19", "A.5.19", "Supplier security", "Security requirements for suppliers.", []),
            ("A.5.24", "A.5.24", "Incident management planning", "Roles and procedures for incidents are defined.", ["incident_process"]),
            ("A.5.26", "A.5.26", "Response to incidents", "Incidents are handled and recorded with a timeline.", ["incident_process"]),
            ("A.5.30", "A.5.30", "ICT readiness for continuity", "Backups and recovery tested.", ["backups"]),
            ("A.6.3", "A.6.3", "Awareness and training", "Staff receive security awareness training.", ["training"]),
            ("A.8.5", "A.8.5", "Secure authentication", "MFA on important accounts.", ["mfa"]),
            ("A.8.7", "A.8.7", "Protection against malware", "Anti-malware on endpoints; users trained.", []),
            ("A.8.8", "A.8.8", "Technical vulnerability management", "Weaknesses found, tracked and fixed on time.", ["vuln_mgmt", "monitoring"]),
            ("A.8.9", "A.8.9", "Configuration management", "Secure, documented configurations (e.g. security headers).", ["headers"]),
            ("A.8.12", "A.8.12", "Data leakage prevention", "No publicly listable storage; sensitive data protected.", ["storage"]),
            ("A.8.13", "A.8.13", "Information backup", "Backups taken and restore-tested.", ["backups"]),
            ("A.8.15", "A.8.15", "Logging", "Logs of activity kept and protected.", ["logging", "audit_log"]),
            ("A.8.16", "A.8.16", "Monitoring activities", "Systems monitored for unusual behaviour.", ["monitoring"]),
            ("A.8.20", "A.8.20", "Network security", "Public services use HTTPS; admin ports not open to the internet.", ["https", "network"]),
            ("A.8.24", "A.8.24", "Use of cryptography", "Valid certificates, modern TLS, encryption at rest.", ["tls", "encryption"]),
        ],
    },
}

EVIDENCE_LABEL = {
    "https": "HTTPS + redirect (latest passive scans)", "tls": "TLS certificate & version (latest scans)",
    "headers": "Security headers (latest scans)", "monitoring": "Scheduled / recent passive scans",
    "vuln_mgmt": "Vulnerability tracking (overdue items)", "risk_register": "Risk register",
    "email_auth": "Email security grade (SPF/DMARC)", "incident_process": "Incident records",
    "inventory": "Websites registered in ShieldFlow", "audit_log": "ShieldFlow audit log (actions inside ShieldFlow only)",
    "storage": "Public storage URL checks", "mfa": "Cloud questionnaire: MFA", "backups": "Cloud questionnaire: backups",
    "logging": "Cloud questionnaire: logging", "least_privilege": "Cloud questionnaire: access reviews",
    "offboarding": "Cloud questionnaire: leavers", "training": "Cloud questionnaire: training",
    "encryption": "Cloud questionnaire: encryption at rest", "network": "Cloud questionnaire: exposed admin ports",
}
CLOUD_KEYS = {"mfa": ["mfa_admin"], "backups": ["backups_enabled", "backups_tested"], "logging": ["logging_enabled"],
              "least_privilege": ["least_privilege"], "offboarding": ["offboarding"], "training": ["training"],
              "encryption": ["encryption_at_rest"], "network": ["network_exposed"]}


class ComplianceError(Exception):
    pass


def owner_for(user: dict, owner_id: int | None) -> int:
    """Customers only see their own checklist; admins may look at a chosen customer's."""
    if owner_id is None or int(owner_id) == user["id"]:
        return user["id"]
    if user["role"] != "admin":
        raise ComplianceError("Not found.")
    return int(owner_id)


def _framework(fw: str) -> dict:
    if fw not in FRAMEWORKS:
        raise ComplianceError("Unknown framework. Use 'soc2' or 'iso27001'.")
    return FRAMEWORKS[fw]


# ---------------- automatic supporting evidence ----------------

def _latest_scan_findings(conn, uid) -> list[dict]:
    return rows(conn.execute(
        "SELECT f.check_id, f.passed, f.severity, w.hostname FROM findings f "
        "JOIN websites w ON w.id=f.website_id "
        "WHERE f.scan_id IN (SELECT MAX(s.id) FROM scans s WHERE s.user_id=? AND s.status='completed' GROUP BY s.website_id)",
        (uid,)))


def auto_evidence(conn: sqlite3.Connection, uid: int) -> dict[str, dict]:
    """{key: {"status": pass|partial|fail|none, "detail": str}} built only from data ShieldFlow already holds."""
    ev: dict[str, dict] = {}
    f = _latest_scan_findings(conn, uid)

    def from_checks(key, checks):
        rel = [x for x in f if x["check_id"] in checks]
        if not rel:
            ev[key] = {"status": "none", "detail": "No completed scan yet."}
            return
        bad = sorted({f"{x['hostname']}: {x['check_id']}" for x in rel if not x["passed"]})
        sites = len({x["hostname"] for x in rel})
        if not bad:
            ev[key] = {"status": "pass", "detail": f"All {len(checks)} check(s) passed on {sites} site(s)."}
        else:
            ev[key] = {"status": "fail" if len(bad) == len(rel) else "partial", "detail": "Failing: " + ", ".join(bad[:6])}

    from_checks("https", ("https", "http_redirect"))
    from_checks("tls", ("tls_cert", "tls_version"))
    from_checks("headers", ("hsts", "csp", "clickjacking", "xcto"))

    sites = conn.execute("SELECT COUNT(*), SUM(CASE WHEN COALESCE(schedule,'off')!='off' THEN 1 ELSE 0 END) "
                         "FROM websites WHERE user_id=?", (uid,)).fetchone()
    n_sites, n_sched = sites[0] or 0, sites[1] or 0
    ev["inventory"] = ({"status": "pass", "detail": f"{n_sites} website(s) registered."} if n_sites
                       else {"status": "none", "detail": "No websites added yet."})
    recent = conn.execute("SELECT COUNT(*) FROM scans WHERE user_id=? AND status='completed' AND started_at>=date('now','-30 day')",
                          (uid,)).fetchone()[0]
    if n_sites and n_sched == n_sites:
        ev["monitoring"] = {"status": "pass", "detail": f"Automatic re-scans on for all {n_sites} site(s); {recent} scan(s) in 30 days."}
    elif recent or n_sched:
        ev["monitoring"] = {"status": "partial", "detail": f"{n_sched}/{n_sites} site(s) scheduled; {recent} scan(s) in 30 days."}
    else:
        ev["monitoring"] = {"status": "none", "detail": "No scans in the last 30 days."}

    today = date.today().isoformat()
    v = conn.execute("SELECT COUNT(*), SUM(CASE WHEN status NOT IN ('fixed','verified','accepted_risk') AND due_date<? THEN 1 ELSE 0 END) "
                     "FROM vulnerabilities WHERE user_id=?", (today, uid)).fetchone()
    if not v[0]:
        ev["vuln_mgmt"] = {"status": "none", "detail": "No vulnerabilities tracked yet."}
    elif not v[1]:
        ev["vuln_mgmt"] = {"status": "pass", "detail": f"{v[0]} tracked, none overdue."}
    else:
        ev["vuln_mgmt"] = {"status": "partial", "detail": f"{v[0]} tracked, {v[1]} overdue."}

    r = conn.execute("SELECT COUNT(*), MAX(updated_at) FROM risks WHERE user_id=?", (uid,)).fetchone()
    ev["risk_register"] = ({"status": "pass", "detail": f"{r[0]} risk(s); last update {str(r[1])[:10]}."} if r[0]
                           else {"status": "none", "detail": "Risk register is empty."})

    e = conn.execute("SELECT grade, domain FROM email_checks WHERE user_id=? AND status='completed' ORDER BY id DESC LIMIT 1",
                     (uid,)).fetchone()
    if not e:
        ev["email_auth"] = {"status": "none", "detail": "No email check yet."}
    else:
        st = "pass" if e["grade"] in ("A", "B") else "partial" if e["grade"] == "C" else "fail"
        ev["email_auth"] = {"status": st, "detail": f"{e['domain']}: grade {e['grade']}."}

    i = conn.execute("SELECT COUNT(*), SUM(CASE WHEN status IN ('resolved','closed') THEN 1 ELSE 0 END), "
                     "SUM(CASE WHEN status NOT IN ('resolved','closed') AND severity='critical' THEN 1 ELSE 0 END) "
                     "FROM incidents WHERE user_id=?", (uid,)).fetchone()
    if not i[0]:
        ev["incident_process"] = {"status": "none", "detail": "No incidents recorded (playbooks available on the Incidents page)."}
    elif i[2]:
        ev["incident_process"] = {"status": "partial", "detail": f"{i[0]} recorded, {i[2]} critical still open."}
    else:
        ev["incident_process"] = {"status": "pass", "detail": f"{i[0]} recorded with timelines, {i[1] or 0} resolved/closed."}

    ev["audit_log"] = {"status": "pass", "detail": "ShieldFlow logs every action inside ShieldFlow (not your other systems)."}

    s = conn.execute("SELECT COUNT(*), SUM(CASE WHEN result='public_listing' THEN 1 ELSE 0 END) FROM cloud_storage_checks "
                     "WHERE user_id=?", (uid,)).fetchone()
    if not s[0]:
        ev["storage"] = {"status": "none", "detail": "No public storage URL checked yet."}
    else:
        ev["storage"] = ({"status": "fail", "detail": f"{s[1]} publicly LISTABLE storage URL(s) found."} if s[1]
                         else {"status": "pass", "detail": f"{s[0]} URL check(s), none publicly listable."})

    a = conn.execute("SELECT answers, created_at FROM cloud_assessments WHERE user_id=? ORDER BY id DESC LIMIT 1", (uid,)).fetchone()
    answers = json.loads(a["answers"]) if a else {}
    for key, qids in CLOUD_KEYS.items():
        vals = [answers.get(q) for q in qids if answers.get(q) not in (None, "na")]
        if not vals:
            ev[key] = {"status": "none", "detail": "Not answered in the Cloud Security questionnaire."}
        elif all(x == "yes" for x in vals):
            ev[key] = {"status": "pass", "detail": f"Answered 'yes' (self-reported, {a['created_at'][:10]})."}
        elif any(x == "yes" for x in vals):
            ev[key] = {"status": "partial", "detail": "Partly in place (self-reported)."}
        else:
            ev[key] = {"status": "fail", "detail": "Answered 'no' or 'unsure' (self-reported)."}
    return ev


# ---------------- checklist ----------------

def checklist(conn: sqlite3.Connection, user: dict, framework: str, owner_id: int | None = None) -> dict:
    fw = _framework(framework)
    uid = owner_for(user, owner_id)
    saved = {r["control_id"]: r for r in rows(conn.execute(
        "SELECT * FROM compliance_controls WHERE user_id=? AND framework=?", (uid, framework)))}
    ev = auto_evidence(conn, uid)
    items = []
    for cid, ref, title, good, keys in fw["controls"]:
        s = saved.get(cid, {})
        evidence = [{"key": k, "label": EVIDENCE_LABEL[k], **ev.get(k, {"status": "none", "detail": ""})} for k in keys]
        items.append({"control_id": cid, "reference": ref, "title": title, "what_good_looks_like": good,
                      "status": s.get("status", "not_started"), "evidence_note": s.get("evidence_note") or "",
                      "owner": s.get("owner") or "", "updated_at": s.get("updated_at"),
                      "auto_evidence": evidence,
                      "auto_hint": _hint(evidence)})
    return {"framework": framework, "name": fw["name"], "disclaimer": DISCLAIMER, "owner_id": uid,
            "controls": items, **readiness_from(items)}


def _hint(evidence: list[dict]) -> str:
    if not evidence:
        return "Manual control - add your own evidence note."
    st = [e["status"] for e in evidence]
    if all(s == "pass" for s in st):
        return "Supporting evidence looks good - you can review and mark it implemented."
    if any(s == "fail" for s in st):
        return "Supporting evidence shows a gap - fix it before marking implemented."
    if all(s == "none" for s in st):
        return "No supporting data yet."
    return "Partly supported."


def readiness_from(items: list[dict]) -> dict:
    applicable = [i for i in items if i["status"] != "not_applicable"]
    done = sum(1 for i in applicable if i["status"] == "implemented")
    prog = sum(1 for i in applicable if i["status"] == "in_progress")
    pct = round(100 * (done + 0.5 * prog) / len(applicable)) if applicable else 0
    return {"readiness_pct": pct, "implemented": done, "in_progress": prog,
            "applicable": len(applicable), "total": len(items)}


def readiness(conn, user, framework: str, owner_id: int | None = None) -> dict:
    c = checklist(conn, user, framework, owner_id)
    return {k: c[k] for k in ("framework", "name", "readiness_pct", "implemented", "in_progress", "applicable",
                              "total", "disclaimer")}


def update_control(conn: sqlite3.Connection, user: dict, framework: str, control_id: str, *, status: str,
                   evidence_note: str = "", owner: str = "", owner_id: int | None = None, ip: str | None = None) -> dict:
    fw = _framework(framework)
    if control_id not in {c[0] for c in fw["controls"]}:
        raise ComplianceError("Unknown control.")
    if status not in STATUSES:
        raise ComplianceError("Status must be one of: " + ", ".join(STATUSES))
    uid = owner_for(user, owner_id)
    if not conn.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone():
        raise ComplianceError("Customer not found.")
    note = (evidence_note or "").strip()[:2000]
    owner = (owner or "").strip()[:100]
    now = utcnow()
    conn.execute(
        "INSERT INTO compliance_controls(user_id, framework, control_id, status, evidence_note, owner, updated_by, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(user_id, framework, control_id) DO UPDATE SET "
        "status=excluded.status, evidence_note=excluded.evidence_note, owner=excluded.owner, "
        "updated_by=excluded.updated_by, updated_at=excluded.updated_at",
        (uid, framework, control_id, status, note, owner, user["id"], now))
    conn.commit()
    audit.log(conn, "compliance.control_updated", user=user, target=f"{framework}:{control_id}",
              details={"status": status, "owner_id": uid}, ip=ip)
    return {"framework": framework, "control_id": control_id, "status": status, "evidence_note": note, "owner": owner}


def export_csv(conn, user, framework: str, owner_id: int | None = None) -> str:
    c = checklist(conn, user, framework, owner_id)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["# " + c["name"]])
    w.writerow(["# " + DISCLAIMER])
    w.writerow(["# Readiness %", c["readiness_pct"]])
    w.writerow(["control_id", "reference", "title", "status", "owner", "evidence_note", "automatic_evidence", "updated_at"])
    for i in c["controls"]:
        auto = "; ".join(f"{e['label']}: {e['status']} ({e['detail']})" for e in i["auto_evidence"])
        w.writerow([i["control_id"], i["reference"], i["title"], STATUS_LABEL[i["status"]], i["owner"],
                    i["evidence_note"], auto, i["updated_at"] or ""])
    return buf.getvalue()
