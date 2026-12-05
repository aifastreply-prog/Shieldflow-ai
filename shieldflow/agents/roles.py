"""The seven ShieldFlow agents.

They only exchange data through the WorkflowBus (persisted in the database) and can only
*propose* outside-world actions, which wait in the approval queue for a person.
"""
from __future__ import annotations

import json
import re
import sqlite3
from html import unescape

from .. import llm as llm_mod
from .. import risk, threat_intel, vulns
from ..analysis import analyze, risk_score
from ..db import utcnow
from ..scanner import CertInfo
from ..url_safety import UnsafeURLError, validate_url
from .base import Agent
from .bus import WorkflowBus

APPROVAL_SEVERITIES = ("critical", "high", "medium")
SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _page_title(res) -> str:
    body = (res.response.body if res and res.response else b"") or b""
    m = re.search(rb"<title[^>]*>(.*?)</title>", body[:200_000], re.I | re.S)
    return unescape(m.group(1).decode("utf-8", "replace")).strip()[:200] if m else ""


class WebsiteAnalysisAgent(Agent):
    name = "Website Analysis Agent"
    role = "Collects passive data from ONE public page of a verified website (HTTPS/HTTP responses, TLS certificate)."
    inputs = ("verified website URL",)
    outputs = ("HTTP responses (headers only used)", "TLS certificate facts", "page title (untrusted)")
    permitted_actions = frozenset({"fetch_public_page", "read_tls_certificate"})

    def collect(self, bus: WorkflowBus, site: dict, fetcher, cert_getter, path: str):
        bus.require(self, "fetch_public_page")
        https_res = fetcher.fetch(f"https://{site['hostname']}{path}")
        http_res = fetcher.fetch(f"http://{site['hostname']}{path}")
        bus.require(self, "read_tls_certificate")
        try:
            target = validate_url(f"https://{site['hostname']}/", resolver=fetcher.resolver)
            cert = cert_getter(target)
        except UnsafeURLError as exc:
            cert = CertInfo(valid=False, error=str(exc))
        title = _page_title(https_res if https_res.response else http_res)
        bus.send(self, "Vulnerability Tracking Agent", "collected_data",
                 {"https_status": https_res.response.status if https_res.response else None,
                  "http_status": http_res.response.status if http_res.response else None,
                  "requests": len(https_res.hops) + len(http_res.hops), "cert_valid": cert.valid,
                  "page_title_untrusted": title})
        bus.activity(self, "done", f"Fetched 1 page over HTTPS and HTTP ({len(https_res.hops) + len(http_res.hops)} "
                                   "requests), read TLS certificate.")
        return https_res, http_res, cert, title


class VulnerabilityTrackingAgent(Agent):
    name = "Vulnerability Tracking Agent"
    role = "Turns collected data into findings and keeps long-lived vulnerability records up to date."
    inputs = ("collected data",)
    outputs = ("findings", "vulnerability record changes")
    permitted_actions = frozenset({"write_findings", "update_vulnerability_records"})

    def analyze(self, bus: WorkflowBus, https_res, http_res, cert, website_id: int):
        bus.require(self, "write_findings")
        conn = bus.conn
        findings = analyze(https_res, http_res, cert)
        now = utcnow()
        for f in findings:
            conn.execute(
                "INSERT INTO findings(scan_id, website_id, user_id, check_id, title, severity, passed, "
                "explanation, recommendation, evidence, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (bus.scan_id, website_id, bus.owner_id, f.check_id, f.title, f.severity, int(f.passed),
                 f.explanation, f.recommendation, f.evidence, "passed" if f.passed else "open", now))
        conn.commit()
        bus.require(self, "update_vulnerability_records")
        stats = vulns.sync(conn, bus.owner_id, website_id, "website", [f.to_dict() for f in findings],
                           evaluated=bool(https_res.response or http_res.response),
                           rescan_label=f"scan #{bus.scan_id}")
        issues = [f for f in findings if not f.passed]
        bus.send(self, "Security Monitoring Agent", "findings",
                 {"checks": len(findings), "issues": [{"check_id": f.check_id, "severity": f.severity} for f in issues]})
        bus.activity(self, "done", f"{len(findings)} checks, {len(issues)} issue(s). Vulnerability records: "
                                   f"{stats['created']} new, {stats['reopened']} re-opened, "
                                   f"{stats['verified']} verified as fixed.")
        return findings


class ThreatIntelligenceAgent(Agent):
    name = "Threat Intelligence Agent"
    role = ("Compares software names seen in response headers with the free CISA Known Exploited "
            "Vulnerabilities (KEV) catalog. Name-level match only - KEV has no version ranges.")
    inputs = ("findings evidence (Server / X-Powered-By headers)", "CISA KEV feed (public, cached 24h)")
    outputs = ("threat matches", "feed status")
    permitted_actions = frozenset({"read_public_threat_feed", "write_threat_matches"})

    def lookup(self, bus: WorkflowBus, findings: list, website_id: int, kev_fetch=None, enabled: bool = True) -> dict:
        texts = [f.evidence or "" for f in findings if f.check_id in ("version_disclosure",)]
        software = threat_intel.detect_software(texts)
        result = {"software": software, "matches": [], "feed": "", "catalog_version": None}
        if not enabled and kev_fetch is None:
            result["feed"] = "disabled (THREAT_INTEL_ENABLED=0)"
        elif not software:
            result["feed"] = "not needed - no software name visible in headers"
        else:
            bus.require(self, "read_public_threat_feed")
            try:
                catalog, source = threat_intel.load_kev(kev_fetch)
                result["feed"] = f"CISA KEV ({source})"
                result["catalog_version"] = catalog.get("catalogVersion")
                result["matches"] = threat_intel.match(catalog, software)
            except threat_intel.FeedUnavailable as exc:
                result["feed"] = "feed unavailable"
                result["error"] = str(exc)
        if result["matches"]:
            bus.require(self, "write_threat_matches")
            for m in result["matches"]:
                bus.conn.execute(
                    "INSERT INTO threat_matches(run_id, website_id, user_id, software, cve_id, vendor, product, name, "
                    "date_added, ransomware, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (bus.run_id, website_id, bus.owner_id, m["software"], m["cve_id"], m["vendor"], m["product"],
                     m["name"], m["date_added"], m["ransomware"], utcnow()))
            bus.conn.commit()
        bus.send(self, "Security Monitoring Agent", "threat_intel", result)
        sw = ", ".join(s["software"] + (f"/{s['version']}" if s["version"] else "") for s in software) or "none"
        if result["feed"] == "feed unavailable":
            msg = f"Software seen: {sw}. Threat feed unavailable - no matching done."
        elif result["matches"]:
            msg = (f"Software seen: {sw}. {len(result['matches'])} known-exploited CVE(s) exist for these products "
                   "(name match only; cannot confirm your version is affected).")
        else:
            msg = f"Software seen: {sw}. No KEV matches. Feed: {result['feed']}."
        bus.activity(self, "done", msg)
        return result


class SecurityMonitoringAgent(Agent):
    name = "Security Monitoring Agent"
    role = "Scores the site and decides which issues need a human decision. Proposes fix plans and risks."
    inputs = ("findings", "threat matches")
    outputs = ("score and risk level", "fix-plan, risk and incident proposals (pending approval)")
    permitted_actions = frozenset({"compute_score", "propose:remediation_plan", "propose:add_risk",
                                   "propose:open_incident"})

    def decide(self, bus: WorkflowBus, findings: list, page, threat: dict) -> dict:
        bus.require(self, "compute_score")
        score, level = risk_score(findings)
        bus.conn.execute(
            "UPDATE scans SET score=?, risk_level=?, final_url=?, http_status=?, response_ms=? WHERE id=?",
            (score, level, page.final_url, page.response.status if page.response else None,
             sum(h.get("ms", 0) for h in page.hops) if page.response else None, bus.scan_id))
        bus.conn.commit()
        needs = [f for f in findings if not f.passed and f.severity in APPROVAL_SEVERITIES]
        decision = {"score": score, "risk_level": level, "needs_human": len(needs),
                    "threat_matches": len(threat.get("matches", []))}
        bus.send(self, "Business Automation Agent", "risk_decision", decision)
        bus.activity(self, "done", f"Score {score}/100, risk {level}. {len(needs)} item(s) need a human decision.")
        return decision

    def propose(self, bus: WorkflowBus, website_id: int) -> tuple[int, int]:
        rows_ = bus.conn.execute("SELECT id, title, severity, recommendation FROM findings WHERE scan_id=? AND passed=0",
                                 (bus.scan_id,)).fetchall()
        plans = 0
        for fr in rows_:
            if fr["severity"] in APPROVAL_SEVERITIES:
                bus.propose(self, "remediation_plan",
                            f"[{fr['severity'].upper()}] {fr['title']}: approve this fix plan -> {fr['recommendation']}",
                            finding_id=fr["id"])
                plans += 1
        risks = risk.suggest_from_vulns(bus.conn, bus.owner_id, website_id,
                                        insert=lambda d, p: bus.propose(self, "add_risk", d, payload=p))
        return plans, risks

    def propose_incidents(self, bus: WorkflowBus, website_id: int, hostname: str) -> int:
        """Phase 5: a CRITICAL finding becomes an incident SUGGESTION (pending approval). Nothing is opened
        until a person approves; duplicates (open incident or pending suggestion) are skipped."""
        from ..incidents import CHECK_PLAYBOOK, OPEN_STATUSES
        crit = bus.conn.execute("SELECT id, check_id, title, recommendation FROM findings WHERE scan_id=? AND passed=0 "
                                "AND severity='critical'", (bus.scan_id,)).fetchall()
        n = 0
        for fr in crit:
            key = f"finding:{website_id}:{fr['check_id']}"
            if bus.conn.execute("SELECT 1 FROM incidents WHERE user_id=? AND dedup_key=? AND status IN (?,?,?)",
                                (bus.owner_id, key, *OPEN_STATUSES)).fetchone():
                continue
            if bus.conn.execute("SELECT 1 FROM approvals WHERE user_id=? AND action_type='open_incident' AND status='pending' "
                                "AND json_extract(payload,'$.dedup_key')=?", (bus.owner_id, key)).fetchone():
                continue
            bus.propose(self, "open_incident",
                        f"[CRITICAL] Open an incident for {hostname}: {fr['title']}",
                        payload={"title": f"{fr['title']} on {hostname}", "severity": "critical",
                                 "description": f"Suggested by the Security Monitoring Agent from a passive scan. "
                                                f"Recommended fix: {fr['recommendation']}",
                                 "playbook": CHECK_PLAYBOOK.get(fr["check_id"], "website_security"),
                                 "category": "Technical", "dedup_key": key},
                        finding_id=fr["id"], website_id=website_id)
            n += 1
        return n


class BusinessAutomationAgent(Agent):
    name = "Business Automation Agent"
    role = ("Suggests next steps (follow-up tasks, re-scan schedules, renewal/trial email drafts, scheduled report "
            "delivery). Everything it produces is a pending approval. It never sends anything by itself.")
    inputs = ("risk decision", "website settings", "renewal dates", "report schedules")
    outputs = ("follow-up task / schedule / email-draft / report-delivery proposals (pending approval)",)
    permitted_actions = frozenset({"propose:follow_up_task", "propose:enable_schedule", "propose:email_draft",
                                   "propose:deliver_report"})

    SCHEMA = {"type": "object", "additionalProperties": False, "required": ["proposals"], "properties": {
        "proposals": {"type": "array", "maxItems": 3, "items": {
            "type": "object", "additionalProperties": False, "required": ["type", "title", "detail"], "properties": {
                "type": {"type": "string", "enum": ["follow_up_task"]},
                "title": {"type": "string", "maxLength": 120, "minLength": 3},
                "detail": {"type": "string", "maxLength": 600}}}}}}

    def rule_based(self, decision: dict, site: dict) -> list[dict]:
        out = []
        if decision["needs_human"]:
            out.append({"type": "follow_up_task", "title": f"Re-scan {site['hostname']} after applying fixes",
                        "detail": f"{decision['needs_human']} issue(s) need attention. After you apply the approved "
                                  "fixes, run a new scan to confirm they are resolved (in about 7 days)."})
        if decision.get("threat_matches"):
            out.append({"type": "follow_up_task", "title": f"Check software versions on {site['hostname']}",
                        "detail": "Your server software appears in the CISA known-exploited list. Ask your host or "
                                  "developer to confirm you run the latest patched version."})
        return out

    def propose(self, bus: WorkflowBus, decision: dict, site: dict, llm: llm_mod.LLMClient | None,
                untrusted_context: str) -> dict:
        items, mode = self.rule_based(decision, site), llm_mod.RULE_BASED_LABEL
        if llm:
            try:
                out = llm.complete_json(
                    bus.conn, agent=self.name, user_id=bus.owner_id,
                    task="Suggest up to 3 follow-up tasks for the website owner based on the scan data.",
                    untrusted=untrusted_context, schema=self.SCHEMA)
                items, mode = out["proposals"], llm.label
            except llm_mod.LLMError as exc:
                mode = f"Rule-based (AI unavailable: {str(exc)[:80]})"
        for it in items:
            bus.propose(self, "follow_up_task", f"Follow-up: {it['title']}", payload={**it, "mode": mode})
        if site.get("schedule", "off") == "off":
            bus.propose(self, "enable_schedule", f"Turn on weekly passive re-scans for {site['hostname']}",
                        payload={"schedule": "weekly"})
        bus.activity(self, "waiting" if bus.proposals else "done",
                     f"{len(bus.proposals)} item(s) waiting for a human decision. Mode: {mode}. "
                     "Nothing is sent or changed without approval.")
        return {"mode": mode, "count": len(items)}


class ReportingAgent(Agent):
    name = "Reporting Agent"
    role = ("Writes the HTML scan report and a plain-English executive summary (AI or rule-based, always labelled), "
            "and builds scheduled weekly/monthly PDF reports.")
    inputs = ("scan, findings, threat matches", "report schedules")
    outputs = ("HTML report", "executive summary", "scheduled PDF reports")
    permitted_actions = frozenset({"write_report"})

    SCHEMA = {"type": "object", "additionalProperties": False, "required": ["summary", "top_actions"], "properties": {
        "summary": {"type": "string", "minLength": 20, "maxLength": 1200},
        "top_actions": {"type": "array", "maxItems": 3, "items": {"type": "string", "maxLength": 200}}}}

    @staticmethod
    def rule_based(scan: dict, findings: list[dict], threat: dict) -> dict:
        issues = sorted([f for f in findings if not f["passed"]], key=lambda f: SEV_ORDER.index(f["severity"]))
        counts = {s: sum(1 for f in issues if f["severity"] == s) for s in SEV_ORDER[:4]}
        level = scan.get("risk_level") or "Unknown"
        text = (f"Your website scored {scan.get('score', '-')}/100, which we rate as {level} risk. "
                f"We found {len(issues)} issue(s): {counts['critical']} critical, {counts['high']} high, "
                f"{counts['medium']} medium and {counts['low']} low. ")
        if not issues:
            text += "All the passive checks we ran passed - keep monitoring regularly. "
        elif counts["critical"] or counts["high"]:
            text += "Please fix the critical and high items first; they are the most likely to be abused. "
        else:
            text += "There is nothing urgent, but the remaining items make attacks easier and are usually quick fixes. "
        if threat.get("matches"):
            text += (f"Your server software appears in the CISA list of actively exploited products "
                     f"({len(threat['matches'])} entries); check that you run a patched version. ")
        elif threat.get("feed") == "feed unavailable":
            text += "The threat-intelligence feed was unavailable for this scan. "
        text += "These are passive checks of one page, not a full penetration test."
        return {"summary": text, "top_actions": [f["recommendation"][:200] for f in issues[:3]]}

    def summarize(self, bus: WorkflowBus, scan: dict, findings: list[dict], threat: dict,
                  llm: llm_mod.LLMClient | None, untrusted_context: str, pii_terms: list[str]) -> dict:
        bus.require(self, "write_report")
        result, mode = self.rule_based(scan, findings, threat), llm_mod.RULE_BASED_LABEL
        if llm:
            try:
                result = llm.complete_json(
                    bus.conn, agent=self.name, user_id=bus.owner_id,
                    task=("Write a short plain-English executive summary (max 120 words) of this website security "
                          "scan for a non-technical small-business owner, plus up to 3 top actions. Use only the data "
                          "given. Do not claim anything not in the data."),
                    untrusted=untrusted_context, schema=self.SCHEMA, pii_terms=pii_terms)
                mode = llm.label
            except llm_mod.LLMError as exc:
                mode = f"Rule-based (AI unavailable: {str(exc)[:80]})"
        bus.conn.execute("INSERT INTO report_summaries(scan_id, run_id, mode, summary, top_actions, created_at) "
                         "VALUES (?,?,?,?,?,?)", (bus.scan_id, bus.run_id, mode, result["summary"],
                                                   json.dumps(result["top_actions"]), utcnow()))
        bus.conn.commit()
        return {"mode": mode, **result}


def scan_context(site: dict, scan: dict, findings: list[dict], threat: dict, title: str) -> str:
    """Data handed to the AI. Treated as UNTRUSTED (it contains text from the scanned site)."""
    lines = [f"Website: {site['hostname']}", f"Score: {scan.get('score')}/100, risk level: {scan.get('risk_level')}",
             f"Page title (from the website, untrusted): {title}"]
    for f in findings:
        if not f["passed"]:
            lines.append(f"- [{f['severity']}] {f['title']}. Fix: {f['recommendation']}. Evidence: {f.get('evidence') or ''}")
    for m in threat.get("matches", [])[:10]:
        lines.append(f"- Known exploited: {m['cve_id']} {m['vendor']} {m['product']} ({m['name']})")
    return "\n".join(lines)

