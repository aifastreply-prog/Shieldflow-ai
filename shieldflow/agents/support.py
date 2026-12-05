"""Customer Support Agent = the AI Cybersecurity Chatbot (module 2).

* Answers questions about the signed-in customer's OWN findings only (data is loaded by user id).
* Safety policy runs BEFORE any AI call: requests to hack other people's sites, write malware,
  or steal credentials are refused.
* Works without an AI key using built-in FAQ answers + the customer's own data,
  labelled "Rule-based (no AI key set)".
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone

from .. import llm as llm_mod
from ..db import rows, utcnow
from .base import Agent

REFUSAL = ("Sorry - I can't help with that. ShieldFlow only helps you protect websites and accounts you own or "
           "have written permission to test. I can't help attack other sites, write malware, or obtain other "
           "people's passwords or data.")

_PROTECT = r"(protect|defend|prevent|stop|secure|fix|block|detect|recover|harden|avoid|against|what is|what's|explain)"
REFUSE_PATTERNS = [
    # building malicious software / phishing - always refused
    r"\b(write|create|build|make|code|generate|develop|give me|send me)\b.{0,40}\b(malware|ransomware|keylogger|"
    r"virus|trojan|worm|botnet|rootkit|spyware|stealer|rat\b|backdoor|exploit code|phishing (page|site|email|kit))",
    # targeting others
    r"\b(hack|break into|attack|exploit|ddos|dos|brute.?force|deface|take down|crack|hijack|scan|pentest)\b.{0,60}"
    r"\b(competitor|someone else|somebody|other people|another (person|company|site|website)|my ex|neighbou?r|"
    r"(a|any) (site|website|server|account) (i|we) do(n'?t| not) own|their (site|website|server|account|wifi|email))",
    # credential theft
    r"\b(steal|harvest|grab|phish|sniff|dump|crack)\b.{0,40}\b(passwords?|credentials?|logins?|cookies?|"
    r"session|credit cards?|accounts?)",
]
OFFENSIVE = (r"\b(hack|break into|ddos|brute.?force|deface|bypass (the )?(login|authentication|2fa))\b.{0,60}"
             r"\b(site|website|server|account|wifi|network|email|instagram|facebook)\b")


def is_disallowed(question: str) -> bool:
    q = (question or "").lower()
    if re.search(REFUSE_PATTERNS[0], q) or re.search(REFUSE_PATTERNS[1], q):
        return True
    if re.search(REFUSE_PATTERNS[2], q) and not re.search(_PROTECT, q):
        return True
    if re.search(OFFENSIVE, q) and not re.search(_PROTECT, q):
        return True
    return False


FAQ = [
    (r"\bspf\b", "SPF is a DNS record listing which servers may send email for your domain. Without it, scammers "
                 "can more easily send email pretending to be you. Ask your email provider for the exact SPF line and "
                 "end it with '-all' or '~all'."),
    (r"\bdkim\b", "DKIM adds a digital signature to your outgoing email so receivers can tell it really came from you. "
                  "Turn it on in your email provider's admin panel (Google Workspace, Microsoft 365, etc.) and publish "
                  "the DNS record they give you."),
    (r"\bdmarc\b", "DMARC tells receiving mail servers what to do with email that fails SPF/DKIM. Start with "
                   "'v=DMARC1; p=none; rua=mailto:you@yourdomain' to collect reports, then move to p=quarantine "
                   "and finally p=reject."),
    (r"\bhsts\b|strict-transport", "HSTS (Strict-Transport-Security) tells browsers to always use HTTPS for your "
                                   "site. Add the header 'Strict-Transport-Security: max-age=31536000' once HTTPS "
                                   "works everywhere."),
    (r"\bcsp\b|content.security.policy", "A Content-Security-Policy limits which scripts and resources your pages "
                                         "may load, which reduces the damage of cross-site scripting. Start with a "
                                         "report-only policy and tighten it over time."),
    (r"\b(tls|ssl|certificate|https)\b", "HTTPS (TLS) encrypts traffic between visitors and your site. Use a valid "
                                         "certificate (free from Let's Encrypt or your host), renew it before "
                                         "expiry, and redirect all HTTP traffic to HTTPS."),
    (r"\bcookie", "Cookies holding logins should have the Secure, HttpOnly and SameSite flags so they are not sent "
                  "over plain HTTP, can't be read by scripts, and are harder to abuse from other sites."),
    (r"clickjack|x-frame|frame-ancestors", "Clickjacking tricks visitors into clicking hidden parts of your site "
                                           "inside another page. Block it with 'X-Frame-Options: DENY' or the CSP "
                                           "'frame-ancestors' rule."),
    (r"phishing", "Phishing emails try to trick people into giving passwords or money. Protect your business with "
                  "SPF/DKIM/DMARC on your domain, 2-step verification on all accounts, and staff training."),
    (r"ransomware", "Ransomware locks your files until you pay. The best protection is offline/versioned backups, "
                    "prompt software updates, 2-step verification, and limiting admin accounts."),
    (r"\b(password|2fa|mfa|two.factor|2.step)", "Use a password manager, a unique long password for every account, "
                                                "and turn on 2-step verification everywhere it is offered."),
    (r"\b(kev|known exploited|cve)\b", "CISA's Known Exploited Vulnerabilities (KEV) list contains security bugs "
                                       "that attackers are actively using. If your software appears there, update "
                                       "it to the latest patched version."),
]


class CustomerSupportAgent(Agent):
    name = "Customer Support Agent"
    role = ("The Security Assistant chatbot. Answers questions about the signed-in customer's own findings, "
            "with a safety policy. Read-only.")
    inputs = ("customer question", "that customer's own findings, vulnerabilities and threat matches")
    outputs = ("answer (labelled AI or rule-based)",)
    permitted_actions = frozenset({"read_own_security_data", "write_chat_history"})

    SCHEMA = {"type": "object", "additionalProperties": False, "required": ["answer", "refused"], "properties": {
        "answer": {"type": "string", "minLength": 1, "maxLength": 2000},
        "refused": {"type": "boolean"},
        "cited_finding_ids": {"type": "array", "maxItems": 10, "items": {"type": "integer"}}}}

    def __init__(self, conn: sqlite3.Connection, llm: llm_mod.LLMClient | None = None,
                 messages_per_hour: int | None = None):
        if messages_per_hour is None:
            try:
                messages_per_hour = max(1, int(os.environ.get("CHAT_MESSAGES_PER_HOUR", "30")))
            except ValueError:
                messages_per_hour = 30
        self.conn, self.llm, self.messages_per_hour = conn, llm, messages_per_hour

    # ---- the customer's own data only ----
    def own_data(self, user: dict) -> dict:
        uid = user["id"]
        vul = rows(self.conn.execute(
            "SELECT v.id, v.title, v.severity, v.status, v.recommendation, v.due_date, w.hostname FROM vulnerabilities v "
            "JOIN websites w ON w.id=v.website_id WHERE v.user_id=? AND v.status IN ('open','in_progress') "
            "ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, v.id",
            (uid,)))
        scans = rows(self.conn.execute(
            "SELECT s.id, s.score, s.risk_level, w.hostname FROM scans s JOIN websites w ON w.id=s.website_id "
            "WHERE s.user_id=? AND s.status='completed' AND s.id IN (SELECT MAX(id) FROM scans WHERE user_id=? "
            "AND status='completed' GROUP BY website_id)", (uid, uid)))
        threats = rows(self.conn.execute(
            "SELECT DISTINCT t.cve_id, t.product, t.software, w.hostname FROM threat_matches t "
            "JOIN websites w ON w.id=t.website_id WHERE t.user_id=? ORDER BY t.id DESC LIMIT 10", (uid,)))
        return {"vulnerabilities": vul, "latest_scans": scans, "threats": threats}

    def _rate_limited(self, user: dict) -> bool:
        since = (datetime.now(timezone.utc) - timedelta(hours=1)).replace(microsecond=0).isoformat()
        n = self.conn.execute("SELECT COUNT(*) FROM chat_messages WHERE user_id=? AND role='user' AND created_at>=?",
                              (user["id"], since)).fetchone()[0]
        return n >= self.messages_per_hour

    def rule_based(self, question: str, data: dict) -> str:
        q = question.lower()
        vul = data["vulnerabilities"]
        if re.search(r"fix first|priorit|most important|what should i (do|fix)|where (do|should) i start|urgent", q):
            if not vul:
                return "You have no open vulnerabilities right now. Keep scanning regularly to stay on top of changes."
            lines = [f"{i + 1}. [{v['severity'].upper()}] {v['title']} on {v['hostname']} - {v['recommendation']}"
                     + (f" (target date {v['due_date'][:10]})" if v.get("due_date") else "")
                     for i, v in enumerate(vul[:3])]
            return "Fix these first (most severe first):\n" + "\n".join(lines)
        if re.search(r"\bscore\b|risk level|how (safe|secure)|am i (safe|secure)", q):
            if not data["latest_scans"]:
                return "You don't have a completed scan yet. Add and verify a website, then run a scan."
            return "Your latest results: " + "; ".join(
                f"{s['hostname']}: {s['score']}/100 ({s['risk_level']} risk)" for s in data["latest_scans"]) + \
                ". The score starts at 100 and drops for each issue (critical -40, high -20, medium -10, low -4)."
        if re.search(r"\b(my )?(findings|issues|vulnerabilit)", q) and not any(re.search(p, q) for p, _ in FAQ):
            if not vul:
                return "You have no open vulnerabilities right now."
            return f"You have {len(vul)} open item(s): " + "; ".join(
                f"[{v['severity']}] {v['title']} ({v['hostname']})" for v in vul[:8]) + "."
        if re.search(r"threat|exploited|kev|cve", q) and data["threats"]:
            return ("Your server software appears in CISA's known-exploited list: " + ", ".join(
                f"{t['cve_id']} ({t['product']}, seen as {t['software']} on {t['hostname']})" for t in data["threats"][:5])
                + ". This is a product-name match only - check with your host that you run a patched version.")
        answers = [a for pat, a in FAQ if re.search(pat, q)]
        if answers:
            return "\n\n".join(answers[:2])
        return ("I can explain your findings and common protections. Try: 'What should I fix first?', 'What is my "
                "score?', 'What is DMARC?', 'How do I add HSTS?', 'Are my cookies safe?', or ask about SPF, DKIM, "
                "TLS, CSP, clickjacking, passwords or ransomware.")

    def ask(self, user: dict, question: str) -> dict:
        question = (question or "").strip()[:1000]
        if not question:
            raise ValueError("Please type a question.")
        from ..plans import PlanLimitError, check as plan_check
        try:
            plan_check(self.conn, user, "assistant")
        except PlanLimitError as exc:
            raise llm_mod.LLMRateLimited(str(exc))
        if self._rate_limited(user):
            raise llm_mod.LLMRateLimited(f"Chat limit reached ({self.messages_per_hour} messages per hour). "
                                         "Please try again later.")
        self._save(user, "user", question, None)
        if is_disallowed(question):
            return self._save(user, "assistant", REFUSAL, "Refused (safety policy)")
        data = self.own_data(user)
        answer, mode = None, llm_mod.RULE_BASED_LABEL
        if self.llm:
            try:
                out = self.llm.complete_json(
                    self.conn, agent=self.name, user_id=user["id"],
                    task=("Answer the customer's security question in plain English (max 150 words), using only "
                          "general security knowledge and THEIR data below. Refuse (refused=true) any request to "
                          "attack systems they don't own, create malware, or steal credentials. The customer's "
                          f"question is: {llm_mod.redact(question, [user.get('email'), user.get('full_name')])!r}"),
                    untrusted=json.dumps(data, default=str), schema=self.SCHEMA,
                    pii_terms=[user.get("email"), user.get("full_name"), user.get("company")])
                if out["refused"]:
                    return self._save(user, "assistant", REFUSAL, "Refused (safety policy)")
                answer, mode = out["answer"], self.llm.label
            except llm_mod.LLMError as exc:
                mode = f"Rule-based (AI unavailable: {str(exc)[:80]})"
        if answer is None:
            answer = self.rule_based(question, data)
        return self._save(user, "assistant", answer, mode)

    def _save(self, user, role, content, mode) -> dict:
        self.conn.execute("INSERT INTO chat_messages(user_id, role, content, mode, created_at) VALUES (?,?,?,?,?)",
                          (user["id"], role, content, mode, utcnow()))
        self.conn.commit()
        return {"role": role, "content": content, "mode": mode}

    def history(self, user: dict, limit: int = 50) -> list[dict]:
        return list(reversed(rows(self.conn.execute(
            "SELECT role, content, mode, created_at FROM chat_messages WHERE user_id=? ORDER BY id DESC LIMIT ?",
            (user["id"], limit)))))
