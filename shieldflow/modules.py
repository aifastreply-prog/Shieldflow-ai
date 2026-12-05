"""The 10 ShieldFlow AI modules and their honest status (updated in Phase 5: all 10 have a working core;
parts that are still not built are named "coming soon" inside the summary)."""

LIVE = "Working"
SOON = "Coming soon"

MODULES = [
    {"key": "website", "name": "Website Security Monitoring", "status": LIVE, "phase": 1,
     "summary": "Passive checks: HTTPS, TLS certificate, security headers, cookies, uptime/response time. "
                "Optional daily/weekly schedule."},
    {"key": "chatbot", "name": "AI Cybersecurity Chatbot", "status": LIVE, "phase": 3,
     "summary": "Security Assistant: answers questions about YOUR findings only, with a safety policy. "
                "Built-in answers work with no AI key (labelled 'Rule-based'); add a free Gemini/Groq key for AI answers."},
    {"key": "threat_intel", "name": "Threat Intelligence", "status": LIVE, "phase": 3,
     "summary": "Checks software seen in your site's headers against the free CISA Known Exploited "
                "Vulnerabilities list (cached daily). Name match only - versions can't be confirmed. "
                "Canadian Cyber Centre advisories: coming soon."},
    {"key": "vuln_mgmt", "name": "Vulnerability Management", "status": LIVE, "phase": 2,
     "summary": "Findings become tracked records: status, owner, due date by severity, history; "
                "re-scans verify fixes."},
    {"key": "compliance", "name": "Compliance Automation (SOC 2 / ISO 27001)", "status": LIVE, "phase": 5,
     "summary": "Readiness SELF-ASSESSMENT: 20 SOC 2 + 20 ISO 27001 controls you mark with evidence notes, a "
                "readiness %, and supporting evidence pulled from your scans, email checks, vulnerabilities, risks, "
                "incidents and cloud answers. Not a certification or an audit."},
    {"key": "cloud", "name": "Cloud Security Monitoring", "status": LIVE, "phase": 5,
     "summary": "Credential-free posture questionnaire (MFA, public buckets, backups, logging...) with a score, plus "
                "an optional check that a public storage URL you own is not publicly listable (SSRF-safe, one GET). "
                "Connecting cloud accounts by API: coming soon. ShieldFlow never asks for cloud keys."},
    {"key": "email", "name": "Email Security (SPF, DKIM, DMARC)", "status": LIVE, "phase": 2,
     "summary": "Reads public DNS records: SPF, DMARC and DKIM (common + your selectors), graded A-F."},
    {"key": "incidents", "name": "Incident Management", "status": LIVE, "phase": 5,
     "summary": "Create, assign and track incidents (severity, status, timeline). Critical scan findings become "
                "incident SUGGESTIONS that need your approval. Playbooks are guidance only - no automatic actions."},
    {"key": "risk", "name": "Risk Management", "status": LIVE, "phase": 2,
     "summary": "Risk register with likelihood x impact scoring, heat map, and risk suggestions "
                "that need your approval."},
    {"key": "reports", "name": "Security Reports & Analytics", "status": LIVE, "phase": 5,
     "summary": "Score trends and history, executive and technical PDF reports, CSV exports, weekly/monthly "
                "scheduled reports. Delivery needs approval and uses a simulated outbox unless real email "
                "sending is switched on by the admin."},
]
