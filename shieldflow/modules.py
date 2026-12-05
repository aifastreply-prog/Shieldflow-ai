"""The 10 ShieldFlow AI modules and their honest status (updated in Phase 3)."""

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
    {"key": "compliance", "name": "Compliance Automation (SOC 2 / ISO 27001)", "status": SOON, "phase": 5,
     "summary": "Evidence tracking against controls. Not a certification."},
    {"key": "cloud", "name": "Cloud Security Monitoring", "status": SOON, "phase": 5,
     "summary": "Read-only checks of cloud accounts the customer connects."},
    {"key": "email", "name": "Email Security (SPF, DKIM, DMARC)", "status": LIVE, "phase": 2,
     "summary": "Reads public DNS records: SPF, DMARC and DKIM (common + your selectors), graded A-F."},
    {"key": "incidents", "name": "Incident Management", "status": SOON, "phase": 5,
     "summary": "Log, assign and track security incidents with human approval."},
    {"key": "risk", "name": "Risk Management", "status": LIVE, "phase": 2,
     "summary": "Risk register with likelihood x impact scoring, heat map, and risk suggestions "
                "that need your approval."},
    {"key": "reports", "name": "Security Reports & Analytics", "status": SOON, "phase": 5,
     "summary": "Scheduled, branded reports. (Phase 1: one downloadable HTML report per scan.)"},
]
