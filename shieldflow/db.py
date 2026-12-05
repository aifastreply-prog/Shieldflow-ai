"""SQLite database: schema, connection helper and first-run setup.

SQLite is a single file (data/shieldflow.db) - perfect for a free prototype.
In production (Phase 6) the same tables move to PostgreSQL.
Money is always stored as whole cents (CAD) to avoid rounding errors.
"""
from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'customer')),
    full_name TEXT,
    company TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS plans (
    code TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    price_cad_cents INTEGER,          -- NULL = custom pricing (Enterprise)
    description TEXT
);

CREATE TABLE IF NOT EXISTS subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    plan_code TEXT NOT NULL REFERENCES plans(code),
    -- Phase 4: trialing / active / past_due / paused / canceled  (old 'selected' rows become 'trialing')
    status TEXT NOT NULL DEFAULT 'trialing',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS websites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    url TEXT NOT NULL,
    hostname TEXT NOT NULL,
    attested INTEGER NOT NULL DEFAULT 0,
    attestation_text TEXT,
    attested_at TEXT,
    verification_token TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    verified_method TEXT,
    verified_at TEXT,
    last_scan_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (user_id, url)
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    website_id INTEGER NOT NULL REFERENCES websites(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    requested_by INTEGER REFERENCES users(id),
    status TEXT NOT NULL,              -- running / completed / failed
    started_at TEXT NOT NULL,
    finished_at TEXT,
    final_url TEXT,
    http_status INTEGER,
    response_ms INTEGER,
    score INTEGER,
    risk_level TEXT,
    error TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    website_id INTEGER NOT NULL REFERENCES websites(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,            -- critical/high/medium/low/info
    passed INTEGER NOT NULL DEFAULT 0, -- 1 = check passed (good news)
    explanation TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    evidence TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER REFERENCES scans(id),
    finding_id INTEGER REFERENCES findings(id),
    website_id INTEGER REFERENCES websites(id),
    user_id INTEGER NOT NULL REFERENCES users(id),   -- owner of the item
    action_type TEXT NOT NULL,
    description TEXT NOT NULL,
    requested_by_agent TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',          -- pending/approved/rejected
    decided_by INTEGER REFERENCES users(id),
    decided_at TEXT,
    decision_note TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER REFERENCES scans(id),
    user_id INTEGER REFERENCES users(id),
    agent TEXT NOT NULL,
    stage TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    format TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    user_id INTEGER,
    actor_email TEXT,
    action TEXT NOT NULL,
    target TEXT,
    details TEXT,
    ip TEXT
);

-- ---------------- Phase 2 ----------------
CREATE TABLE IF NOT EXISTS email_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    website_id INTEGER NOT NULL REFERENCES websites(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    requested_by INTEGER REFERENCES users(id),
    domain TEXT NOT NULL,
    status TEXT NOT NULL,              -- completed / failed
    checked_at TEXT NOT NULL,
    score INTEGER,
    grade TEXT,
    spf_record TEXT,
    dmarc_record TEXT,
    dkim_selectors TEXT,               -- selectors where a key was found
    mx_hosts TEXT,
    error TEXT
);

CREATE TABLE IF NOT EXISTS email_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email_check_id INTEGER NOT NULL REFERENCES email_checks(id),
    website_id INTEGER NOT NULL REFERENCES websites(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    passed INTEGER NOT NULL DEFAULT 0,
    explanation TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    evidence TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    website_id INTEGER NOT NULL REFERENCES websites(id),
    source TEXT NOT NULL,              -- website / email
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    recommendation TEXT,
    status TEXT NOT NULL DEFAULT 'open', -- open/in_progress/accepted_risk/fixed/verified
    owner TEXT,
    due_date TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    fixed_at TEXT,
    verified_at TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE (website_id, source, check_id)
);

CREATE TABLE IF NOT EXISTS vuln_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vuln_id INTEGER NOT NULL REFERENCES vulnerabilities(id),
    ts TEXT NOT NULL,
    actor_user_id INTEGER,
    actor TEXT NOT NULL,
    from_status TEXT,
    to_status TEXT,
    note TEXT
);

CREATE TABLE IF NOT EXISTS risks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    website_id INTEGER REFERENCES websites(id),
    title TEXT NOT NULL,
    description TEXT,
    category TEXT NOT NULL DEFAULT 'Technical',
    likelihood INTEGER NOT NULL CHECK (likelihood BETWEEN 1 AND 5),
    impact INTEGER NOT NULL CHECK (impact BETWEEN 1 AND 5),
    treatment TEXT NOT NULL DEFAULT 'mitigate',  -- mitigate/accept/transfer/avoid
    status TEXT NOT NULL DEFAULT 'open',         -- open/mitigating/accepted/closed
    owner TEXT,
    source TEXT NOT NULL DEFAULT 'manual',       -- manual / suggested
    dedup_key TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- ---------------- Phase 3: agent system ----------------
CREATE TABLE IF NOT EXISTS workflow_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),      -- customer the run belongs to
    website_id INTEGER REFERENCES websites(id),
    scan_id INTEGER REFERENCES scans(id),
    requested_by INTEGER REFERENCES users(id),
    trigger TEXT NOT NULL,                               -- manual / api / scheduler
    status TEXT NOT NULL,                                -- running / waiting_approval / completed / failed
    current_stage TEXT,
    ai_mode TEXT NOT NULL,                               -- e.g. "AI (gemini / model)" or "Rule-based (no AI key set)"
    started_at TEXT NOT NULL,
    finished_at TEXT,
    error TEXT
);

CREATE TABLE IF NOT EXISTS workflow_stages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES workflow_runs(id),
    seq INTEGER NOT NULL,
    stage TEXT NOT NULL,
    status TEXT NOT NULL,                                -- running / done / failed
    agents TEXT,
    summary TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS agent_messages (                -- the message bus
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES workflow_runs(id),
    stage TEXT NOT NULL,
    from_agent TEXT NOT NULL,
    to_agent TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,                               -- JSON
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_matches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER REFERENCES workflow_runs(id),
    website_id INTEGER NOT NULL REFERENCES websites(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    software TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    vendor TEXT, product TEXT, name TEXT,
    date_added TEXT, ransomware TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_summaries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    run_id INTEGER REFERENCES workflow_runs(id),
    mode TEXT NOT NULL,
    summary TEXT NOT NULL,
    top_actions TEXT,                                    -- JSON list
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS llm_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    agent TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT,
    ok INTEGER NOT NULL,
    error TEXT,
    input_chars INTEGER,
    output_chars INTEGER,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chat_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    role TEXT NOT NULL,                                  -- user / assistant
    content TEXT NOT NULL,
    mode TEXT,                                           -- AI / Rule-based / Refused
    created_at TEXT NOT NULL
);

-- ---------------- Phase 4: accounts, subscriptions, billing ----------------
CREATE TABLE IF NOT EXISTS subscription_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subscription_id INTEGER NOT NULL REFERENCES subscriptions(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    actor_id INTEGER REFERENCES users(id),
    event TEXT NOT NULL,
    from_status TEXT, to_status TEXT, from_plan TEXT, to_plan TEXT,
    note TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS checkout_sessions (
    id TEXT PRIMARY KEY,                                 -- our id (simulated) or Stripe session id
    user_id INTEGER NOT NULL REFERENCES users(id),
    plan_code TEXT NOT NULL,
    provider TEXT NOT NULL,                              -- simulated / stripe
    status TEXT NOT NULL,                                -- open / completed / expired
    url TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS invoices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    number TEXT NOT NULL UNIQUE,                         -- SF-YYYY-000001
    user_id INTEGER NOT NULL REFERENCES users(id),
    subscription_id INTEGER REFERENCES subscriptions(id),
    status TEXT NOT NULL,                                -- open / paid / void / refunded / uncollectible
    currency TEXT NOT NULL DEFAULT 'CAD',
    subtotal_cents INTEGER NOT NULL,
    tax_cents INTEGER NOT NULL DEFAULT 0,
    tax_rate_bp INTEGER NOT NULL DEFAULT 0,              -- basis points, 1300 = 13%
    tax_label TEXT,
    province TEXT,
    total_cents INTEGER NOT NULL,
    period_start TEXT, period_end TEXT,
    provider TEXT NOT NULL,                              -- simulated / stripe
    provider_invoice_id TEXT UNIQUE,
    billing_name TEXT, billing_email TEXT,
    issued_at TEXT NOT NULL,
    paid_at TEXT,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS invoice_lines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    invoice_id INTEGER NOT NULL REFERENCES invoices(id),
    description TEXT NOT NULL,
    quantity INTEGER NOT NULL DEFAULT 1,
    unit_cents INTEGER NOT NULL,
    amount_cents INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,                       -- idempotency key
    type TEXT NOT NULL,
    received_at TEXT NOT NULL,
    result TEXT
);

CREATE TABLE IF NOT EXISTS expenses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    month TEXT NOT NULL,                                 -- YYYY-MM
    category TEXT NOT NULL,
    description TEXT,
    amount_cents INTEGER NOT NULL,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS password_resets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    token_hash TEXT NOT NULL UNIQUE,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_websites_user ON websites(user_id);
CREATE INDEX IF NOT EXISTS idx_invoices_user ON invoices(user_id);
CREATE INDEX IF NOT EXISTS idx_sub_events ON subscription_events(user_id);
CREATE INDEX IF NOT EXISTS idx_runs_user ON workflow_runs(user_id);
CREATE INDEX IF NOT EXISTS idx_llm_calls ON llm_calls(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_chat_user ON chat_messages(user_id);
CREATE INDEX IF NOT EXISTS idx_vulns_user ON vulnerabilities(user_id, status);
CREATE INDEX IF NOT EXISTS idx_risks_user ON risks(user_id);
CREATE INDEX IF NOT EXISTS idx_email_checks_site ON email_checks(website_id);
CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id, started_at);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_approvals_user ON approvals(user_id, status);

-- ---------------- Phase 5 ----------------
CREATE TABLE IF NOT EXISTS compliance_controls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    framework TEXT NOT NULL,                             -- soc2 / iso27001
    control_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'not_started',          -- not_started / in_progress / implemented / not_applicable
    evidence_note TEXT,
    owner TEXT,
    updated_by INTEGER REFERENCES users(id),
    updated_at TEXT NOT NULL,
    UNIQUE(user_id, framework, control_id)
);

CREATE TABLE IF NOT EXISTS cloud_assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    provider TEXT,                                       -- what the customer says they use (free text label)
    answers TEXT NOT NULL,                               -- JSON {question_id: yes/no/unsure/na}
    score INTEGER,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cloud_storage_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    url TEXT NOT NULL,
    provider TEXT,
    attestation_text TEXT NOT NULL,
    result TEXT NOT NULL,                                -- public_listing / public_object / not_public / not_found / error
    severity TEXT NOT NULL,
    http_status INTEGER,
    detail TEXT,
    checked_by INTEGER REFERENCES users(id),
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),       -- customer who owns it
    website_id INTEGER REFERENCES websites(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL,                              -- low / medium / high / critical
    status TEXT NOT NULL DEFAULT 'open',                 -- open / investigating / contained / resolved / closed
    category TEXT,
    playbook TEXT,
    assignee TEXT,
    source TEXT NOT NULL DEFAULT 'manual',               -- manual / suggested (approved agent proposal)
    finding_id INTEGER,
    dedup_key TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS incident_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    ts TEXT NOT NULL,
    actor TEXT,
    kind TEXT NOT NULL,                                  -- created / status / assign / severity / note
    from_value TEXT, to_value TEXT, note TEXT
);

CREATE TABLE IF NOT EXISTS generated_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),       -- whose data (admin reports: the admin)
    kind TEXT NOT NULL,                                  -- executive / technical
    format TEXT NOT NULL,                                -- pdf / csv
    title TEXT NOT NULL,
    content BLOB NOT NULL,
    source TEXT NOT NULL DEFAULT 'manual',               -- manual / scheduled
    schedule_id INTEGER,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    kind TEXT NOT NULL,                                  -- executive / technical
    frequency TEXT NOT NULL,                             -- weekly / monthly
    recipient_email TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    next_run_at TEXT NOT NULL,
    last_run_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),       -- owner of the approval that produced it
    approval_id INTEGER UNIQUE REFERENCES approvals(id),
    to_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    report_id INTEGER REFERENCES generated_reports(id),
    status TEXT NOT NULL,                                -- simulated / sent / failed
    detail TEXT,
    approved_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_user ON incidents(user_id, status);
CREATE INDEX IF NOT EXISTS idx_incident_events ON incident_events(incident_id);
CREATE INDEX IF NOT EXISTS idx_compliance_user ON compliance_controls(user_id, framework);
CREATE INDEX IF NOT EXISTS idx_reports_user ON generated_reports(user_id);
"""

PLANS = [
    ("starter", "Starter", 2900, "2 websites, weekly automatic re-scans, 10 email checks/month, 20 assistant messages/day"),
    ("professional", "Professional", 7900, "10 websites, daily re-scans, 60 email checks/month, 100 assistant messages/day"),
    ("business", "Business", 14900, "25 websites, daily re-scans, 200 email checks/month, 300 assistant messages/day"),
    ("enterprise", "Enterprise", None, "Custom pricing and limits - contact us for a quote"),
]

_lock = threading.Lock()


def utcnow() -> str:
    """Current time as an ISO-8601 UTC string (stored in the database)."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def connect(db_path: str) -> sqlite3.Connection:
    """Open the database (creating the folder if needed)."""
    if db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    if db_path != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")
    return conn


# Columns added after Phase 1 (added automatically to existing databases).
MIGRATIONS = [
    ("websites", "schedule", "TEXT NOT NULL DEFAULT 'off'"),   # off / daily / weekly
    ("websites", "next_scan_at", "TEXT"),
    ("websites", "email_domain", "TEXT"),
    ("websites", "dkim_selectors", "TEXT"),
    ("approvals", "payload", "TEXT"),
    ("approvals", "run_id", "INTEGER"),      # Phase 3: which agent workflow run proposed it
    ("agent_runs", "run_id", "INTEGER"),
    # Phase 4
    ("users", "province", "TEXT NOT NULL DEFAULT 'ON'"),
    ("users", "deletion_requested_at", "TEXT"),
    ("subscriptions", "price_cad_cents", "INTEGER"),          # Enterprise custom price (admin-set)
    ("subscriptions", "trial_end", "TEXT"),
    ("subscriptions", "current_period_start", "TEXT"),
    ("subscriptions", "current_period_end", "TEXT"),
    ("subscriptions", "cancel_at_period_end", "INTEGER NOT NULL DEFAULT 0"),
    ("subscriptions", "canceled_at", "TEXT"),
    ("subscriptions", "cancel_reason", "TEXT"),
    ("subscriptions", "scheduled_plan_code", "TEXT"),         # downgrade at period end
    ("subscriptions", "provider", "TEXT NOT NULL DEFAULT 'simulated'"),
    ("subscriptions", "provider_customer_id", "TEXT"),
    ("subscriptions", "provider_subscription_id", "TEXT"),
    ("subscriptions", "activated_at", "TEXT"),
    ("subscriptions", "updated_at", "TEXT"),
]


def _migrate(conn: sqlite3.Connection) -> None:
    for table, column, decl in MIGRATIONS:
        existing = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def init_db(conn: sqlite3.Connection) -> None:
    """Create tables and seed the subscription plans (safe to run often)."""
    with _lock:
        conn.executescript(SCHEMA)
        _migrate(conn)
        for code, name, price, desc in PLANS:
            conn.execute(
                "INSERT OR IGNORE INTO plans(code, name, price_cad_cents, description) VALUES (?,?,?,?)",
                (code, name, price, desc),
            )
            conn.execute("UPDATE plans SET description=? WHERE code=?", (desc, code))
        # Phase 4: plans that were only 'selected' (Phases 1-3) become 14-day trials.
        from datetime import timedelta
        trial_end = (datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=14)).isoformat()
        conn.execute("UPDATE subscriptions SET status='trialing', trial_end=COALESCE(trial_end, ?) "
                     "WHERE status='selected'", (trial_end,))
        conn.commit()


def rows(cursor_rows) -> list[dict]:
    return [dict(r) for r in cursor_rows]
