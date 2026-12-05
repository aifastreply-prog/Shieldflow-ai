"""The controlled, persisted workflow ("message bus") that all agents must use.

    DATA COLLECTION -> ANALYSIS -> RISK DECISION -> HUMAN APPROVAL -> REPORT

Rules enforced in code (not by convention):
  * Stages run strictly in this order; a stage cannot be skipped or repeated.
  * Agents talk to each other only via bus.send(), which stores every message in agent_messages.
  * An agent may only do actions in its own `permitted_actions` list.
  * Anything that would change something OUTSIDE the app or contact anyone can only be
    *proposed* - and only during the HUMAN APPROVAL stage - as a pending approval. Nothing
    is executed until a signed-in person approves it (see approvals.execute).
  * Every blocked attempt is written to the audit log as "agent.blocked_action".
"""
from __future__ import annotations

import json
import sqlite3

from .. import audit
from ..db import utcnow

STAGES = ["DATA COLLECTION", "ANALYSIS", "RISK DECISION", "HUMAN APPROVAL", "REPORT"]

# The only things an agent can ask a human to approve. None of them is destructive.
PROPOSAL_TYPES = {
    "remediation_plan": "Approve a fix plan (you apply the fix yourself; ShieldFlow changes nothing)",
    "add_risk": "Add a risk to the risk register",
    "follow_up_task": "Add a follow-up task to your list",
    "enable_schedule": "Turn on automatic passive re-scans for a website",
    "email_draft": "An email draft. Approving puts it in the outbox (simulated unless real sending is switched on by the admin)",
    "open_incident": "Open an incident for a critical finding (nothing is opened until you approve)",
    "deliver_report": "Deliver a scheduled security report (simulated outbox unless real sending is switched on)",
}


class GateViolation(Exception):
    """Raised when an agent tries something the workflow does not allow."""


class WorkflowBus:
    def __init__(self, conn: sqlite3.Connection, *, actor: dict, owner_id: int, website_id: int | None,
                 trigger: str, ai_mode: str, ip: str | None = None):
        self.conn, self.actor, self.owner_id, self.website_id = conn, actor, owner_id, website_id
        self.trigger, self.ai_mode, self.ip = trigger, ai_mode, ip
        self.run_id: int | None = None
        self.stage_index = -1
        self._stage_row: int | None = None
        self.scan_id: int | None = None
        self.proposals: list[int] = []

    # ---------- run & stages ----------
    @property
    def stage(self) -> str | None:
        return STAGES[self.stage_index] if self.stage_index >= 0 else None

    def start(self) -> int:
        cur = self.conn.execute(
            "INSERT INTO workflow_runs(user_id, website_id, requested_by, trigger, status, current_stage, ai_mode, "
            "started_at) VALUES (?,?,?,?, 'running', NULL, ?, ?)",
            (self.owner_id, self.website_id, self.actor["id"], self.trigger, self.ai_mode, utcnow()))
        self.run_id = cur.lastrowid
        self.conn.commit()
        audit.log(self.conn, "workflow.start", user=self.actor, target=f"run:{self.run_id}",
                  details={"website_id": self.website_id, "trigger": self.trigger, "ai_mode": self.ai_mode}, ip=self.ip)
        return self.run_id

    def attach_scan(self, scan_id: int) -> None:
        self.scan_id = scan_id
        self.conn.execute("UPDATE workflow_runs SET scan_id=? WHERE id=?", (scan_id, self.run_id))
        self.conn.commit()

    def enter(self, stage: str, agents: list[str]) -> None:
        if self.run_id is None:
            raise GateViolation("Workflow not started.")
        expected = STAGES[self.stage_index + 1] if self.stage_index + 1 < len(STAGES) else None
        if stage != expected:
            self._blocked("workflow", f"tried to enter {stage!r} but the next stage is {expected!r}")
        self._close_stage("done")
        self.stage_index += 1
        cur = self.conn.execute(
            "INSERT INTO workflow_stages(run_id, seq, stage, status, agents, started_at) VALUES (?,?,?, 'running', ?, ?)",
            (self.run_id, self.stage_index + 1, stage, ", ".join(agents), utcnow()))
        self._stage_row = cur.lastrowid
        self.conn.execute("UPDATE workflow_runs SET current_stage=? WHERE id=?", (stage, self.run_id))
        self.conn.commit()

    def stage_summary(self, text: str) -> None:
        self.conn.execute("UPDATE workflow_stages SET summary=? WHERE id=?", (text[:1000], self._stage_row))
        self.conn.commit()

    def _close_stage(self, status: str) -> None:
        if self._stage_row is not None:
            self.conn.execute("UPDATE workflow_stages SET status=?, finished_at=? WHERE id=? AND status='running'",
                              (status, utcnow(), self._stage_row))
            self.conn.commit()

    def finish(self) -> None:
        if self.stage != STAGES[-1]:
            self._blocked("workflow", "tried to finish before the REPORT stage")
        self._close_stage("done")
        pending = self.conn.execute("SELECT COUNT(*) FROM approvals WHERE run_id=? AND status='pending'",
                                    (self.run_id,)).fetchone()[0]
        status = "awaiting_approval" if pending else "completed"
        self.conn.execute("UPDATE workflow_runs SET status=?, finished_at=? WHERE id=?", (status, utcnow(), self.run_id))
        self.conn.commit()
        audit.log(self.conn, "workflow.complete", user=self.actor, target=f"run:{self.run_id}",
                  details={"status": status, "pending_approvals": pending}, ip=self.ip)

    def fail(self, error: str) -> None:
        self._close_stage("failed")
        self.conn.execute("UPDATE workflow_runs SET status='failed', error=?, finished_at=? WHERE id=?",
                          (error[:500], utcnow(), self.run_id))
        self.conn.commit()

    # ---------- messages & activity ----------
    def send(self, sender, to: str, kind: str, payload: dict) -> None:
        if self.stage is None:
            raise GateViolation("No active stage.")
        self.conn.execute(
            "INSERT INTO agent_messages(run_id, stage, from_agent, to_agent, kind, payload, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (self.run_id, self.stage, sender.name, to, kind, json.dumps(payload, default=str)[:20000], utcnow()))
        self.conn.commit()

    def activity(self, agent, status: str, summary: str) -> None:
        """Agent activity log (shown on the AI Agents page)."""
        self.conn.execute(
            "INSERT INTO agent_runs(scan_id, user_id, agent, stage, status, summary, created_at, run_id) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (self.scan_id, self.owner_id, agent.name, self.stage or "-", status, summary[:1000], utcnow(), self.run_id))
        self.conn.commit()

    def require(self, agent, action: str) -> None:
        if action not in agent.permitted_actions:
            self._blocked(agent.name, f"action {action!r} is not in its permitted actions")

    # ---------- the approval gate ----------
    def propose(self, agent, action_type: str, description: str, *, payload: dict | None = None,
                finding_id: int | None = None, website_id: int | None = None) -> int:
        """The ONLY way an agent can ask for anything outside the app to happen."""
        if self.stage != "HUMAN APPROVAL":
            self._blocked(agent.name, f"proposal {action_type!r} outside the HUMAN APPROVAL stage")
        if action_type not in PROPOSAL_TYPES:
            self._blocked(agent.name, f"unknown action type {action_type!r}")
        self.require(agent, f"propose:{action_type}")
        cur = self.conn.execute(
            "INSERT INTO approvals(scan_id, finding_id, website_id, user_id, action_type, description, "
            "requested_by_agent, status, created_at, payload, run_id) VALUES (?,?,?,?,?,?,?, 'pending', ?,?,?)",
            (self.scan_id, finding_id, website_id if website_id is not None else self.website_id, self.owner_id,
             action_type, description[:1000], agent.name, utcnow(), json.dumps(payload or {}), self.run_id))
        self.conn.commit()
        self.proposals.append(cur.lastrowid)
        return cur.lastrowid

    def external_action(self, agent, action: str) -> None:
        """Agents never perform external actions directly. Always blocked; use propose()."""
        self._blocked(agent.name, f"direct external action {action!r} (must be proposed for human approval)")

    def _blocked(self, who: str, reason: str) -> None:
        audit.log(self.conn, "agent.blocked_action", user=self.actor, target=f"run:{self.run_id}",
                  details={"agent": who, "reason": reason}, ip=self.ip)
        raise GateViolation(f"Blocked: {who} - {reason}")
