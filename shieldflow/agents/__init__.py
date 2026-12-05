"""ShieldFlow's seven agents and the controlled workflow they run in."""
from .base import Agent
from .bus import PROPOSAL_TYPES, STAGES, GateViolation, WorkflowBus
from .roles import (BusinessAutomationAgent, ReportingAgent, SecurityMonitoringAgent, ThreatIntelligenceAgent,
                    VulnerabilityTrackingAgent, WebsiteAnalysisAgent)
from .support import CustomerSupportAgent

AGENT_CLASSES = [SecurityMonitoringAgent, WebsiteAnalysisAgent, ThreatIntelligenceAgent, VulnerabilityTrackingAgent,
                 CustomerSupportAgent, ReportingAgent, BusinessAutomationAgent]


def describe_all() -> list[dict]:
    return [{"name": c.name, "role": c.role, "inputs": list(c.inputs), "outputs": list(c.outputs),
             "permitted_actions": sorted(c.permitted_actions)} for c in AGENT_CLASSES]


__all__ = ["Agent", "AGENT_CLASSES", "BusinessAutomationAgent", "CustomerSupportAgent", "GateViolation",
           "PROPOSAL_TYPES", "ReportingAgent", "STAGES", "SecurityMonitoringAgent", "ThreatIntelligenceAgent",
           "VulnerabilityTrackingAgent", "WebsiteAnalysisAgent", "WorkflowBus", "describe_all"]
