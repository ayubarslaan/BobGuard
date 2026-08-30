"""
Finding-to-Action converter.

Converts a SecurityFinding into an AgentAction that can be submitted to
BOB Guard for governance evaluation.

The Security Agent does NOT decide whether the action is allowed.
It only produces:
  SecurityFinding → proposed AgentAction → BOB Guard

The proposed action for all findings is 'modify_source' (a REVIEW-level
action in the governance pipeline), because remediation requires changing
source or configuration files.

This module is intentionally thin — it bridges two models without
duplicating any governance logic.
"""

from __future__ import annotations

from core.models.agent_action import AgentAction
from core.models.security_finding import SecurityFinding


def finding_to_action(finding: SecurityFinding) -> AgentAction:
    """
    Convert a SecurityFinding into a proposed AgentAction.

    The produced action is always 'modify_source' — reflecting that
    the remediation of a security finding requires modifying source or
    configuration.

    BOB Guard will then evaluate:
      Intent  = MODIFY
      Risk    = MEDIUM (at minimum)
      Decision = REVIEW

    No secrets, credentials, or sensitive evidence values are stored
    in the returned AgentAction.
    """
    return AgentAction(
        agent="security-agent",
        action="modify_source",
        target=finding.file,
        reason=(
            f"Security finding [{finding.id}] rule='{finding.rule}' "
            f"severity={finding.severity.value}: {finding.description}"
        ),
        metadata={
            "finding_id": finding.id,
            "rule": finding.rule,
            "severity": finding.severity.value,
            "line": str(finding.line),
        },
    )
