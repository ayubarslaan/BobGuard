"""
Analysis Service — orchestrates the full Milestone 2 pipeline.

Pipeline:
  Repository Agent → RepositoryContext
  Security Agent   → SecurityFindings
  Converter        → AgentActions
  BOB Guard        → GovernanceResults

This service is the single entry point for the analysis workflow.
It lives separately from HTTP handlers — no business logic in routes.

The service is strictly read-only. It does not modify any files.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Tuple

from agents.repository.agent import RepositoryAgentError, inspect as inspect_repository
from agents.security.agent import scan as security_scan
from agents.security.converter import finding_to_action
from core.models.agent_action import AgentAction
from core.models.decision import GovernanceResult
from core.models.repository import RepositoryContext
from core.models.security_finding import SecurityFinding
from guard.decisions.guard import evaluate as guard_evaluate


@dataclass(frozen=True)
class AnalysisResult:
    """
    Complete result of one analysis run.

    Contains the full pipeline output:
      repository   — workspace metadata from the Repository Agent
      findings     — security findings from the Security Agent
      actions      — proposed AgentActions derived from findings
      decisions    — BOB Guard governance decisions for each action
    """

    repository: RepositoryContext
    findings: List[SecurityFinding]
    actions: List[AgentAction]
    decisions: List[GovernanceResult]


def analyse(workspace: str) -> AnalysisResult:
    """
    Run the full analysis pipeline on a workspace.

    Raises RepositoryAgentError if the workspace is invalid.

    Steps:
      1. Repository Agent inspects the workspace → RepositoryContext
      2. Security Agent scans the context → [SecurityFinding]
      3. Each finding is converted to an AgentAction
      4. BOB Guard evaluates each AgentAction → GovernanceResult

    Returns an AnalysisResult with all outputs. No files are modified.
    """
    # Step 1 — Repository inspection
    repository = inspect_repository(workspace)

    # Step 2 — Security scan
    findings = security_scan(repository)

    # Step 3 — Convert findings to proposed actions
    actions = [finding_to_action(f) for f in findings]

    # Step 4 — Governance evaluation
    decisions = [guard_evaluate(a) for a in actions]

    return AnalysisResult(
        repository=repository,
        findings=findings,
        actions=actions,
        decisions=decisions,
    )
