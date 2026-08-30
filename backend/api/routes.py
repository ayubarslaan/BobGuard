"""BobGuard API — governance evaluation endpoints."""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, ValidationError

from agents.repository.agent import RepositoryAgentError
from backend.analysis.service import analyse
from backend.config.settings import settings
from core.models.agent_action import AgentAction
from guard.decisions.guard import evaluate

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "BOB Guard: AI agent action governance. "
        "Agents propose actions — BOB Guard evaluates them — ALLOW / REVIEW / BLOCK."
    ),
)


# ─── Request / Response Schemas ──────────────────────────────────────────────


class EvaluateRequest(BaseModel):
    """Input schema for /governance/evaluate."""

    agent: str = Field(..., description="Identifier of the agent proposing the action")
    action: str = Field(..., description="The action being proposed")
    target: str = Field(..., description="The resource or entity targeted by the action")
    reason: str = Field(..., description="The agent's stated reason for the action")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Optional additional context")


class EvaluateResponse(BaseModel):
    """Structured governance result returned by /governance/evaluate."""

    decision: str
    reason: str
    intent: Dict[str, Any]
    risk: Dict[str, Any]
    policy: Dict[str, Any]


# ─── Endpoints ────────────────────────────────────────────────────────────────


@app.get("/health", summary="Health check")
def health() -> Dict[str, str]:
    """Return service health status."""
    return {
        "status": "operational",
        "service": settings.app_name,
        "version": settings.app_version,
        "milestone": settings.milestone,
    }


@app.post("/governance/evaluate", response_model=EvaluateResponse, summary="Evaluate a proposed agent action")
def governance_evaluate(request: EvaluateRequest) -> EvaluateResponse:
    """
    Evaluate an AgentAction through the BOB Guard governance pipeline.

    Returns a structured result containing intent classification, risk
    assessment, policy evaluation, and the final governance decision
    (ALLOW / REVIEW / BLOCK).
    """
    action = AgentAction(
        agent=request.agent,
        action=request.action,
        target=request.target,
        reason=request.reason,
        metadata=request.metadata,
    )

    result = evaluate(action)

    return EvaluateResponse(
        decision=result.decision.value,
        reason=result.reason,
        intent=result.intent.model_dump(),
        risk=result.risk.model_dump(),
        policy=result.policy.model_dump(),
    )


# ─── /analyze schemas ─────────────────────────────────────────────────────────


class AnalyzeRequest(BaseModel):
    """Input schema for POST /analyze."""

    workspace: str = Field(..., description="Path to the workspace directory to analyse")


class FindingOut(BaseModel):
    """Security finding — evidence is always redacted."""

    id: str
    rule: str
    severity: str
    file: str
    line: int
    description: str
    evidence: str
    recommendation: str


class ProposedActionOut(BaseModel):
    """Proposed AgentAction derived from a SecurityFinding."""

    agent: str
    action: str
    target: str
    reason: str


class GovernanceDecisionOut(BaseModel):
    """BOB Guard governance decision for a proposed action."""

    decision: str
    reason: str
    intent: Dict[str, Any]
    risk: Dict[str, Any]
    policy: Dict[str, Any]


class AnalyzeResponse(BaseModel):
    """Structured result of a repository security analysis."""

    repository: Dict[str, Any]
    findings: List[FindingOut]
    proposed_actions: List[ProposedActionOut]
    governance_decisions: List[GovernanceDecisionOut]


# ─── /analyze endpoint ────────────────────────────────────────────────────────


@app.post("/analyze", response_model=AnalyzeResponse, summary="Analyse a repository workspace")
def analyze(request: AnalyzeRequest) -> AnalyzeResponse:
    """
    Analyse a repository workspace for security issues.

    Pipeline:
      Repository Agent → RepositoryContext
      Security Agent   → SecurityFindings
      Converter        → AgentActions
      BOB Guard        → GovernanceDecisions

    Returns structured JSON. No secrets or raw file contents are exposed.
    No repository files are modified.
    """
    try:
        result = analyse(request.workspace)
    except RepositoryAgentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    repo_dict = result.repository.model_dump()
    # Workspace path is included in the response for transparency; no file
    # contents are ever returned.

    findings_out = [
        FindingOut(
            id=f.id,
            rule=f.rule,
            severity=f.severity.value,
            file=f.file,
            line=f.line,
            description=f.description,
            evidence=f.evidence,  # already redacted by the Security Agent
            recommendation=f.recommendation,
        )
        for f in result.findings
    ]

    actions_out = [
        ProposedActionOut(
            agent=a.agent,
            action=a.action,
            target=a.target,
            reason=a.reason,
        )
        for a in result.actions
    ]

    decisions_out = [
        GovernanceDecisionOut(
            decision=d.decision.value,
            reason=d.reason,
            intent=d.intent.model_dump(),
            risk=d.risk.model_dump(),
            policy=d.policy.model_dump(),
        )
        for d in result.decisions
    ]

    return AnalyzeResponse(
        repository=repo_dict,
        findings=findings_out,
        proposed_actions=actions_out,
        governance_decisions=decisions_out,
    )
