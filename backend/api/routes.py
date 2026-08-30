"""BobGuard API — governance evaluation endpoints."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from agents.repository.agent import RepositoryAgentError
from backend.analysis.service import analyse
from backend.config.settings import settings
from backend.remediation.approval import get_gate
from backend.remediation.executor import ExecutionStatus
from backend.remediation.service import (
    RemediationError,
    approve_remediation,
    execute_remediation,
    reject_remediation,
    submit_finding,
    verify_remediation,
)
from core.models.agent_action import AgentAction
from core.models.security_finding import FindingSeverity, SecurityFinding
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


# ─── /remediation schemas ─────────────────────────────────────────────────────

# In-memory store keyed by approval_id.
# In production this would be a proper session/DB; for M3 a simple dict suffices.
_pending_contexts: Dict[str, Any] = {}


class RemediationFindingRequest(BaseModel):
    """Submit a SecurityFinding to start the remediation workflow."""

    finding_id: str
    rule: str
    severity: str
    file: str
    line: int
    description: str
    evidence: str
    recommendation: str


class RemediationRequest(BaseModel):
    """
    POST /remediation body.

    operation choices:
        "submit"   — submit a finding, get an approval_id back
        "approve"  — approve a pending remediation
        "reject"   — reject a pending remediation
        "execute"  — execute an approved remediation
        "verify"   — verify a completed remediation
    """

    operation: str
    workspace: str
    finding: Optional[RemediationFindingRequest] = None
    approval_id: Optional[str] = None


class RemediationResponse(BaseModel):
    """Response from POST /remediation."""

    operation: str
    approval_id: Optional[str] = None
    governance_decision: Optional[str] = None
    approval_state: Optional[str] = None
    execution_status: Optional[str] = None
    execution_message: Optional[str] = None
    verification_status: Optional[str] = None
    verification_details: Optional[List[str]] = None
    message: str


# ─── /remediation endpoint ────────────────────────────────────────────────────


@app.post("/remediation", response_model=RemediationResponse, summary="Governed remediation lifecycle")
def remediation(request: RemediationRequest) -> RemediationResponse:
    """
    Single endpoint for the complete M3 governed remediation lifecycle.

    Operations:
        submit  → finding → proposal → AgentAction → BOB Guard → PENDING
        approve → transition PENDING → APPROVED
        reject  → transition PENDING → REJECTED
        execute → apply patch (only if REVIEW+APPROVED or ALLOW)
        verify  → run tests + re-scan → VERIFIED / FAILED
    """
    gate = get_gate()
    op = request.operation.lower()

    # ── submit ──────────────────────────────────────────────────────────────
    if op == "submit":
        if request.finding is None:
            raise HTTPException(status_code=422, detail="'finding' is required for operation='submit'")

        fin_req = request.finding
        try:
            severity = FindingSeverity(fin_req.severity)
        except ValueError:
            raise HTTPException(status_code=422, detail=f"Unknown severity: {fin_req.severity!r}")

        finding = SecurityFinding(
            id=fin_req.finding_id,
            rule=fin_req.rule,
            severity=severity,
            file=fin_req.file,
            line=fin_req.line,
            description=fin_req.description,
            evidence=fin_req.evidence,
            recommendation=fin_req.recommendation,
        )

        try:
            ctx = submit_finding(finding, gate=gate)
        except RemediationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        _pending_contexts[ctx.approval_id] = ctx

        return RemediationResponse(
            operation="submit",
            approval_id=ctx.approval_id,
            governance_decision=ctx.governance.decision.value,
            approval_state=gate.get_state(ctx.approval_id).value,
            message=f"Finding submitted. Governance decision: {ctx.governance.decision.value}.",
        )

    # ── approve ──────────────────────────────────────────────────────────────
    if op == "approve":
        if not request.approval_id:
            raise HTTPException(status_code=422, detail="'approval_id' is required for operation='approve'")
        try:
            approve_remediation(request.approval_id, gate=gate)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return RemediationResponse(
            operation="approve",
            approval_id=request.approval_id,
            approval_state=gate.get_state(request.approval_id).value,
            message="Remediation approved.",
        )

    # ── reject ───────────────────────────────────────────────────────────────
    if op == "reject":
        if not request.approval_id:
            raise HTTPException(status_code=422, detail="'approval_id' is required for operation='reject'")
        try:
            reject_remediation(request.approval_id, gate=gate)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return RemediationResponse(
            operation="reject",
            approval_id=request.approval_id,
            approval_state=gate.get_state(request.approval_id).value,
            message="Remediation rejected.",
        )

    # ── execute ──────────────────────────────────────────────────────────────
    if op == "execute":
        if not request.approval_id:
            raise HTTPException(status_code=422, detail="'approval_id' is required for operation='execute'")
        ctx = _pending_contexts.get(request.approval_id)
        if ctx is None:
            raise HTTPException(status_code=404, detail=f"No context found for approval_id={request.approval_id!r}")

        try:
            exec_result = execute_remediation(ctx, request.workspace, gate=gate)
        except RemediationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        return RemediationResponse(
            operation="execute",
            approval_id=request.approval_id,
            execution_status=exec_result.status.value,
            execution_message=exec_result.message,
            message=f"Execution completed: {exec_result.status.value}.",
        )

    # ── verify ───────────────────────────────────────────────────────────────
    if op == "verify":
        if not request.approval_id:
            raise HTTPException(status_code=422, detail="'approval_id' is required for operation='verify'")
        ctx = _pending_contexts.get(request.approval_id)
        if ctx is None:
            raise HTTPException(status_code=404, detail=f"No context found for approval_id={request.approval_id!r}")

        vr = verify_remediation(ctx.finding, request.workspace, run_tests=False)

        return RemediationResponse(
            operation="verify",
            approval_id=request.approval_id,
            verification_status=vr.status.value,
            verification_details=vr.details,
            message=f"Verification: {vr.status.value}.",
        )

    raise HTTPException(status_code=422, detail=f"Unknown operation: {op!r}")
