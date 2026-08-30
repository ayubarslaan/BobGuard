"""
Remediation Service — orchestrates the complete M3 governed remediation workflow.

Workflow:
    SecurityFinding
        ↓ RemediationAgent.propose()
    RemediationProposal
        ↓ proposal_to_action()
    AgentAction
        ↓ guard.evaluate()
    GovernanceResult   (expected: REVIEW)
        ↓ ApprovalGate.register()
    PENDING
        ↓  [human approves via approve_remediation()]
    APPROVED
        ↓ PatchExecutor.execute()
    ExecutionResult (SUCCESS)
        ↓ verify()
    VerificationResult

Governance rules (enforced here):
    BLOCK              → cannot execute, period.
    REVIEW + PENDING   → cannot execute.
    REVIEW + REJECTED  → cannot execute.
    REVIEW + APPROVED  → may execute.
    ALLOW              → may execute (no approval required).

Orchestration lives here; HTTP routes are thin wrappers.
"""

from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from agents.remediation.agent import propose
from agents.remediation.converter import proposal_to_action, UnsupportedStrategyError
from agents.repository.agent import inspect as repo_inspect
from agents.security.agent import scan as security_scan
from backend.remediation.approval import ApprovalGate, ApprovalState, get_gate
from backend.remediation.executor import execute, ExecutionResult, ExecutionStatus
from core.models.agent_action import AgentAction
from core.models.decision import GovernanceDecision, GovernanceResult
from core.models.remediation import RemediationProposal, STRATEGY_UNSUPPORTED
from core.models.security_finding import SecurityFinding
from core.models.verification import VerificationResult
from guard.decisions.guard import evaluate as guard_evaluate


class RemediationError(Exception):
    """Raised for unrecoverable remediation conditions."""


@dataclass(frozen=True)
class RemediationContext:
    """
    Everything the service knows about one pending remediation.

    Immutable snapshot created when a finding is submitted.
    The approval_id is the key used in the ApprovalGate.
    """

    finding: SecurityFinding
    proposal: RemediationProposal
    action: AgentAction
    governance: GovernanceResult
    approval_id: str   # == proposal.finding_id  (stable, human-readable key)


def _make_approval_id(proposal: RemediationProposal) -> str:
    """Derive a stable approval key from the proposal."""
    return proposal.finding_id


def submit_finding(
    finding: SecurityFinding,
    gate: Optional[ApprovalGate] = None,
) -> RemediationContext:
    """
    Step 1 — Submit a SecurityFinding into the remediation workflow.

    Produces a proposal, converts it to an AgentAction, runs it through
    BOB Guard, and registers the proposal in the approval gate (PENDING).

    Raises RemediationError if the strategy is unsupported.
    """
    if gate is None:
        gate = get_gate()

    proposal = propose(finding)

    if proposal.strategy == STRATEGY_UNSUPPORTED:
        raise RemediationError(
            f"No automated remediation available for rule '{finding.rule}'."
        )

    action = proposal_to_action(proposal)
    governance = guard_evaluate(action)

    approval_id = _make_approval_id(proposal)
    gate.register(approval_id)

    return RemediationContext(
        finding=finding,
        proposal=proposal,
        action=action,
        governance=governance,
        approval_id=approval_id,
    )


def approve_remediation(approval_id: str, gate: Optional[ApprovalGate] = None) -> None:
    """Approve a pending remediation by approval_id."""
    if gate is None:
        gate = get_gate()
    gate.approve(approval_id)


def reject_remediation(approval_id: str, gate: Optional[ApprovalGate] = None) -> None:
    """Reject a pending remediation by approval_id."""
    if gate is None:
        gate = get_gate()
    gate.reject(approval_id)


def _can_execute(
    governance: GovernanceResult,
    approval_id: str,
    gate: ApprovalGate,
) -> tuple[bool, str]:
    """
    Evaluate whether execution may proceed.

    Returns (allowed: bool, reason: str).
    """
    decision = governance.decision

    if decision == GovernanceDecision.BLOCK:
        return False, "Execution blocked: governance decision is BLOCK."

    if decision == GovernanceDecision.ALLOW:
        return True, "Execution allowed: governance decision is ALLOW."

    # REVIEW — requires explicit approval
    state = gate.get_state(approval_id)
    if state == ApprovalState.APPROVED:
        return True, "Execution allowed: REVIEW + APPROVED."
    if state == ApprovalState.REJECTED:
        return False, "Execution blocked: REVIEW + REJECTED."
    # PENDING or unknown
    return False, f"Execution blocked: REVIEW requires approval (state={state})."


def execute_remediation(
    ctx: RemediationContext,
    workspace: str,
    gate: Optional[ApprovalGate] = None,
) -> ExecutionResult:
    """
    Step 3 — Execute the remediation if governance and approval permit it.

    Returns the ExecutionResult from the patch executor.
    Raises RemediationError if governance or approval prevents execution.
    """
    if gate is None:
        gate = get_gate()

    allowed, reason = _can_execute(ctx.governance, ctx.approval_id, gate)
    if not allowed:
        raise RemediationError(reason)

    return execute(ctx.proposal, workspace)


def verify_remediation(
    original_finding: SecurityFinding,
    workspace: str,
    run_tests: bool = True,
) -> VerificationResult:
    """
    Step 4 — Run tests and re-scan to confirm the remediation is complete.

    tests_passed:   True if the test suite exits 0.
    rescan_passed:  True if the original finding (by rule + file) no
                    longer appears in the re-scan of the workspace.
    """
    details: List[str] = []

    # ── Run tests ────────────────────────────────────────────────────────────
    tests_passed = False
    if run_tests:
        try:
            result = subprocess.run(
                [sys.executable, "-m", "pytest", "--tb=short", "-q"],
                capture_output=True,
                text=True,
                timeout=120,
            )
            tests_passed = result.returncode == 0
            if not tests_passed:
                summary = result.stdout.strip().splitlines()[-3:] if result.stdout else []
                details.append("Tests failed: " + "; ".join(summary))
            else:
                details.append("Tests passed.")
        except subprocess.TimeoutExpired:
            details.append("Tests timed out.")
        except Exception as exc:
            details.append(f"Test runner error: {exc}")
    else:
        tests_passed = True
        details.append("Test execution skipped (run_tests=False).")

    # ── Re-scan workspace ────────────────────────────────────────────────────
    rescan_passed = False
    try:
        ctx = repo_inspect(workspace)
        new_findings = security_scan(ctx)
        # The finding disappears if no finding with same rule+file is present.
        still_present = any(
            f.rule == original_finding.rule and f.file == original_finding.file
            for f in new_findings
        )
        rescan_passed = not still_present
        if rescan_passed:
            details.append(
                f"Re-scan: finding '{original_finding.rule}' in "
                f"'{original_finding.file}' no longer detected."
            )
        else:
            details.append(
                f"Re-scan: finding '{original_finding.rule}' in "
                f"'{original_finding.file}' still present."
            )
    except Exception as exc:
        details.append(f"Re-scan error: {exc}")

    return VerificationResult.build(
        tests_passed=tests_passed,
        rescan_passed=rescan_passed,
        details=details,
    )
