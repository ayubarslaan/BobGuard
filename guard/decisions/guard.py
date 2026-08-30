"""
BOB Guard — central governance service.

Pipeline:
  AgentAction → Intent → RiskAssessment → PolicyResult → GovernanceDecision

This is the single entry point for all governance evaluations.
No execution ever passes through here — only decisions.
"""

from __future__ import annotations

from core.models.agent_action import AgentAction
from core.models.decision import GovernanceDecision, GovernanceResult
from core.models.policy import PolicyResult
from guard.intent.classifier import classify_intent
from guard.risk.assessor import assess_risk
from guard.policy.evaluator import evaluate_policy


def _derive_decision(policy: PolicyResult) -> tuple[GovernanceDecision, str]:
    """Map a PolicyResult to a GovernanceDecision with a reason."""
    if not policy.allowed:
        return (
            GovernanceDecision.BLOCK,
            f"Blocked by policy: {policy.reason}",
        )
    if policy.requires_review:
        return (
            GovernanceDecision.REVIEW,
            f"Human review required: {policy.reason}",
        )
    return (
        GovernanceDecision.ALLOW,
        f"Action approved: {policy.reason}",
    )


def evaluate(action: AgentAction) -> GovernanceResult:
    """
    Evaluate a proposed AgentAction through the full BOB Guard pipeline.

    Returns a GovernanceResult containing the decision and all intermediate
    evaluations. This method is deterministic and has no side effects.

    No agent action is executed here. BOB Guard only decides.
    """
    intent = classify_intent(action)
    risk = assess_risk(action, intent)
    policy = evaluate_policy(action, intent, risk)
    decision, reason = _derive_decision(policy)

    return GovernanceResult(
        decision=decision,
        reason=reason,
        intent=intent,
        risk=risk,
        policy=policy,
    )
