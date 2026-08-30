"""
Proposal-to-Action converter for the Remediation Agent.

Converts a RemediationProposal into an AgentAction that can be submitted
to BOB Guard for governance evaluation.

The action for a supported remediation is "apply_patch" — which is in the
ALWAYS_REVIEW_ACTIONS list, ensuring the governance decision is REVIEW.

For unsupported strategies, no AgentAction should be submitted.  The caller
must check the strategy before calling this function.
"""

from __future__ import annotations

from core.models.agent_action import AgentAction
from core.models.remediation import RemediationProposal, STRATEGY_UNSUPPORTED


class UnsupportedStrategyError(Exception):
    """Raised when a proposal with strategy=STRATEGY_UNSUPPORTED is converted."""


def proposal_to_action(proposal: RemediationProposal) -> AgentAction:
    """
    Convert a RemediationProposal into a proposed AgentAction.

    The action "apply_patch" is used, which BOB Guard classifies as:
        Intent  = MODIFY
        Risk    = MEDIUM
        Decision = REVIEW

    Raises UnsupportedStrategyError if the proposal's strategy is UNSUPPORTED.
    """
    if proposal.strategy == STRATEGY_UNSUPPORTED:
        raise UnsupportedStrategyError(
            f"Cannot create AgentAction for unsupported strategy "
            f"(finding_id={proposal.finding_id!r})"
        )

    return AgentAction(
        agent="remediation-agent",
        action="apply_patch",
        target=proposal.target_file,
        reason=proposal.description,
        metadata={
            "finding_id": proposal.finding_id,
            "strategy": proposal.strategy,
        },
    )
