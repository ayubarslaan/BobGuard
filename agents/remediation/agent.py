"""
Remediation Agent — produces a RemediationProposal for a given SecurityFinding.

Rules:
  - Only rule == "hardcoded_secret" is supported.
  - For every other rule, the strategy is STRATEGY_UNSUPPORTED.
  - This agent NEVER modifies files.
  - No LLM. No arbitrary code generation. Purely deterministic.

The produced proposal must pass through the governance pipeline before
any patch can be executed.
"""

from __future__ import annotations

from core.models.remediation import (
    RemediationProposal,
    STRATEGY_ENV_VAR,
    STRATEGY_UNSUPPORTED,
)
from core.models.security_finding import SecurityFinding


def propose(finding: SecurityFinding) -> RemediationProposal:
    """
    Produce a RemediationProposal for a SecurityFinding.

    For rule == "hardcoded_secret":
        strategy  = STRATEGY_ENV_VAR
        description = human-readable explanation

    For all other rules:
        strategy  = STRATEGY_UNSUPPORTED
        description = explanation that the rule is not yet supported

    This function is read-only and has no side effects.
    No secret values are accessed, stored, or included in the proposal.
    """
    if finding.rule == "hardcoded_secret":
        return RemediationProposal(
            finding_id=finding.id,
            target_file=finding.file,
            strategy=STRATEGY_ENV_VAR,
            description=(
                f"Replace hardcoded secret in '{finding.file}' (line {finding.line}) "
                "with an environment-variable reference using os.getenv()."
            ),
        )

    return RemediationProposal(
        finding_id=finding.id,
        target_file=finding.file,
        strategy=STRATEGY_UNSUPPORTED,
        description=(
            f"Automated remediation is not supported for rule '{finding.rule}'. "
            "Manual remediation is required."
        ),
    )
