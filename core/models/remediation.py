"""
RemediationProposal — a typed proposal to remediate a specific SecurityFinding.

Security guarantees:
  - No secret values are stored or exposed.
  - The proposal only references the finding by ID and file path.
  - The strategy field is a human-readable string, not executable code.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


# Strategy constants — the only supported strategies in M3.
STRATEGY_ENV_VAR = "replace_hardcoded_secret_with_env_var"
STRATEGY_UNSUPPORTED = "unsupported"


class RemediationProposal(BaseModel):
    """
    A typed proposal to remediate a single SecurityFinding.

    This is NOT an execution order.  It must pass through the governance
    pipeline (AgentAction → BOB Guard) before any execution is permitted.

    Fields:
        finding_id   — the ID of the SecurityFinding being remediated
        target_file  — workspace-relative path of the file to be changed
        strategy     — the remediation strategy (see STRATEGY_* constants)
        description  — human-readable explanation of what will be changed

    What is deliberately NOT here:
        - No actual secret value
        - No patch content
        - No file content
    """

    finding_id: str = Field(
        ..., description="ID of the SecurityFinding this proposal addresses"
    )
    target_file: str = Field(
        ..., description="Workspace-relative path of the file to be modified"
    )
    strategy: str = Field(
        ..., description="Remediation strategy identifier"
    )
    description: str = Field(
        ..., description="Human-readable description of the proposed change"
    )

    model_config = {"frozen": True}
