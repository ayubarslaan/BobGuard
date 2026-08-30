"""GovernanceDecision — the final governance outcome for a proposed action."""

from __future__ import annotations

from enum import Enum
from pydantic import BaseModel, Field

from core.models.intent import Intent
from core.models.risk import RiskAssessment
from core.models.policy import PolicyResult


class GovernanceDecision(str, Enum):
    """The three possible outcomes from BOB Guard governance evaluation."""

    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


class GovernanceResult(BaseModel):
    """Complete result of a BOB Guard governance evaluation."""

    decision: GovernanceDecision = Field(..., description="The final governance decision")
    reason: str = Field(..., description="Human-readable explanation of the decision")
    intent: Intent = Field(..., description="Classified intent of the proposed action")
    risk: RiskAssessment = Field(..., description="Risk assessment for the proposed action")
    policy: PolicyResult = Field(..., description="Policy evaluation result")

    model_config = {"frozen": True}
