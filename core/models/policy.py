"""PolicyResult — the outcome of evaluating an action against governance policy."""

from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field


class PolicyResult(BaseModel):
    """Result of policy evaluation for a proposed action."""

    allowed: bool = Field(..., description="Whether the policy permits this action")
    requires_review: bool = Field(default=False, description="Whether the action requires human review before proceeding")
    reason: str = Field(..., description="Explanation of the policy decision")
    matched_rule: Optional[str] = Field(default=None, description="The specific policy rule that was matched")

    model_config = {"frozen": True}
