"""
AgentAction — a proposal from an AI agent.

This model represents an action an agent *wants* to perform.
It is NOT an execution order. The governance layer decides what happens next.
"""

from __future__ import annotations

from typing import Any, Dict, Optional
from pydantic import BaseModel, Field


class AgentAction(BaseModel):
    """A proposed action submitted by an AI agent for governance evaluation."""

    agent: str = Field(..., description="Identifier of the agent proposing the action")
    action: str = Field(..., description="The action being proposed (e.g. read_file, delete_repository)")
    target: str = Field(..., description="The resource or entity the action targets")
    reason: str = Field(..., description="The agent's stated reason for the action")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Optional additional context")

    model_config = {"frozen": True}
