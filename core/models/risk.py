"""RiskAssessment — the assessed risk of a proposed action."""

from __future__ import annotations

from enum import Enum
from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RiskAssessment(BaseModel):
    """Risk evaluation for a proposed action."""

    level: RiskLevel = Field(..., description="Risk classification level")
    score: float = Field(..., ge=0.0, le=1.0, description="Numeric risk score between 0.0 (no risk) and 1.0 (maximum risk)")
    reason: str = Field(..., description="Explanation of why this risk level was assigned")

    model_config = {"frozen": True}
