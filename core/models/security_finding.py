"""
SecurityFinding — a single security issue detected by the Security Agent.

Evidence must NEVER contain actual credential or secret values.
Redaction is applied before a finding is created.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class FindingSeverity(str, Enum):
    """Severity classification for a security finding."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SecurityFinding(BaseModel):
    """
    A single security finding produced by the Security Agent.

    The 'evidence' field must contain only redacted, non-sensitive content.
    Never store actual secret values, credentials, or tokens.
    """

    id: str = Field(
        ...,
        description="Unique identifier for this finding (e.g. 'SF-001')",
    )
    rule: str = Field(
        ...,
        description="The rule or check that produced this finding (e.g. 'hardcoded_secret')",
    )
    severity: FindingSeverity = Field(
        ...,
        description="Severity level of this finding",
    )
    file: str = Field(
        ...,
        description="Workspace-relative path of the file containing the finding",
    )
    line: int = Field(
        ...,
        ge=1,
        description="Line number (1-based) where the issue was detected",
    )
    description: str = Field(
        ...,
        description="Human-readable description of the security issue",
    )
    evidence: str = Field(
        ...,
        description="Redacted code snippet showing the issue context — NO actual secret values",
    )
    recommendation: str = Field(
        ...,
        description="Suggested remediation for this finding",
    )

    model_config = {"frozen": True}
