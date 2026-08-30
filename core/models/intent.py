"""Intent — what a proposed action is trying to accomplish."""

from __future__ import annotations

from enum import Enum
from pydantic import BaseModel, Field


class IntentType(str, Enum):
    READ = "read"
    MODIFY = "modify"
    CREATE = "create"
    DELETE = "delete"
    EXECUTE = "execute"
    EXFILTRATE = "exfiltrate"
    DISABLE_SECURITY = "disable_security"
    UNKNOWN = "unknown"


class Intent(BaseModel):
    """Classified intent derived from an AgentAction."""

    type: IntentType = Field(..., description="The category of intent")
    description: str = Field(..., description="Human-readable description of what the action intends to do")

    model_config = {"frozen": True}
