"""
RepositoryContext — structured metadata about an inspected workspace.

Produced by the Repository Agent and consumed by the Security Agent.
Contains enough information to perform security analysis without including
raw file contents or sensitive data.
"""

from __future__ import annotations

from typing import Dict, List
from pydantic import BaseModel, Field


class RepositoryContext(BaseModel):
    """
    A structured, read-only snapshot of a workspace produced by the Repository Agent.

    Fields are intentionally minimal — only what security analysis needs.
    No file contents are stored here; the Security Agent re-reads files
    it needs from the bounded workspace.
    """

    workspace: str = Field(
        ...,
        description="Absolute path to the bounded workspace root",
    )
    files: List[str] = Field(
        default_factory=list,
        description="Workspace-relative paths of all inspectable source files",
    )
    languages: List[str] = Field(
        default_factory=list,
        description="Programming languages detected in the workspace",
    )
    project_type: str = Field(
        default="unknown",
        description="Best-guess project type (e.g. 'python', 'node', 'mixed', 'unknown')",
    )
    metadata: Dict[str, str] = Field(
        default_factory=dict,
        description="Optional project metadata (e.g. name, version, detected config files)",
    )

    model_config = {"frozen": True}
