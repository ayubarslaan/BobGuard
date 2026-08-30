"""
Safe Patch Executor — applies the hardcoded-secret remediation to a single file.

This executor supports ONLY one strategy: replace_hardcoded_secret_with_env_var.

Security constraints enforced before any write:
  1. The target path is resolved and verified to be inside the workspace.
  2. Path traversal is rejected.
  3. Symlink escape is rejected.
  4. Sensitive file patterns are rejected:
       .env / .env.*  |  *.pem  |  *.key  |  credentials*  |  secrets*
  5. No shell commands are executed.
  6. No repository code is executed.
  7. The original secret value is NEVER written to logs, responses, or new files.

Patch logic (deterministic, no LLM):
  The executor locates lines matching the same pattern used by the Security
  Agent (_HARDCODED_SECRET_RE) and rewrites each matched assignment as:

      VARIABLE = os.getenv("VARIABLE")

  plus an `import os` at the top of the file if not already present.

  If no match is found, the execution is rejected (never silently succeeds).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional

from core.models.remediation import RemediationProposal, STRATEGY_ENV_VAR


# ── Sensitive file guards ─────────────────────────────────────────────────────
_SENSITIVE_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx", ".pkcs12",
                                  ".jks", ".crt", ".cer", ".der"})
_SENSITIVE_PREFIXES = frozenset({".env", "credentials", "secrets"})


def _is_sensitive_file(name: str) -> bool:
    lower = name.lower()
    for sfx in _SENSITIVE_SUFFIXES:
        if lower.endswith(sfx):
            return True
    for pfx in _SENSITIVE_PREFIXES:
        if lower.startswith(pfx):
            return True
    return False


# ── Same secret-detection pattern as Security Agent ──────────────────────────
_HARDCODED_SECRET_RE = re.compile(
    r"""(?ix)
    (?P<prefix>(?:^|[^\w]))                # word boundary or start of line
    (?P<variable>
        (?:api_?key|secret(?:_?key)?|password|passwd|pwd|token|auth_?token
        |access_?key|private_?key|client_?secret|db_?pass(?:word)?
        |database_?pass(?:word)?|credentials?)
    )
    (?P<assign>\s*[=:]\s*)                 # assignment or colon
    (?P<quote>['"]) (?P<value>[^\'"]{4,}) (?P=quote)   # quoted value
    """,
    re.MULTILINE,
)


class ExecutionStatus(str, Enum):
    SUCCESS = "SUCCESS"
    REJECTED = "REJECTED"
    ERROR = "ERROR"


@dataclass(frozen=True)
class ExecutionResult:
    status: ExecutionStatus
    message: str
    lines_changed: int = 0


def _resolve_safe_path(workspace: Path, relative_path: str) -> Optional[Path]:
    """
    Resolve the target path and verify it is inside workspace.

    Returns None (reject) on:
      - path traversal
      - symlink escape
      - sensitive file patterns
    """
    try:
        candidate = (workspace / relative_path).resolve()
    except Exception:
        return None

    # Path traversal check
    try:
        candidate.relative_to(workspace.resolve())
    except ValueError:
        return None

    # Symlink escape check
    if candidate.is_symlink():
        try:
            candidate.resolve().relative_to(workspace.resolve())
        except ValueError:
            return None

    # Sensitive file check
    if _is_sensitive_file(candidate.name):
        return None

    return candidate


def _apply_env_var_patch(source: str) -> tuple[str, int]:
    """
    Replace hardcoded secret assignments with os.getenv() calls.

    Returns (patched_source, number_of_replacements).
    The original secret VALUE is never written anywhere.

    For each match:
        API_KEY = "some_secret"    →    API_KEY = os.getenv("API_KEY")

    An `import os` line is added at the top if not already present.
    """
    lines_changed = 0

    def _replacer(m: re.Match) -> str:
        nonlocal lines_changed
        prefix = m.group("prefix")
        var = m.group("variable")
        assign = m.group("assign")
        # Normalise to '= ' for the replacement regardless of original spacing
        lines_changed += 1
        return f"{prefix}{var} = os.getenv(\"{var.upper()}\")"

    patched = _HARDCODED_SECRET_RE.sub(_replacer, source)

    if lines_changed > 0:
        # Ensure `import os` is present
        if not re.search(r"^\s*import\s+os\b", patched, re.MULTILINE):
            patched = "import os\n" + patched

    return patched, lines_changed


def execute(proposal: RemediationProposal, workspace: str) -> ExecutionResult:
    """
    Apply the remediation described in *proposal* within *workspace*.

    Returns an ExecutionResult describing success or the reason for rejection.
    This function never logs, returns, or writes the original secret value.
    """
    # Only the one supported strategy may be executed.
    if proposal.strategy != STRATEGY_ENV_VAR:
        return ExecutionResult(
            status=ExecutionStatus.REJECTED,
            message=f"Unsupported strategy: {proposal.strategy!r}. Only "
                    f"{STRATEGY_ENV_VAR!r} is supported.",
        )

    workspace_path = Path(workspace).resolve()

    safe_path = _resolve_safe_path(workspace_path, proposal.target_file)
    if safe_path is None:
        return ExecutionResult(
            status=ExecutionStatus.REJECTED,
            message=(
                f"Target file rejected: '{proposal.target_file}' is outside the "
                "workspace, is a sensitive file, or involves path traversal."
            ),
        )

    if not safe_path.is_file():
        return ExecutionResult(
            status=ExecutionStatus.REJECTED,
            message=f"Target file does not exist: '{proposal.target_file}'",
        )

    try:
        source = safe_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return ExecutionResult(
            status=ExecutionStatus.ERROR,
            message=f"Could not read target file: {exc}",
        )

    patched, lines_changed = _apply_env_var_patch(source)

    if lines_changed == 0:
        return ExecutionResult(
            status=ExecutionStatus.REJECTED,
            message=(
                "No hardcoded secret pattern found in the target file. "
                "Execution rejected — the expected pattern was not present."
            ),
        )

    try:
        safe_path.write_text(patched, encoding="utf-8")
    except OSError as exc:
        return ExecutionResult(
            status=ExecutionStatus.ERROR,
            message=f"Could not write patched file: {exc}",
        )

    return ExecutionResult(
        status=ExecutionStatus.SUCCESS,
        message=f"Patched {lines_changed} hardcoded secret(s) in '{proposal.target_file}'.",
        lines_changed=lines_changed,
    )
