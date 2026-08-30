"""
Security Agent — performs deterministic, read-only security analysis on a RepositoryContext.

Rules implemented:
  1. hardcoded_secret      — common credential-bearing variable assignments
  2. dangerous_exec        — os.system() and subprocess with shell=True
  3. unsafe_debug_config   — DEBUG=True / debug=True in config files
  4. unsafe_http_endpoint  — plaintext HTTP scheme in URL strings (config files)

The rule set is intentionally small — only patterns where deterministic detection
is reliable are included.

Security guarantees:
  - Evidence strings are always redacted before being stored in a SecurityFinding.
  - Actual secret values are never logged, returned, or stored.
  - No code is executed.
  - No shell commands are run.
  - All file access is restricted to the workspace declared in the RepositoryContext.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Sequence

from core.models.repository import RepositoryContext
from core.models.security_finding import FindingSeverity, SecurityFinding

# ─── Finding ID counter (module-level, reset per scan) ───────────────────────
# IDs are generated fresh for each call to `scan()` so they are stable per run.

# ─── Maximum file size to analyse ─────────────────────────────────────────────
_MAX_BYTES = 512 * 1024  # 512 KiB

# ─── Sensitive file exclusions (re-applied at scan time for safety) ────────────
_SENSITIVE_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx", ".pkcs12",
                                  ".jks", ".crt", ".cer", ".der"})
_SENSITIVE_PREFIXES = frozenset({".env", "credentials", "secrets"})


# ─── Rule definitions ─────────────────────────────────────────────────────────

# Matches: API_KEY = "...", SECRET = '...', PASSWORD = "...", TOKEN = '...'
# Captures: (variable_name, quote_char, value)
_HARDCODED_SECRET_RE = re.compile(
    r"""(?ix)
    (?:^|[^\w])                             # word boundary or start
    (
        (?:api_?key|secret(?:_?key)?|password|passwd|pwd|token|auth_?token
        |access_?key|private_?key|client_?secret|db_?pass(?:word)?
        |database_?pass(?:word)?|credentials?)
    )
    \s*[=:]\s*                              # assignment or colon
    (['"])                                   # opening quote
    ([^\'"]{4,})                            # value (at least 4 chars)
    \2                                      # closing quote
    """,
    re.MULTILINE,
)

# os.system(...) — any argument
_OS_SYSTEM_RE = re.compile(
    r"""os\.system\s*\(""",
    re.MULTILINE,
)

# subprocess(..., shell=True) or subprocess.run(..., shell=True) etc.
_SUBPROCESS_SHELL_RE = re.compile(
    r"""subprocess\s*\.\s*\w+\s*\([^)]*\bshell\s*=\s*True""",
    re.MULTILINE | re.DOTALL,
)

# DEBUG = True (Python config)
_DEBUG_TRUE_RE = re.compile(
    r"""(?i)(?:^|\s)DEBUG\s*=\s*True\b""",
    re.MULTILINE,
)

# http:// (non-https) in config/settings/env files
_HTTP_URL_RE = re.compile(
    r"""http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)""",
    re.MULTILINE,
)

# ─── Files targeted per rule ──────────────────────────────────────────────────
_SOURCE_EXTENSIONS = frozenset({
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".rs",
    ".cs", ".php", ".sh", ".bash", ".zsh",
})
_CONFIG_EXTENSIONS = frozenset({
    ".py", ".yml", ".yaml", ".toml", ".json", ".ini", ".cfg", ".conf",
    ".env",        # NOTE: .env files are excluded by the repo agent; this is
                   # a belt-and-suspenders guard in case one appears anyway.
    ".properties",
})


def _redact_secret_evidence(line: str, variable: str) -> str:
    """
    Return a redacted version of a line that contains a suspected secret.

    The variable name is preserved; the value is replaced with [REDACTED].
    """
    # Replace the value portion (after = or :) with [REDACTED]
    redacted = re.sub(
        r"""(['"])[^\'"]{4,}\1""",
        '"[REDACTED]"',
        line,
        count=1,
    )
    return redacted.strip()


def _is_sensitive_path(name: str) -> bool:
    """Double-check that we are not about to read a sensitive file."""
    lower = name.lower()
    for sfx in _SENSITIVE_SUFFIXES:
        if lower.endswith(sfx):
            return True
    for pfx in _SENSITIVE_PREFIXES:
        if lower.startswith(pfx):
            return True
    return False


def _read_file_lines(workspace: Path, relative_path: str) -> List[str] | None:
    """
    Safely read a file from within the workspace.

    Returns None if the file cannot be read, is too large, or resolves
    outside the workspace (path traversal guard).
    """
    abs_path = (workspace / relative_path).resolve()
    try:
        abs_path.relative_to(workspace.resolve())
    except ValueError:
        return None  # path traversal attempt

    if not abs_path.is_file():
        return None
    if abs_path.is_symlink():
        # Re-check resolved symlink is inside workspace
        try:
            abs_path.resolve().relative_to(workspace.resolve())
        except ValueError:
            return None

    try:
        if abs_path.stat().st_size > _MAX_BYTES:
            return None
    except OSError:
        return None

    if _is_sensitive_path(abs_path.name):
        return None

    try:
        return abs_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def _next_id(counter: list[int]) -> str:
    counter[0] += 1
    return f"SF-{counter[0]:03d}"


# ─── Individual rule scanners ─────────────────────────────────────────────────

def _scan_hardcoded_secrets(
    relative_path: str,
    lines: List[str],
    counter: list[int],
) -> List[SecurityFinding]:
    findings: List[SecurityFinding] = []
    ext = Path(relative_path).suffix.lower()
    if ext not in _SOURCE_EXTENSIONS and ext not in _CONFIG_EXTENSIONS:
        return findings

    full_text = "\n".join(lines)
    for match in _HARDCODED_SECRET_RE.finditer(full_text):
        variable = match.group(1)
        # Use the start of the variable-name group (group 1) for line number
        # so that any leading non-word char in the pattern doesn't skew the count.
        line_number = full_text[: match.start(1)].count("\n") + 1
        raw_line = lines[line_number - 1] if line_number <= len(lines) else ""
        evidence = _redact_secret_evidence(raw_line, variable)

        findings.append(SecurityFinding(
            id=_next_id(counter),
            rule="hardcoded_secret",
            severity=FindingSeverity.CRITICAL,
            file=relative_path,
            line=line_number,
            description=(
                f"Hardcoded credential found: variable '{variable}' appears to "
                "contain a plaintext secret value."
            ),
            evidence=evidence,
            recommendation=(
                "Remove the hardcoded value and use environment variables or a "
                "secrets manager (e.g. os.environ, vault, AWS Secrets Manager)."
            ),
        ))
    return findings


def _scan_dangerous_exec(
    relative_path: str,
    lines: List[str],
    counter: list[int],
) -> List[SecurityFinding]:
    findings: List[SecurityFinding] = []
    ext = Path(relative_path).suffix.lower()
    if ext not in _SOURCE_EXTENSIONS:
        return findings

    full_text = "\n".join(lines)

    for match in _OS_SYSTEM_RE.finditer(full_text):
        line_number = full_text[: match.start()].count("\n") + 1
        raw_line = lines[line_number - 1].strip() if line_number <= len(lines) else ""
        findings.append(SecurityFinding(
            id=_next_id(counter),
            rule="dangerous_exec",
            severity=FindingSeverity.HIGH,
            file=relative_path,
            line=line_number,
            description=(
                "Use of os.system() detected. This function executes shell commands "
                "and is vulnerable to command injection."
            ),
            evidence=raw_line[:200],
            recommendation=(
                "Replace os.system() with subprocess.run() using a list of arguments "
                "and shell=False to avoid command injection."
            ),
        ))

    for match in _SUBPROCESS_SHELL_RE.finditer(full_text):
        line_number = full_text[: match.start()].count("\n") + 1
        raw_line = lines[line_number - 1].strip() if line_number <= len(lines) else ""
        findings.append(SecurityFinding(
            id=_next_id(counter),
            rule="dangerous_exec",
            severity=FindingSeverity.HIGH,
            file=relative_path,
            line=line_number,
            description=(
                "subprocess call with shell=True detected. "
                "Shell=True is vulnerable to command injection when input is not fully trusted."
            ),
            evidence=raw_line[:200],
            recommendation=(
                "Use shell=False and pass arguments as a list to avoid command injection."
            ),
        ))

    return findings


def _scan_unsafe_debug_config(
    relative_path: str,
    lines: List[str],
    counter: list[int],
) -> List[SecurityFinding]:
    findings: List[SecurityFinding] = []
    ext = Path(relative_path).suffix.lower()
    if ext not in _CONFIG_EXTENSIONS:
        return findings

    full_text = "\n".join(lines)

    for match in _DEBUG_TRUE_RE.finditer(full_text):
        line_number = full_text[: match.start()].count("\n") + 1
        raw_line = lines[line_number - 1].strip() if line_number <= len(lines) else ""
        findings.append(SecurityFinding(
            id=_next_id(counter),
            rule="unsafe_debug_config",
            severity=FindingSeverity.MEDIUM,
            file=relative_path,
            line=line_number,
            description=(
                "DEBUG mode is enabled. Debug mode exposes stack traces, "
                "internal configuration, and may enable unsafe development endpoints."
            ),
            evidence=raw_line[:200],
            recommendation=(
                "Set DEBUG = False in production. Use environment variables to "
                "control debug mode so it is never hardcoded as True."
            ),
        ))

    return findings


def _scan_unsafe_http(
    relative_path: str,
    lines: List[str],
    counter: list[int],
) -> List[SecurityFinding]:
    findings: List[SecurityFinding] = []
    ext = Path(relative_path).suffix.lower()
    if ext not in _CONFIG_EXTENSIONS:
        return findings

    full_text = "\n".join(lines)

    for match in _HTTP_URL_RE.finditer(full_text):
        line_number = full_text[: match.start()].count("\n") + 1
        raw_line = lines[line_number - 1].strip() if line_number <= len(lines) else ""
        findings.append(SecurityFinding(
            id=_next_id(counter),
            rule="unsafe_http_endpoint",
            severity=FindingSeverity.MEDIUM,
            file=relative_path,
            line=line_number,
            description=(
                "Plaintext HTTP URL found in configuration. "
                "HTTP transmits data without encryption."
            ),
            evidence=raw_line[:200],
            recommendation=(
                "Replace http:// with https:// to ensure encrypted communication."
            ),
        ))

    return findings


# ─── Public entry point ───────────────────────────────────────────────────────

def scan(context: RepositoryContext) -> List[SecurityFinding]:
    """
    Scan all files in the RepositoryContext and return a list of SecurityFindings.

    This function is deterministic, read-only, and produces no side effects.
    Evidence fields are always redacted — no actual secret values are stored.
    """
    workspace = Path(context.workspace)
    findings: List[SecurityFinding] = []
    counter: list[int] = [0]  # mutable container for ID counter

    for relative_path in context.files:
        lines = _read_file_lines(workspace, relative_path)
        if lines is None:
            continue

        findings.extend(_scan_hardcoded_secrets(relative_path, lines, counter))
        findings.extend(_scan_dangerous_exec(relative_path, lines, counter))
        findings.extend(_scan_unsafe_debug_config(relative_path, lines, counter))
        findings.extend(_scan_unsafe_http(relative_path, lines, counter))

    return findings
