"""
Repository Agent — inspects a bounded workspace and produces a RepositoryContext.

Responsibilities:
- Enumerate relevant source files within a bounded workspace
- Detect programming languages and project types
- Collect basic project metadata
- Enforce strict workspace boundaries (no path traversal, no symlink escape)
- Exclude sensitive files (credentials, secrets, keys, .env)
- Never execute repository code
- Never run shell commands

This agent is strictly read-only and deterministic.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Optional, Set

from core.models.repository import RepositoryContext

# ─── File size limit ─────────────────────────────────────────────────────────
# Files larger than this are silently skipped — they cannot be analysed safely
# without risk of memory exhaustion.
_MAX_FILE_SIZE_BYTES = 1 * 1024 * 1024  # 1 MiB

# ─── Sensitive file exclusions ───────────────────────────────────────────────
# Exact filenames and glob-style patterns that must never be read.
# Any file whose name or path matches one of these is excluded entirely.
_EXCLUDED_EXACT_NAMES: frozenset[str] = frozenset({
    ".env",
    "credentials",
    "secrets",
})

_EXCLUDED_SUFFIXES: frozenset[str] = frozenset({
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".pkcs12",
    ".jks",
    ".crt",
    ".cer",
    ".der",
})

_EXCLUDED_PREFIXES: frozenset[str] = frozenset({
    ".env.",        # .env.local, .env.production, etc.
    "credentials",  # credentials.json, credentials.yml
    "secrets",      # secrets.json, secrets.env, etc.
})

# ─── Directory exclusions ─────────────────────────────────────────────────────
_EXCLUDED_DIRS: frozenset[str] = frozenset({
    ".git",
    "__pycache__",
    ".pytest_cache",
    "node_modules",
    ".venv",
    "venv",
    "env",
    ".tox",
    "dist",
    "build",
    ".mypy_cache",
    ".ruff_cache",
})

# ─── Language detection by file extension ─────────────────────────────────────
_EXTENSION_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".ts": "typescript",
    ".jsx": "javascript",
    ".tsx": "typescript",
    ".java": "java",
    ".kt": "kotlin",
    ".go": "go",
    ".rb": "ruby",
    ".rs": "rust",
    ".cs": "csharp",
    ".cpp": "cpp",
    ".c": "c",
    ".h": "c",
    ".hpp": "cpp",
    ".php": "php",
    ".swift": "swift",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".toml": "toml",
    ".xml": "xml",
    ".html": "html",
    ".htm": "html",
    ".tf": "terraform",
    ".dockerfile": "docker",
}

# ─── Project-type detection from known config file names ─────────────────────
_PROJECT_TYPE_SIGNALS: dict[str, str] = {
    "setup.py": "python",
    "setup.cfg": "python",
    "pyproject.toml": "python",
    "requirements.txt": "python",
    "package.json": "node",
    "tsconfig.json": "node",
    "pom.xml": "java",
    "build.gradle": "java",
    "build.gradle.kts": "java",
    "go.mod": "go",
    "Cargo.toml": "rust",
    "Gemfile": "ruby",
    "composer.json": "php",
    "Dockerfile": "docker",
    "docker-compose.yml": "docker",
    "docker-compose.yaml": "docker",
}


class RepositoryAgentError(Exception):
    """Raised when the Repository Agent encounters an unrecoverable condition."""


def _is_sensitive_file(name: str) -> bool:
    """Return True if the file should be excluded for security reasons."""
    lower = name.lower()
    if lower in _EXCLUDED_EXACT_NAMES:
        return True
    for suffix in _EXCLUDED_SUFFIXES:
        if lower.endswith(suffix):
            return True
    for prefix in _EXCLUDED_PREFIXES:
        if lower.startswith(prefix):
            return True
    return False


def _resolve_workspace(workspace: str) -> Path:
    """
    Resolve, validate and return the canonical workspace Path.

    Raises RepositoryAgentError for:
    - nonexistent paths
    - paths that are not directories
    """
    path = Path(workspace).resolve()
    if not path.exists():
        raise RepositoryAgentError(
            f"Workspace does not exist: {workspace!r}"
        )
    if not path.is_dir():
        raise RepositoryAgentError(
            f"Workspace path is not a directory: {workspace!r}"
        )
    return path


def _is_within_workspace(file_path: Path, workspace: Path) -> bool:
    """
    Return True only if file_path is strictly inside workspace.

    Resolves both paths fully so that symlinks escaping the workspace are caught.
    """
    try:
        resolved = file_path.resolve()
        resolved.relative_to(workspace)
        return True
    except ValueError:
        return False


def _walk_files(workspace: Path) -> List[str]:
    """
    Enumerate all inspectable files under workspace.

    Returns workspace-relative POSIX paths.
    Skips:
    - excluded directories
    - sensitive files
    - files exceeding the size limit
    - symlinks that escape the workspace
    - unreadable paths
    """
    results: List[str] = []

    for root, dirs, files in os.walk(workspace, followlinks=False):
        # Prune excluded directories in-place so os.walk doesn't descend
        dirs[:] = [
            d for d in dirs
            if d not in _EXCLUDED_DIRS
        ]

        root_path = Path(root)

        for filename in sorted(files):
            if _is_sensitive_file(filename):
                continue

            file_path = root_path / filename

            # Safety: skip symlinks (they could point outside the workspace)
            if file_path.is_symlink():
                resolved = file_path.resolve()
                if not _is_within_workspace(resolved, workspace):
                    continue

            # Ensure the resolved path is still within the workspace
            if not _is_within_workspace(file_path, workspace):
                continue

            # Skip files that are too large
            try:
                if file_path.stat().st_size > _MAX_FILE_SIZE_BYTES:
                    continue
            except OSError:
                continue

            # Store as workspace-relative POSIX path
            try:
                relative = file_path.relative_to(workspace)
                results.append(relative.as_posix())
            except ValueError:
                continue

    return results


def _detect_languages(files: List[str]) -> List[str]:
    """Derive the set of languages present from file extensions."""
    seen: Set[str] = set()
    for f in files:
        ext = Path(f).suffix.lower()
        lang = _EXTENSION_LANGUAGE.get(ext)
        if lang:
            seen.add(lang)
    return sorted(seen)


def _detect_project_type(files: List[str]) -> str:
    """
    Return a coarse project-type label from known signal files.

    Priority is given to language-specific signals (Python, Node, etc.)
    before falling back to 'mixed' or 'unknown'.
    """
    names = {Path(f).name for f in files}

    for signal_file, project_type in _PROJECT_TYPE_SIGNALS.items():
        if signal_file in names:
            return project_type

    # Fallback: derive from dominant language
    languages = _detect_languages(files)
    if len(languages) == 1:
        return languages[0]
    if len(languages) > 1:
        return "mixed"
    return "unknown"


def _collect_metadata(workspace: Path, files: List[str]) -> Dict[str, str]:
    """
    Collect lightweight project metadata.

    Only looks at filenames and standard config files — never at file contents
    that might contain secrets.
    """
    meta: Dict[str, str] = {}
    names = {Path(f).name for f in files}

    # Detect well-known config files
    found_configs: List[str] = []
    for signal in _PROJECT_TYPE_SIGNALS:
        if signal in names:
            found_configs.append(signal)
    if found_configs:
        meta["config_files"] = ", ".join(found_configs)

    meta["total_files"] = str(len(files))
    meta["workspace_name"] = workspace.name

    return meta


def inspect(workspace: str) -> RepositoryContext:
    """
    Inspect a workspace and return a RepositoryContext.

    This is the single public entry point for the Repository Agent.
    It is deterministic, read-only, and raises RepositoryAgentError on
    unrecoverable conditions (bad workspace path, etc.).
    """
    canonical = _resolve_workspace(workspace)
    files = _walk_files(canonical)
    languages = _detect_languages(files)
    project_type = _detect_project_type(files)
    metadata = _collect_metadata(canonical, files)

    return RepositoryContext(
        workspace=str(canonical),
        files=files,
        languages=languages,
        project_type=project_type,
        metadata=metadata,
    )
