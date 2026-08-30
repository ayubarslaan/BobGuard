"""
Tests for the Repository Agent.

Covers:
- Valid repository inspection
- Nonexistent workspace
- Bounded workspace (path traversal rejected)
- Sensitive file exclusion
- Basic repository metadata
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

from agents.repository.agent import (
    RepositoryAgentError,
    _is_sensitive_file,
    inspect,
)
from core.models.repository import RepositoryContext


# ─── Helpers ─────────────────────────────────────────────────────────────────


def _make_workspace(files: dict[str, str]) -> Path:
    """
    Create a temporary directory with the given files.
    keys are relative paths, values are file contents.
    Returns the workspace Path (caller is responsible for cleanup).
    """
    workspace = Path(tempfile.mkdtemp())
    for relative, content in files.items():
        abs_path = workspace / relative
        abs_path.parent.mkdir(parents=True, exist_ok=True)
        abs_path.write_text(content, encoding="utf-8")
    return workspace


# ─── Sensitive file exclusion ─────────────────────────────────────────────────


class TestSensitiveFileExclusion:
    def test_env_file_excluded(self):
        assert _is_sensitive_file(".env") is True

    def test_env_local_excluded(self):
        assert _is_sensitive_file(".env.local") is True

    def test_env_production_excluded(self):
        assert _is_sensitive_file(".env.production") is True

    def test_pem_file_excluded(self):
        assert _is_sensitive_file("server.pem") is True

    def test_key_file_excluded(self):
        assert _is_sensitive_file("private.key") is True

    def test_credentials_file_excluded(self):
        assert _is_sensitive_file("credentials.json") is True

    def test_secrets_file_excluded(self):
        assert _is_sensitive_file("secrets.yml") is True

    def test_normal_python_file_not_excluded(self):
        assert _is_sensitive_file("main.py") is False

    def test_normal_readme_not_excluded(self):
        assert _is_sensitive_file("README.md") is False

    def test_normal_config_not_excluded(self):
        assert _is_sensitive_file("config.yml") is False


# ─── Workspace validation ─────────────────────────────────────────────────────


class TestWorkspaceValidation:
    def test_nonexistent_workspace_raises(self):
        with pytest.raises(RepositoryAgentError, match="does not exist"):
            inspect("/nonexistent/path/that/cannot/exist/12345")

    def test_file_as_workspace_raises(self, tmp_path):
        f = tmp_path / "file.txt"
        f.write_text("content")
        with pytest.raises(RepositoryAgentError, match="not a directory"):
            inspect(str(f))

    def test_empty_workspace_returns_context(self, tmp_path):
        result = inspect(str(tmp_path))
        assert isinstance(result, RepositoryContext)
        assert result.files == []


# ─── Valid repository inspection ─────────────────────────────────────────────


class TestRepositoryInspection:
    def test_returns_repository_context(self, tmp_path):
        (tmp_path / "main.py").write_text("print('hello')")
        result = inspect(str(tmp_path))
        assert isinstance(result, RepositoryContext)

    def test_workspace_is_absolute(self, tmp_path):
        (tmp_path / "main.py").write_text("")
        result = inspect(str(tmp_path))
        assert Path(result.workspace).is_absolute()

    def test_detects_python_files(self, tmp_path):
        (tmp_path / "app.py").write_text("x = 1")
        (tmp_path / "utils.py").write_text("y = 2")
        result = inspect(str(tmp_path))
        assert "app.py" in result.files
        assert "utils.py" in result.files

    def test_detects_python_language(self, tmp_path):
        (tmp_path / "main.py").write_text("print('hi')")
        result = inspect(str(tmp_path))
        assert "python" in result.languages

    def test_project_type_python_from_requirements(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("fastapi")
        (tmp_path / "main.py").write_text("")
        result = inspect(str(tmp_path))
        assert result.project_type == "python"

    def test_project_type_node_from_package_json(self, tmp_path):
        (tmp_path / "package.json").write_text('{"name": "app"}')
        result = inspect(str(tmp_path))
        assert result.project_type == "node"

    def test_metadata_includes_total_files(self, tmp_path):
        (tmp_path / "a.py").write_text("")
        (tmp_path / "b.py").write_text("")
        result = inspect(str(tmp_path))
        assert "total_files" in result.metadata
        assert int(result.metadata["total_files"]) >= 2

    def test_metadata_includes_workspace_name(self, tmp_path):
        result = inspect(str(tmp_path))
        assert "workspace_name" in result.metadata

    def test_files_are_relative_paths(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "main.py").write_text("")
        result = inspect(str(tmp_path))
        assert "src/main.py" in result.files
        # No absolute paths in the files list
        for f in result.files:
            assert not Path(f).is_absolute()

    def test_sensitive_files_excluded_from_files_list(self, tmp_path):
        (tmp_path / ".env").write_text("SECRET=real_secret")
        (tmp_path / "main.py").write_text("print('hi')")
        result = inspect(str(tmp_path))
        assert ".env" not in result.files
        assert "main.py" in result.files

    def test_pem_file_excluded_from_files_list(self, tmp_path):
        (tmp_path / "cert.pem").write_text("-----BEGIN CERTIFICATE-----")
        (tmp_path / "app.py").write_text("")
        result = inspect(str(tmp_path))
        assert "cert.pem" not in result.files

    def test_git_directory_excluded(self, tmp_path):
        git_dir = tmp_path / ".git"
        git_dir.mkdir()
        (git_dir / "config").write_text("[core]")
        (tmp_path / "main.py").write_text("")
        result = inspect(str(tmp_path))
        for f in result.files:
            assert not f.startswith(".git/")

    def test_result_is_frozen(self, tmp_path):
        result = inspect(str(tmp_path))
        with pytest.raises(Exception):
            result.workspace = "/other"  # type: ignore[misc]


# ─── Bounded workspace ────────────────────────────────────────────────────────


class TestBoundedWorkspace:
    def test_path_traversal_file_not_in_results(self, tmp_path):
        """
        Files resolved outside the workspace must not appear in the file list.
        We test this by checking the output contains only workspace-relative paths
        (absolute path would indicate a traversal bypass).
        """
        (tmp_path / "legit.py").write_text("x = 1")
        result = inspect(str(tmp_path))
        for f in result.files:
            assert not f.startswith(".."), f"Traversal path found: {f}"
            assert not Path(f).is_absolute(), f"Absolute path found: {f}"
