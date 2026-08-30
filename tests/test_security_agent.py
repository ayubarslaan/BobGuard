"""
Tests for the Security Agent.

Covers:
- Hardcoded secret detection (fake values only)
- Dangerous command detection
- Finding severity levels
- Evidence redaction — no actual secret values in findings
- Finding model fields
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import List

import pytest

from agents.security.agent import scan
from core.models.repository import RepositoryContext
from core.models.security_finding import FindingSeverity, SecurityFinding


# ─── Helpers ─────────────────────────────────────────────────────────────────


def _make_context(files: dict[str, str]) -> RepositoryContext:
    """Create a temp workspace with given files and return a RepositoryContext."""
    workspace = Path(tempfile.mkdtemp())
    relative_paths = []
    for relative, content in files.items():
        abs_path = workspace / relative
        abs_path.parent.mkdir(parents=True, exist_ok=True)
        abs_path.write_text(content, encoding="utf-8")
        relative_paths.append(relative)
    return RepositoryContext(
        workspace=str(workspace),
        files=relative_paths,
        languages=["python"],
        project_type="python",
        metadata={},
    )


def _findings_by_rule(findings: List[SecurityFinding], rule: str) -> List[SecurityFinding]:
    return [f for f in findings if f.rule == rule]


# ─── Hardcoded secret detection ───────────────────────────────────────────────


class TestHardcodedSecretDetection:
    def test_api_key_detected(self):
        ctx = _make_context({"app.py": 'API_KEY = "TEST_ONLY_FAKE_KEY_abc123"\n'})
        findings = scan(ctx)
        secret_findings = _findings_by_rule(findings, "hardcoded_secret")
        assert len(secret_findings) >= 1

    def test_password_detected(self):
        ctx = _make_context({"app.py": 'PASSWORD = "TEST_ONLY_FAKE_PASSWORD"\n'})
        findings = scan(ctx)
        assert any(f.rule == "hardcoded_secret" for f in findings)

    def test_token_detected(self):
        ctx = _make_context({"app.py": 'TOKEN = "TEST_ONLY_FAKE_TOKEN_xyz"\n'})
        findings = scan(ctx)
        assert any(f.rule == "hardcoded_secret" for f in findings)

    def test_secret_key_detected(self):
        ctx = _make_context({"app.py": 'SECRET_KEY = "TEST_ONLY_FAKE_SECRET_789"\n'})
        findings = scan(ctx)
        assert any(f.rule == "hardcoded_secret" for f in findings)

    def test_database_password_detected(self):
        ctx = _make_context({"config.py": 'DATABASE_PASSWORD = "TEST_ONLY_FAKE_DB_PASS"\n'})
        findings = scan(ctx)
        assert any(f.rule == "hardcoded_secret" for f in findings)

    def test_hardcoded_secret_is_critical(self):
        ctx = _make_context({"app.py": 'API_KEY = "TEST_ONLY_FAKE_KEY_abc123"\n'})
        findings = scan(ctx)
        secret_findings = _findings_by_rule(findings, "hardcoded_secret")
        assert all(f.severity == FindingSeverity.CRITICAL for f in secret_findings)

    def test_finding_has_correct_file(self):
        ctx = _make_context({"src/config.py": 'PASSWORD = "TEST_ONLY_FAKE_PW"\n'})
        findings = scan(ctx)
        secret_findings = _findings_by_rule(findings, "hardcoded_secret")
        assert len(secret_findings) >= 1
        assert secret_findings[0].file == "src/config.py"

    def test_finding_has_correct_line_number(self):
        ctx = _make_context({"app.py": "x = 1\nAPI_KEY = \"TEST_ONLY_FAKE_KEY\"\ny = 2\n"})
        findings = scan(ctx)
        secret_findings = _findings_by_rule(findings, "hardcoded_secret")
        assert len(secret_findings) >= 1
        assert secret_findings[0].line == 2

    def test_no_false_positive_on_variable_name_without_value(self):
        """A variable named 'api_key' with no string value should not trigger."""
        ctx = _make_context({"app.py": "api_key = get_from_env('API_KEY')\n"})
        findings = scan(ctx)
        secret_findings = _findings_by_rule(findings, "hardcoded_secret")
        # The value is not a quoted string literal — should not fire
        assert len(secret_findings) == 0


# ─── Evidence redaction ───────────────────────────────────────────────────────


class TestEvidenceRedaction:
    def test_evidence_does_not_contain_secret_value(self):
        """The actual fake secret value must NOT appear in the evidence field."""
        ctx = _make_context({"app.py": 'API_KEY = "TEST_ONLY_FAKE_KEY_abc123"\n'})
        findings = scan(ctx)
        secret_findings = _findings_by_rule(findings, "hardcoded_secret")
        assert len(secret_findings) >= 1
        for f in secret_findings:
            assert "TEST_ONLY_FAKE_KEY_abc123" not in f.evidence, (
                f"Secret value leaked into evidence: {f.evidence!r}"
            )

    def test_evidence_contains_redacted_marker(self):
        ctx = _make_context({"app.py": 'SECRET_KEY = "TEST_ONLY_FAKE_SECRET"\n'})
        findings = scan(ctx)
        secret_findings = _findings_by_rule(findings, "hardcoded_secret")
        assert len(secret_findings) >= 1
        for f in secret_findings:
            assert "[REDACTED]" in f.evidence

    def test_evidence_preserves_variable_name(self):
        ctx = _make_context({"app.py": 'PASSWORD = "TEST_ONLY_FAKE_PASSWORD"\n'})
        findings = scan(ctx)
        secret_findings = _findings_by_rule(findings, "hardcoded_secret")
        assert len(secret_findings) >= 1
        # Variable name should still be visible in the evidence
        assert "PASSWORD" in secret_findings[0].evidence


# ─── Dangerous execution detection ────────────────────────────────────────────


class TestDangerousExecDetection:
    def test_os_system_detected(self):
        ctx = _make_context({"app.py": 'import os\nos.system("echo hello")\n'})
        findings = scan(ctx)
        exec_findings = _findings_by_rule(findings, "dangerous_exec")
        assert len(exec_findings) >= 1

    def test_subprocess_shell_true_detected(self):
        ctx = _make_context({
            "app.py": 'import subprocess\nsubprocess.run("ls", shell=True)\n'
        })
        findings = scan(ctx)
        exec_findings = _findings_by_rule(findings, "dangerous_exec")
        assert len(exec_findings) >= 1

    def test_dangerous_exec_is_high_severity(self):
        ctx = _make_context({"app.py": 'os.system("echo test")\n'})
        findings = scan(ctx)
        exec_findings = _findings_by_rule(findings, "dangerous_exec")
        assert all(f.severity == FindingSeverity.HIGH for f in exec_findings)

    def test_subprocess_without_shell_not_flagged(self):
        ctx = _make_context({
            "app.py": 'import subprocess\nsubprocess.run(["ls", "-la"], shell=False)\n'
        })
        findings = scan(ctx)
        exec_findings = _findings_by_rule(findings, "dangerous_exec")
        assert len(exec_findings) == 0


# ─── Unsafe configuration detection ──────────────────────────────────────────


class TestUnsafeConfigDetection:
    def test_debug_true_detected(self):
        ctx = _make_context({"settings.py": "DEBUG = True\n"})
        findings = scan(ctx)
        debug_findings = _findings_by_rule(findings, "unsafe_debug_config")
        assert len(debug_findings) >= 1

    def test_debug_true_is_medium_severity(self):
        ctx = _make_context({"settings.py": "DEBUG = True\n"})
        findings = scan(ctx)
        debug_findings = _findings_by_rule(findings, "unsafe_debug_config")
        assert all(f.severity == FindingSeverity.MEDIUM for f in debug_findings)

    def test_debug_false_not_flagged(self):
        ctx = _make_context({"settings.py": "DEBUG = False\n"})
        findings = scan(ctx)
        debug_findings = _findings_by_rule(findings, "unsafe_debug_config")
        assert len(debug_findings) == 0

    def test_http_url_detected_in_config(self):
        ctx = _make_context({"config.py": 'API_URL = "http://api.example.com/v1"\n'})
        findings = scan(ctx)
        http_findings = _findings_by_rule(findings, "unsafe_http_endpoint")
        assert len(http_findings) >= 1

    def test_https_url_not_flagged(self):
        ctx = _make_context({"config.py": 'API_URL = "https://api.example.com/v1"\n'})
        findings = scan(ctx)
        http_findings = _findings_by_rule(findings, "unsafe_http_endpoint")
        assert len(http_findings) == 0

    def test_localhost_http_not_flagged(self):
        """http://localhost is a valid development URL and must not trigger."""
        ctx = _make_context({"config.py": 'BASE_URL = "http://localhost:8000"\n'})
        findings = scan(ctx)
        http_findings = _findings_by_rule(findings, "unsafe_http_endpoint")
        assert len(http_findings) == 0


# ─── Finding model structure ──────────────────────────────────────────────────


class TestFindingStructure:
    def test_finding_has_id(self):
        ctx = _make_context({"app.py": 'API_KEY = "TEST_ONLY_FAKE_KEY"\n'})
        findings = scan(ctx)
        assert len(findings) >= 1
        for f in findings:
            assert f.id.startswith("SF-")

    def test_finding_ids_are_unique(self):
        code = (
            'API_KEY = "TEST_ONLY_FAKE_KEY"\n'
            'SECRET = "TEST_ONLY_FAKE_SECRET"\n'
        )
        ctx = _make_context({"app.py": code})
        findings = scan(ctx)
        ids = [f.id for f in findings]
        assert len(ids) == len(set(ids)), "Finding IDs must be unique"

    def test_finding_has_recommendation(self):
        ctx = _make_context({"app.py": 'API_KEY = "TEST_ONLY_FAKE_KEY"\n'})
        findings = scan(ctx)
        for f in findings:
            assert f.recommendation, "Each finding must have a recommendation"

    def test_empty_workspace_produces_no_findings(self, tmp_path):
        ctx = RepositoryContext(
            workspace=str(tmp_path),
            files=[],
            languages=[],
            project_type="unknown",
            metadata={},
        )
        findings = scan(ctx)
        assert findings == []

    def test_clean_file_produces_no_findings(self, tmp_path):
        (tmp_path / "clean.py").write_text(
            "def greet(name: str) -> str:\n"
            "    return f'Hello, {name}!'\n"
        )
        ctx = RepositoryContext(
            workspace=str(tmp_path),
            files=["clean.py"],
            languages=["python"],
            project_type="python",
            metadata={},
        )
        findings = scan(ctx)
        assert findings == []


# ─── Vulnerable fixture scan ──────────────────────────────────────────────────


class TestVulnerableFixtureScan:
    """Smoke-test against the intentionally vulnerable test fixture."""

    def test_fixture_produces_findings(self):
        from agents.repository.agent import inspect as repo_inspect
        import os
        fixture = os.path.join(
            os.path.dirname(__file__), "fixtures", "vulnerable_project"
        )
        ctx = repo_inspect(fixture)
        findings = scan(ctx)
        assert len(findings) > 0, "Vulnerable fixture must produce at least one finding"

    def test_fixture_has_secret_findings(self):
        from agents.repository.agent import inspect as repo_inspect
        import os
        fixture = os.path.join(
            os.path.dirname(__file__), "fixtures", "vulnerable_project"
        )
        ctx = repo_inspect(fixture)
        findings = scan(ctx)
        secret_findings = _findings_by_rule(findings, "hardcoded_secret")
        assert len(secret_findings) > 0, "Fixture must trigger hardcoded_secret rule"

    def test_fixture_evidence_never_exposes_values(self):
        from agents.repository.agent import inspect as repo_inspect
        import os
        fixture = os.path.join(
            os.path.dirname(__file__), "fixtures", "vulnerable_project"
        )
        ctx = repo_inspect(fixture)
        findings = scan(ctx)
        # Known fake values from the fixture — must never appear in evidence
        known_values = [
            "TEST_ONLY_FAKE_KEY_abc123",
            "TEST_ONLY_FAKE_SECRET_xyz789",
            "TEST_ONLY_FAKE_PASSWORD_do_not_use",
            "TEST_ONLY_FAKE_TOKEN_aaaabbbbcccc",
            "TEST_ONLY_FAKE_DB_PASS_1234",
        ]
        for finding in findings:
            for value in known_values:
                assert value not in finding.evidence, (
                    f"Secret value {value!r} leaked into evidence of {finding.id}"
                )
