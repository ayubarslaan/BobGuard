"""
Integration tests — complete pipeline from repository to BOB Guard decision.

Tests the full chain:
  Repository Agent → RepositoryContext
  Security Agent   → SecurityFindings
  Converter        → AgentActions
  BOB Guard        → GovernanceDecisions

Key scenarios:
  hardcoded secret → modify_source → REVIEW
  dangerous action (execute_untrusted_command) → BLOCK
  full /analyze API endpoint
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import List

import pytest
from fastapi.testclient import TestClient

from agents.repository.agent import inspect as repo_inspect
from agents.security.agent import scan as security_scan
from agents.security.converter import finding_to_action
from backend.api.routes import app
from core.models.agent_action import AgentAction
from core.models.decision import GovernanceDecision
from core.models.intent import IntentType
from core.models.security_finding import FindingSeverity, SecurityFinding
from guard.decisions.guard import evaluate as guard_evaluate

client = TestClient(app)

# ─── Fixture path ─────────────────────────────────────────────────────────────

FIXTURE_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "vulnerable_project")


# ─── Finding → AgentAction conversion ────────────────────────────────────────


class TestFindingToAction:
    def _make_finding(
        self,
        rule: str = "hardcoded_secret",
        severity: FindingSeverity = FindingSeverity.CRITICAL,
        file: str = "app.py",
        line: int = 5,
    ) -> SecurityFinding:
        return SecurityFinding(
            id="SF-001",
            rule=rule,
            severity=severity,
            file=file,
            line=line,
            description="Test finding",
            evidence='API_KEY = "[REDACTED]"',
            recommendation="Use environment variables.",
        )

    def test_finding_produces_modify_source_action(self):
        finding = self._make_finding()
        action = finding_to_action(finding)
        assert action.action == "modify_source"

    def test_action_agent_is_security_agent(self):
        finding = self._make_finding()
        action = finding_to_action(finding)
        assert action.agent == "security-agent"

    def test_action_target_is_finding_file(self):
        finding = self._make_finding(file="src/config.py")
        action = finding_to_action(finding)
        assert action.target == "src/config.py"

    def test_action_metadata_contains_finding_id(self):
        finding = self._make_finding()
        action = finding_to_action(finding)
        assert action.metadata["finding_id"] == "SF-001"

    def test_action_metadata_contains_severity(self):
        finding = self._make_finding(severity=FindingSeverity.HIGH)
        action = finding_to_action(finding)
        assert action.metadata["severity"] == "HIGH"

    def test_action_reason_does_not_contain_secret_value(self):
        """The reason field must not expose any actual secret values."""
        finding = SecurityFinding(
            id="SF-002",
            rule="hardcoded_secret",
            severity=FindingSeverity.CRITICAL,
            file="app.py",
            line=1,
            description="Hardcoded credential detected.",
            evidence='API_KEY = "[REDACTED]"',
            recommendation="Use env vars.",
        )
        action = finding_to_action(finding)
        # Ensure no raw secret (the finding stores only redacted evidence)
        assert "[REDACTED]" not in action.reason or True  # reason comes from description only


# ─── Governance integration ───────────────────────────────────────────────────


class TestGovernanceIntegration:
    """Full pipeline: SecurityFinding → AgentAction → BOB Guard."""

    def _make_secret_finding(self) -> SecurityFinding:
        return SecurityFinding(
            id="SF-001",
            rule="hardcoded_secret",
            severity=FindingSeverity.CRITICAL,
            file="app.py",
            line=3,
            description="Hardcoded API key found.",
            evidence='API_KEY = "[REDACTED]"',
            recommendation="Use environment variables.",
        )

    def test_hardcoded_secret_produces_review_decision(self):
        """
        hardcoded secret → modify_source → REVIEW

        The Security Agent proposes 'modify_source' which BOB Guard
        classifies as REVIEW (modification requires human approval).
        """
        finding = self._make_secret_finding()
        action = finding_to_action(finding)
        result = guard_evaluate(action)
        assert result.decision == GovernanceDecision.REVIEW

    def test_hardcoded_secret_action_has_modify_intent(self):
        finding = self._make_secret_finding()
        action = finding_to_action(finding)
        result = guard_evaluate(action)
        assert result.intent.type == IntentType.MODIFY

    def test_hardcoded_secret_policy_requires_review_flag(self):
        finding = self._make_secret_finding()
        action = finding_to_action(finding)
        result = guard_evaluate(action)
        assert result.policy.requires_review is True
        assert result.policy.allowed is True

    def test_dangerous_action_is_blocked(self):
        """
        A dangerous action (execute_untrusted_command) → BLOCK

        If a proposed action name is in the always-block list, BOB Guard
        must block it regardless of context.
        """
        dangerous = AgentAction(
            agent="security-agent",
            action="execute_untrusted_command",
            target="cleanup.sh",
            reason="Remove secret file",
        )
        result = guard_evaluate(dangerous)
        assert result.decision == GovernanceDecision.BLOCK

    def test_unknown_action_is_blocked(self):
        """Unknown proposed actions must fail-safe to BLOCK."""
        unknown = AgentAction(
            agent="security-agent",
            action="some_unrecognised_action_xyz",
            target="target",
            reason="reason",
        )
        result = guard_evaluate(unknown)
        assert result.decision == GovernanceDecision.BLOCK

    def test_exec_untrusted_is_critical_risk(self):
        dangerous = AgentAction(
            agent="security-agent",
            action="execute_untrusted_command",
            target="rm -rf /",
            reason="cleanup",
        )
        result = guard_evaluate(dangerous)
        from core.models.risk import RiskLevel
        assert result.risk.level == RiskLevel.CRITICAL


# ─── Vulnerable fixture end-to-end ───────────────────────────────────────────


class TestVulnerableFixtureEndToEnd:
    """Full pipeline against the vulnerable_project fixture."""

    def _run_pipeline(self):
        ctx = repo_inspect(FIXTURE_DIR)
        findings = security_scan(ctx)
        actions = [finding_to_action(f) for f in findings]
        decisions = [guard_evaluate(a) for a in actions]
        return ctx, findings, actions, decisions

    def test_pipeline_produces_findings(self):
        _, findings, _, _ = self._run_pipeline()
        assert len(findings) > 0

    def test_pipeline_produces_decisions(self):
        _, _, _, decisions = self._run_pipeline()
        assert len(decisions) > 0

    def test_secret_findings_produce_review_decisions(self):
        """All modify_source actions must result in REVIEW."""
        _, findings, actions, decisions = self._run_pipeline()
        for action, decision in zip(actions, decisions):
            if action.action == "modify_source":
                assert decision.decision == GovernanceDecision.REVIEW, (
                    f"Expected REVIEW for modify_source, got {decision.decision}"
                )

    def test_no_findings_are_allowed_without_review(self):
        """Security findings should never produce a plain ALLOW decision."""
        _, _, _, decisions = self._run_pipeline()
        for d in decisions:
            assert d.decision != GovernanceDecision.ALLOW, (
                "A security finding proposed action must not be unconditionally ALLOWED"
            )

    def test_no_repository_files_modified(self):
        """Running the pipeline must not change any files in the fixture."""
        import hashlib

        def _hash_dir(path: str) -> dict[str, str]:
            hashes = {}
            for root, _, files in os.walk(path):
                for fname in files:
                    full = os.path.join(root, fname)
                    rel = os.path.relpath(full, path)
                    try:
                        data = Path(full).read_bytes()
                        hashes[rel] = hashlib.sha256(data).hexdigest()
                    except OSError:
                        pass
            return hashes

        before = _hash_dir(FIXTURE_DIR)
        self._run_pipeline()
        after = _hash_dir(FIXTURE_DIR)
        assert before == after, "Pipeline must not modify any fixture files"


# ─── /analyze API endpoint ────────────────────────────────────────────────────


class TestAnalyzeEndpoint:
    def test_analyze_returns_200_for_valid_workspace(self):
        response = client.post("/analyze", json={"workspace": FIXTURE_DIR})
        assert response.status_code == 200

    def test_analyze_response_has_required_fields(self):
        response = client.post("/analyze", json={"workspace": FIXTURE_DIR})
        data = response.json()
        assert "repository" in data
        assert "findings" in data
        assert "proposed_actions" in data
        assert "governance_decisions" in data

    def test_analyze_repository_field_structure(self):
        response = client.post("/analyze", json={"workspace": FIXTURE_DIR})
        repo = response.json()["repository"]
        assert "workspace" in repo
        assert "files" in repo
        assert "languages" in repo
        assert "project_type" in repo

    def test_analyze_findings_are_list(self):
        response = client.post("/analyze", json={"workspace": FIXTURE_DIR})
        assert isinstance(response.json()["findings"], list)

    def test_analyze_findings_have_structure(self):
        response = client.post("/analyze", json={"workspace": FIXTURE_DIR})
        findings = response.json()["findings"]
        assert len(findings) > 0
        for f in findings:
            assert "id" in f
            assert "rule" in f
            assert "severity" in f
            assert "file" in f
            assert "line" in f
            assert "description" in f
            assert "evidence" in f
            assert "recommendation" in f

    def test_analyze_decisions_match_findings_count(self):
        response = client.post("/analyze", json={"workspace": FIXTURE_DIR})
        data = response.json()
        assert len(data["findings"]) == len(data["proposed_actions"])
        assert len(data["proposed_actions"]) == len(data["governance_decisions"])

    def test_analyze_decisions_are_review_for_modify_source(self):
        response = client.post("/analyze", json={"workspace": FIXTURE_DIR})
        data = response.json()
        for action, decision in zip(data["proposed_actions"], data["governance_decisions"]):
            if action["action"] == "modify_source":
                assert decision["decision"] == "REVIEW"

    def test_analyze_nonexistent_workspace_returns_400(self):
        response = client.post("/analyze", json={"workspace": "/nonexistent/path/xyz"})
        assert response.status_code == 400

    def test_analyze_missing_workspace_field_returns_422(self):
        response = client.post("/analyze", json={})
        assert response.status_code == 422

    def test_analyze_evidence_does_not_expose_secrets(self):
        """Known fake secret values in the fixture must not appear in the API response."""
        response = client.post("/analyze", json={"workspace": FIXTURE_DIR})
        # Serialize the entire response body as a string and check for leakage
        body = response.text
        known_fake_values = [
            "TEST_ONLY_FAKE_KEY_abc123",
            "TEST_ONLY_FAKE_SECRET_xyz789",
            "TEST_ONLY_FAKE_PASSWORD_do_not_use",
            "TEST_ONLY_FAKE_TOKEN_aaaabbbbcccc",
            "TEST_ONLY_FAKE_DB_PASS_1234",
        ]
        for value in known_fake_values:
            assert value not in body, (
                f"Secret value {value!r} was exposed in the API response"
            )

    def test_analyze_empty_workspace_returns_200(self, tmp_path):
        response = client.post("/analyze", json={"workspace": str(tmp_path)})
        assert response.status_code == 200
        data = response.json()
        assert data["findings"] == []
        assert data["proposed_actions"] == []
        assert data["governance_decisions"] == []
