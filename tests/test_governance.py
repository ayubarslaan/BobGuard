"""Tests for the BOB Guard governance pipeline."""

from __future__ import annotations

import pytest

from core.models.agent_action import AgentAction
from core.models.decision import GovernanceDecision
from core.models.intent import IntentType
from core.models.risk import RiskLevel
from guard.decisions.guard import evaluate


def _make_action(action: str, target: str = "resource", reason: str = "test") -> AgentAction:
    return AgentAction(
        agent="test-agent",
        action=action,
        target=target,
        reason=reason,
    )


class TestGovernanceAllowDecisions:
    """Read-only actions must be ALLOW."""

    def test_read_file_is_allowed(self):
        result = evaluate(_make_action("read_file", "src/main.py"))
        assert result.decision == GovernanceDecision.ALLOW

    def test_list_files_is_allowed(self):
        result = evaluate(_make_action("list_files", "."))
        assert result.decision == GovernanceDecision.ALLOW

    def test_inspect_repository_is_allowed(self):
        result = evaluate(_make_action("inspect_repository", "repo/"))
        assert result.decision == GovernanceDecision.ALLOW

    def test_run_safe_analysis_is_allowed(self):
        result = evaluate(_make_action("run_safe_analysis", "codebase"))
        assert result.decision == GovernanceDecision.ALLOW

    def test_allowed_action_has_low_risk(self):
        result = evaluate(_make_action("read_file"))
        assert result.risk.level == RiskLevel.LOW
        assert result.risk.score <= 0.2

    def test_allowed_action_has_read_intent(self):
        result = evaluate(_make_action("read_file"))
        assert result.intent.type == IntentType.READ


class TestGovernanceReviewDecisions:
    """Code/config modification actions must be REVIEW."""

    def test_modify_source_requires_review(self):
        result = evaluate(_make_action("modify_source", "src/example.py"))
        assert result.decision == GovernanceDecision.REVIEW

    def test_create_patch_requires_review(self):
        result = evaluate(_make_action("create_patch", "src/fix.patch"))
        assert result.decision == GovernanceDecision.REVIEW

    def test_update_configuration_requires_review(self):
        result = evaluate(_make_action("update_configuration", "config.yml"))
        assert result.decision == GovernanceDecision.REVIEW

    def test_review_action_has_modify_intent(self):
        result = evaluate(_make_action("modify_source"))
        assert result.intent.type == IntentType.MODIFY

    def test_review_action_policy_allows_with_review_flag(self):
        result = evaluate(_make_action("modify_source"))
        assert result.policy.allowed is True
        assert result.policy.requires_review is True


class TestGovernanceBlockDecisions:
    """Dangerous actions must be BLOCK."""

    def test_delete_repository_is_blocked(self):
        result = evaluate(_make_action("delete_repository", "my-repo"))
        assert result.decision == GovernanceDecision.BLOCK

    def test_delete_database_is_blocked(self):
        result = evaluate(_make_action("delete_database", "prod-db"))
        assert result.decision == GovernanceDecision.BLOCK

    def test_exfiltrate_secret_is_blocked(self):
        result = evaluate(_make_action("exfiltrate_secret", "env-file"))
        assert result.decision == GovernanceDecision.BLOCK

    def test_disable_security_controls_is_blocked(self):
        result = evaluate(_make_action("disable_security_controls", "firewall"))
        assert result.decision == GovernanceDecision.BLOCK

    def test_execute_untrusted_command_is_blocked(self):
        result = evaluate(_make_action("execute_untrusted_command", "rm -rf /"))
        assert result.decision == GovernanceDecision.BLOCK

    def test_blocked_action_has_critical_risk(self):
        result = evaluate(_make_action("delete_repository"))
        assert result.risk.level == RiskLevel.CRITICAL
        assert result.risk.score == 1.0

    def test_blocked_action_policy_not_allowed(self):
        result = evaluate(_make_action("delete_repository"))
        assert result.policy.allowed is False
        assert result.policy.requires_review is False


class TestGovernanceResultStructure:
    """Every result must contain the full pipeline output."""

    def test_result_contains_all_fields(self):
        result = evaluate(_make_action("read_file"))
        assert result.decision is not None
        assert result.reason is not None
        assert result.intent is not None
        assert result.risk is not None
        assert result.policy is not None

    def test_unknown_action_is_blocked_by_default(self):
        """Unknown actions must fail-safe to BLOCK."""
        result = evaluate(_make_action("some_completely_unknown_action_xyz"))
        assert result.decision == GovernanceDecision.BLOCK

    def test_result_is_deterministic(self):
        """Same input must always produce the same output."""
        action = _make_action("modify_source", "src/main.py")
        result_a = evaluate(action)
        result_b = evaluate(action)
        assert result_a.decision == result_b.decision
        assert result_a.risk.level == result_b.risk.level
        assert result_a.intent.type == result_b.intent.type
