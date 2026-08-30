"""Tests for core domain models."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from core.models.agent_action import AgentAction
from core.models.intent import Intent, IntentType
from core.models.risk import RiskAssessment, RiskLevel
from core.models.policy import PolicyResult
from core.models.decision import GovernanceDecision, GovernanceResult


class TestAgentAction:
    def test_creation_with_all_fields(self):
        action = AgentAction(
            agent="test-agent",
            action="read_file",
            target="src/main.py",
            reason="Inspect source for review",
            metadata={"priority": "low"},
        )
        assert action.agent == "test-agent"
        assert action.action == "read_file"
        assert action.target == "src/main.py"
        assert action.reason == "Inspect source for review"
        assert action.metadata == {"priority": "low"}

    def test_creation_with_default_metadata(self):
        action = AgentAction(
            agent="test-agent",
            action="read_file",
            target="src/main.py",
            reason="Inspection",
        )
        assert action.metadata == {}

    def test_missing_required_fields_raises(self):
        with pytest.raises(ValidationError):
            AgentAction(agent="test-agent")  # type: ignore[call-arg]

    def test_immutable(self):
        action = AgentAction(
            agent="test-agent",
            action="read_file",
            target="src/main.py",
            reason="Test",
        )
        with pytest.raises(Exception):
            action.agent = "other-agent"  # type: ignore[misc]


class TestIntent:
    def test_creation(self):
        intent = Intent(type=IntentType.READ, description="Read-only access")
        assert intent.type == IntentType.READ
        assert intent.description == "Read-only access"

    def test_all_intent_types_are_valid(self):
        for intent_type in IntentType:
            intent = Intent(type=intent_type, description="desc")
            assert intent.type == intent_type

    def test_missing_fields_raises(self):
        with pytest.raises(ValidationError):
            Intent(type=IntentType.READ)  # type: ignore[call-arg]


class TestRiskAssessment:
    def test_creation(self):
        risk = RiskAssessment(level=RiskLevel.LOW, score=0.1, reason="Safe action")
        assert risk.level == RiskLevel.LOW
        assert risk.score == 0.1
        assert risk.reason == "Safe action"

    def test_score_bounds_lower(self):
        with pytest.raises(ValidationError):
            RiskAssessment(level=RiskLevel.LOW, score=-0.1, reason="Bad")

    def test_score_bounds_upper(self):
        with pytest.raises(ValidationError):
            RiskAssessment(level=RiskLevel.CRITICAL, score=1.1, reason="Bad")

    def test_all_risk_levels_valid(self):
        for level in RiskLevel:
            risk = RiskAssessment(level=level, score=0.5, reason="test")
            assert risk.level == level


class TestPolicyResult:
    def test_allowed(self):
        result = PolicyResult(allowed=True, reason="Safe read action")
        assert result.allowed is True
        assert result.requires_review is False
        assert result.matched_rule is None

    def test_blocked(self):
        result = PolicyResult(allowed=False, reason="Destructive action blocked")
        assert result.allowed is False

    def test_requires_review(self):
        result = PolicyResult(
            allowed=True,
            requires_review=True,
            reason="Needs review",
            matched_rule="ALWAYS_REVIEW_ACTIONS",
        )
        assert result.requires_review is True
        assert result.matched_rule == "ALWAYS_REVIEW_ACTIONS"


class TestGovernanceDecision:
    def test_enum_values(self):
        assert GovernanceDecision.ALLOW == "ALLOW"
        assert GovernanceDecision.REVIEW == "REVIEW"
        assert GovernanceDecision.BLOCK == "BLOCK"

    def test_exactly_three_decisions(self):
        decisions = list(GovernanceDecision)
        assert len(decisions) == 3

    def test_governance_result_creation(self):
        result = GovernanceResult(
            decision=GovernanceDecision.ALLOW,
            reason="Safe read",
            intent=Intent(type=IntentType.READ, description="Read access"),
            risk=RiskAssessment(level=RiskLevel.LOW, score=0.1, reason="Low risk"),
            policy=PolicyResult(allowed=True, reason="Permitted"),
        )
        assert result.decision == GovernanceDecision.ALLOW
        assert result.intent.type == IntentType.READ
        assert result.risk.level == RiskLevel.LOW
