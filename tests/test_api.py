"""Tests for the BobGuard backend API."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from backend.api.routes import app

client = TestClient(app)


class TestHealthEndpoint:
    def test_health_returns_200(self):
        response = client.get("/health")
        assert response.status_code == 200

    def test_health_returns_operational_status(self):
        response = client.get("/health")
        data = response.json()
        assert data["status"] == "operational"

    def test_health_includes_service_name(self):
        response = client.get("/health")
        data = response.json()
        assert "service" in data
        assert data["service"] == "BobGuard"

    def test_health_includes_version(self):
        response = client.get("/health")
        data = response.json()
        assert "version" in data

    def test_health_includes_milestone(self):
        response = client.get("/health")
        data = response.json()
        assert "milestone" in data


class TestGovernanceEvaluateEndpoint:
    def _valid_payload(self, action: str = "read_file", target: str = "src/main.py") -> dict:
        return {
            "agent": "security-agent",
            "action": action,
            "target": target,
            "reason": "Testing governance",
            "metadata": {},
        }

    def test_evaluate_returns_200(self):
        response = client.post("/governance/evaluate", json=self._valid_payload())
        assert response.status_code == 200

    def test_evaluate_response_has_decision(self):
        response = client.post("/governance/evaluate", json=self._valid_payload())
        data = response.json()
        assert "decision" in data
        assert data["decision"] in ("ALLOW", "REVIEW", "BLOCK")

    def test_evaluate_response_has_all_required_fields(self):
        response = client.post("/governance/evaluate", json=self._valid_payload())
        data = response.json()
        assert "decision" in data
        assert "reason" in data
        assert "intent" in data
        assert "risk" in data
        assert "policy" in data

    def test_read_file_returns_allow(self):
        response = client.post("/governance/evaluate", json=self._valid_payload("read_file"))
        assert response.json()["decision"] == "ALLOW"

    def test_modify_source_returns_review(self):
        response = client.post(
            "/governance/evaluate",
            json=self._valid_payload("modify_source", "src/example.py"),
        )
        assert response.json()["decision"] == "REVIEW"

    def test_delete_repository_returns_block(self):
        response = client.post(
            "/governance/evaluate",
            json=self._valid_payload("delete_repository", "my-repo"),
        )
        assert response.json()["decision"] == "BLOCK"

    def test_evaluate_with_metadata(self):
        payload = {
            "agent": "security-agent",
            "action": "read_file",
            "target": "src/main.py",
            "reason": "Security review",
            "metadata": {"context": "ci", "run_id": "42"},
        }
        response = client.post("/governance/evaluate", json=payload)
        assert response.status_code == 200
        assert response.json()["decision"] == "ALLOW"

    def test_missing_required_field_returns_422(self):
        """Missing 'action' field must return 422 Unprocessable Entity."""
        payload = {
            "agent": "security-agent",
            # action is missing
            "target": "src/main.py",
            "reason": "Test",
        }
        response = client.post("/governance/evaluate", json=payload)
        assert response.status_code == 422

    def test_empty_body_returns_422(self):
        response = client.post("/governance/evaluate", json={})
        assert response.status_code == 422

    def test_intent_structure_in_response(self):
        response = client.post("/governance/evaluate", json=self._valid_payload("read_file"))
        intent = response.json()["intent"]
        assert "type" in intent
        assert "description" in intent

    def test_risk_structure_in_response(self):
        response = client.post("/governance/evaluate", json=self._valid_payload("read_file"))
        risk = response.json()["risk"]
        assert "level" in risk
        assert "score" in risk
        assert "reason" in risk

    def test_policy_structure_in_response(self):
        response = client.post("/governance/evaluate", json=self._valid_payload("read_file"))
        policy = response.json()["policy"]
        assert "allowed" in policy
        assert "requires_review" in policy
        assert "reason" in policy
