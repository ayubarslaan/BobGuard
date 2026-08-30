"""
M4 Governance Control Plane Tests

Verifies the M4 API surface (dashboard, remediations list, single remediation
state, UI endpoint) and the security invariants:

 1.  Dashboard data loads (GET /dashboard returns 200 + correct shape)
 2.  Empty dashboard returns zeros
 3.  Findings render after a submit
 4.  Backend governance decision is exposed (never duplicated in frontend)
 5.  Approval via POST /remediation → visible in GET /remediations/{id}
 6.  Rejection via POST /remediation → visible in GET /remediations/{id}
 7.  Execution state updates in GET /remediations/{id}
 8.  Verification state updates in GET /remediations/{id}
 9.  BLOCK cannot be overridden by approval
10.  Secrets remain redacted in all M4 responses
11.  GET /remediations/{id} returns 404 for unknown id
12.  UI endpoint returns 200 + HTML
13.  API error (invalid operation) returns 422

All tests use isolated gate state to avoid cross-test contamination.
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from backend.api.routes import app, _pending_contexts, _execution_results, _verification_results
from backend.remediation.approval import ApprovalGate, ApprovalState
from core.models.decision import GovernanceDecision, GovernanceResult
from core.models.intent import Intent, IntentType
from core.models.policy import PolicyResult
from core.models.risk import RiskAssessment, RiskLevel
from core.models.remediation import STRATEGY_ENV_VAR
from core.models.security_finding import FindingSeverity, SecurityFinding

client = TestClient(app)

# ─── Helpers ──────────────────────────────────────────────────────────────────

_FINDING_PAYLOAD = {
    "operation": "submit",
    "workspace": ".",
    "finding": {
        "finding_id": "SF-M4-001",
        "rule": "hardcoded_secret",
        "severity": "CRITICAL",
        "file": "app.py",
        "line": 5,
        "description": "Hardcoded credential found: variable 'API_KEY'.",
        "evidence": 'API_KEY = "[REDACTED]"',
        "recommendation": "Use environment variables.",
    },
}


def _fresh_gate() -> ApprovalGate:
    return ApprovalGate()


def _submit_with_isolated_gate(finding_payload: dict) -> tuple[str, ApprovalGate]:
    """
    Submit a finding using a fresh gate, inject the context into the shared
    _pending_contexts store (as the routes module does), and return the
    approval_id and the gate.
    """
    from backend.remediation.service import submit_finding
    from core.models.security_finding import FindingSeverity, SecurityFinding

    fp = finding_payload["finding"]
    finding = SecurityFinding(
        id=fp["finding_id"],
        rule=fp["rule"],
        severity=FindingSeverity(fp["severity"]),
        file=fp["file"],
        line=fp["line"],
        description=fp["description"],
        evidence=fp["evidence"],
        recommendation=fp["recommendation"],
    )
    gate = _fresh_gate()
    ctx = submit_finding(finding, gate=gate)
    _pending_contexts[ctx.approval_id] = ctx
    return ctx.approval_id, gate


# ─── Fixtures / teardown ──────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def isolate_state():
    """
    Clear the in-memory stores before and after each M4 test so tests
    do not interfere with one another.
    """
    _pending_contexts.clear()
    _execution_results.clear()
    _verification_results.clear()
    yield
    _pending_contexts.clear()
    _execution_results.clear()
    _verification_results.clear()


# ─── 1. Dashboard data loads ──────────────────────────────────────────────────

class TestDashboardEndpoint:
    def test_dashboard_returns_200(self):
        response = client.get("/dashboard")
        assert response.status_code == 200

    def test_dashboard_has_required_fields(self):
        response = client.get("/dashboard")
        data = response.json()
        required = {
            "total_findings", "critical_findings", "high_findings",
            "pending_approvals", "approved", "rejected",
            "blocked_by_governance", "allow_decisions", "review_decisions",
            "block_decisions", "total_remediations",
        }
        assert required.issubset(set(data.keys()))

    # ─── 2. Empty dashboard returns zeros ────────────────────────────────────

    def test_empty_dashboard_is_all_zeros(self):
        response = client.get("/dashboard")
        data = response.json()
        assert data["total_findings"] == 0
        assert data["critical_findings"] == 0
        assert data["pending_approvals"] == 0
        assert data["blocked_by_governance"] == 0

    def test_dashboard_counts_after_submit(self):
        """After one CRITICAL submission, counters should update."""
        approval_id, gate = _submit_with_isolated_gate(_FINDING_PAYLOAD)
        # Patch the module-level gate so /dashboard uses our gate
        with patch("backend.api.routes.get_gate", return_value=gate):
            response = client.get("/dashboard")
        data = response.json()
        assert data["total_findings"] == 1
        assert data["critical_findings"] == 1
        assert data["review_decisions"] == 1   # hardcoded_secret → REVIEW


# ─── 3. Findings render after submit ─────────────────────────────────────────

class TestRemediationsListEndpoint:
    def test_empty_list_returns_200(self):
        response = client.get("/remediations")
        assert response.status_code == 200
        assert response.json() == []

    def test_submitted_finding_appears_in_list(self):
        approval_id, gate = _submit_with_isolated_gate(_FINDING_PAYLOAD)
        with patch("backend.api.routes.get_gate", return_value=gate):
            response = client.get("/remediations")
        assert response.status_code == 200
        items = response.json()
        assert len(items) == 1
        assert items[0]["finding_id"] == "SF-M4-001"
        assert items[0]["finding_rule"] == "hardcoded_secret"
        assert items[0]["finding_severity"] == "CRITICAL"

    # ─── 4. Backend governance decision is exposed ────────────────────────────

    def test_governance_decision_from_backend_is_present(self):
        """The governance decision must come from the backend — never be None."""
        approval_id, gate = _submit_with_isolated_gate(_FINDING_PAYLOAD)
        with patch("backend.api.routes.get_gate", return_value=gate):
            response = client.get("/remediations")
        item = response.json()[0]
        assert item["governance_decision"] in ("ALLOW", "REVIEW", "BLOCK")
        assert item["governance_reason"]  # must be non-empty

    def test_governance_detail_present_in_single_state(self):
        approval_id, gate = _submit_with_isolated_gate(_FINDING_PAYLOAD)
        with patch("backend.api.routes.get_gate", return_value=gate):
            response = client.get(f"/remediations/{approval_id}")
        data = response.json()
        assert "governance_intent" in data
        assert "governance_risk" in data
        assert "governance_policy" in data
        assert data["governance_intent"]["type"]   # non-empty
        assert "level" in data["governance_risk"]


# ─── 5. Approval updates state ────────────────────────────────────────────────

class TestApprovalInUI:
    def test_approve_via_api_reflects_in_state(self):
        approval_id, gate = _submit_with_isolated_gate(_FINDING_PAYLOAD)
        # Approve using the existing remediation endpoint
        with patch("backend.api.routes.get_gate", return_value=gate):
            resp = client.post("/remediation", json={
                "operation": "approve",
                "workspace": ".",
                "approval_id": approval_id,
            })
        assert resp.status_code == 200
        assert resp.json()["approval_state"] == "APPROVED"

        # Verify the state endpoint reflects the change
        with patch("backend.api.routes.get_gate", return_value=gate):
            state_resp = client.get(f"/remediations/{approval_id}")
        assert state_resp.json()["approval_state"] == "APPROVED"

    # ─── 6. Rejection updates state ──────────────────────────────────────────

    def test_reject_via_api_reflects_in_state(self):
        approval_id, gate = _submit_with_isolated_gate(_FINDING_PAYLOAD)
        with patch("backend.api.routes.get_gate", return_value=gate):
            resp = client.post("/remediation", json={
                "operation": "reject",
                "workspace": ".",
                "approval_id": approval_id,
            })
        assert resp.status_code == 200
        assert resp.json()["approval_state"] == "REJECTED"

        with patch("backend.api.routes.get_gate", return_value=gate):
            state_resp = client.get(f"/remediations/{approval_id}")
        assert state_resp.json()["approval_state"] == "REJECTED"


# ─── 7. Execution state updates ──────────────────────────────────────────────

class TestExecutionStateInUI:
    def test_execution_status_visible_after_execute(self, tmp_path):
        """After execute, the execution_status must appear in the state endpoint."""
        # Write a file with a hardcoded secret
        target = tmp_path / "app.py"
        target.write_text('API_KEY = "some_secret_value_here"\n', encoding="utf-8")

        finding = SecurityFinding(
            id="SF-M4-EXEC",
            rule="hardcoded_secret",
            severity=FindingSeverity.CRITICAL,
            file="app.py",
            line=1,
            description="Hardcoded API key.",
            evidence='API_KEY = "[REDACTED]"',
            recommendation="Use env vars.",
        )
        from backend.remediation.service import submit_finding
        gate = _fresh_gate()
        ctx = submit_finding(finding, gate=gate)
        _pending_contexts[ctx.approval_id] = ctx
        gate.approve(ctx.approval_id)

        with patch("backend.api.routes.get_gate", return_value=gate):
            exec_resp = client.post("/remediation", json={
                "operation": "execute",
                "workspace": str(tmp_path),
                "approval_id": ctx.approval_id,
            })
        assert exec_resp.status_code == 200

        with patch("backend.api.routes.get_gate", return_value=gate):
            state_resp = client.get(f"/remediations/{ctx.approval_id}")
        state = state_resp.json()
        assert state["execution_status"] is not None
        assert state["execution_status"] in ("SUCCESS", "REJECTED", "ERROR")


# ─── 8. Verification state updates ───────────────────────────────────────────

class TestVerificationStateInUI:
    def test_verification_status_visible_after_verify(self, tmp_path):
        """After verify, the verification_status must appear in the state endpoint."""
        target = tmp_path / "app.py"
        target.write_text('API_KEY = "some_secret_value_here"\n', encoding="utf-8")

        finding = SecurityFinding(
            id="SF-M4-VERIFY",
            rule="hardcoded_secret",
            severity=FindingSeverity.CRITICAL,
            file="app.py",
            line=1,
            description="Hardcoded API key.",
            evidence='API_KEY = "[REDACTED]"',
            recommendation="Use env vars.",
        )
        from backend.remediation.service import submit_finding
        gate = _fresh_gate()
        ctx = submit_finding(finding, gate=gate)
        _pending_contexts[ctx.approval_id] = ctx
        gate.approve(ctx.approval_id)

        with patch("backend.api.routes.get_gate", return_value=gate):
            client.post("/remediation", json={
                "operation": "execute",
                "workspace": str(tmp_path),
                "approval_id": ctx.approval_id,
            })
            verify_resp = client.post("/remediation", json={
                "operation": "verify",
                "workspace": str(tmp_path),
                "approval_id": ctx.approval_id,
            })
        assert verify_resp.status_code == 200

        with patch("backend.api.routes.get_gate", return_value=gate):
            state_resp = client.get(f"/remediations/{ctx.approval_id}")
        state = state_resp.json()
        assert state["verification_status"] is not None
        assert state["verification_status"] in ("PASSED", "FAILED")


# ─── 9. BLOCK cannot be overridden ───────────────────────────────────────────

class TestBlockInvariantInUI:
    def test_block_approval_still_shows_block(self):
        """
        Even when the gate is approved, a BLOCK governance decision must
        remain BLOCK. The state endpoint must expose decision=BLOCK regardless
        of approval state.
        """
        from backend.remediation.service import RemediationContext, submit_finding
        from agents.remediation.agent import propose
        from agents.remediation.converter import proposal_to_action

        finding = SecurityFinding(
            id="SF-M4-BLK",
            rule="hardcoded_secret",
            severity=FindingSeverity.CRITICAL,
            file="app.py",
            line=1,
            description="test",
            evidence='API_KEY = "[REDACTED]"',
            recommendation="Use env vars.",
        )
        proposal = propose(finding)
        action = proposal_to_action(proposal)

        blocked_governance = GovernanceResult(
            decision=GovernanceDecision.BLOCK,
            reason="Blocked by policy.",
            intent=Intent(type=IntentType.MODIFY, description="test"),
            risk=RiskAssessment(level=RiskLevel.CRITICAL, score=1.0, reason="test"),
            policy=PolicyResult(
                allowed=False,
                requires_review=False,
                reason="Explicitly blocked.",
                matched_rule="TEST_BLOCK",
            ),
        )

        gate = _fresh_gate()
        ctx = RemediationContext(
            finding=finding,
            proposal=proposal,
            action=action,
            governance=blocked_governance,
            approval_id="SF-M4-BLK",
        )
        gate.register(ctx.approval_id)
        gate.approve(ctx.approval_id)   # APPROVED but governance is BLOCK
        _pending_contexts[ctx.approval_id] = ctx

        with patch("backend.api.routes.get_gate", return_value=gate):
            state_resp = client.get(f"/remediations/{ctx.approval_id}")
        state = state_resp.json()
        # Governance decision must remain BLOCK regardless of approval state
        assert state["governance_decision"] == "BLOCK"
        assert state["approval_state"] == "APPROVED"  # gate says APPROVED...

        # ...but execute must still be blocked
        with patch("backend.api.routes.get_gate", return_value=gate):
            exec_resp = client.post("/remediation", json={
                "operation": "execute",
                "workspace": ".",
                "approval_id": ctx.approval_id,
            })
        # 403 because governance is BLOCK
        assert exec_resp.status_code == 403
        assert "BLOCK" in exec_resp.json()["detail"]


# ─── 10. Secrets remain redacted ─────────────────────────────────────────────

class TestSecretRedactionInUI:
    def test_evidence_is_redacted_in_list(self):
        """The evidence field in /remediations must never contain real secret values."""
        approval_id, gate = _submit_with_isolated_gate(_FINDING_PAYLOAD)
        with patch("backend.api.routes.get_gate", return_value=gate):
            response = client.get("/remediations")
        item = response.json()[0]
        evidence = item["finding_evidence"]
        # The fixture uses [REDACTED] in evidence — real values must not appear
        for forbidden in ["some_secret", "abc123", "xyz789", "password123"]:
            assert forbidden not in evidence.lower()
        assert "[REDACTED]" in evidence or evidence == ""  # must be redacted

    def test_evidence_is_redacted_in_single_state(self):
        approval_id, gate = _submit_with_isolated_gate(_FINDING_PAYLOAD)
        with patch("backend.api.routes.get_gate", return_value=gate):
            response = client.get(f"/remediations/{approval_id}")
        evidence = response.json()["finding_evidence"]
        for forbidden in ["some_secret", "abc123", "xyz789", "password123"]:
            assert forbidden not in evidence.lower()


# ─── 11. 404 for unknown id ───────────────────────────────────────────────────

class TestRemediationNotFound:
    def test_unknown_approval_id_returns_404(self):
        response = client.get("/remediations/does-not-exist")
        assert response.status_code == 404

    def test_404_detail_mentions_approval_id(self):
        response = client.get("/remediations/no-such-id")
        assert "no-such-id" in response.json()["detail"]


# ─── 12. UI endpoint returns HTML ────────────────────────────────────────────

class TestGovernanceUI:
    def test_ui_returns_200(self):
        response = client.get("/ui")
        assert response.status_code == 200

    def test_ui_returns_html(self):
        response = client.get("/ui")
        assert "text/html" in response.headers.get("content-type", "")

    def test_ui_contains_bobguard_title(self):
        response = client.get("/ui")
        assert "BobGuard" in response.text

    def test_ui_contains_governance_reference(self):
        response = client.get("/ui")
        assert "Governance" in response.text

    def test_ui_communicates_block_invariant(self):
        """The UI must display the BLOCK override invariant."""
        response = client.get("/ui")
        assert "BLOCK" in response.text


# ─── 13. API error handling ───────────────────────────────────────────────────

class TestAPIErrorHandling:
    def test_invalid_operation_returns_422(self):
        response = client.post("/remediation", json={
            "operation": "fly_to_moon",
            "workspace": ".",
        })
        assert response.status_code == 422

    def test_approve_unknown_id_returns_404(self):
        response = client.post("/remediation", json={
            "operation": "approve",
            "workspace": ".",
            "approval_id": "does-not-exist",
        })
        assert response.status_code == 404

    def test_reject_unknown_id_returns_404(self):
        response = client.post("/remediation", json={
            "operation": "reject",
            "workspace": ".",
            "approval_id": "does-not-exist",
        })
        assert response.status_code == 404

    def test_submit_without_finding_returns_422(self):
        response = client.post("/remediation", json={
            "operation": "submit",
            "workspace": ".",
        })
        assert response.status_code == 422
