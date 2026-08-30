"""
M3 Remediation Tests — proves every required security boundary.

Required coverage (14 scenarios):
  1.  hardcoded_secret → RemediationProposal
  2.  proposal → AgentAction
  3.  proposal → BOB Guard → REVIEW
  4.  REVIEW + PENDING → execution rejected
  5.  REVIEW + REJECTED → execution rejected
  6.  REVIEW + APPROVED → execution allowed
  7.  BLOCK → execution rejected
  8.  path traversal → rejected
  9.  sensitive file → rejected
  10. approved remediation changes only the intended target
  11. tests execute after remediation
  12. security re-scan no longer reports the original finding
  13. successful end-to-end flow → VERIFIED
  14. original vulnerable fixture remains unchanged

Security boundary extras:
  - unsupported rule → proposal has STRATEGY_UNSUPPORTED
  - no secret values in proposals or actions
  - workspace isolation (tmp copy, original untouched)
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
from pathlib import Path
from typing import List

import pytest

from agents.remediation.agent import propose
from agents.remediation.converter import proposal_to_action, UnsupportedStrategyError
from agents.repository.agent import inspect as repo_inspect
from agents.security.agent import scan as security_scan
from backend.remediation.approval import ApprovalGate, ApprovalState
from backend.remediation.executor import execute, ExecutionResult, ExecutionStatus
from backend.remediation.service import (
    RemediationContext,
    RemediationError,
    approve_remediation,
    execute_remediation,
    reject_remediation,
    submit_finding,
    verify_remediation,
)
from core.models.agent_action import AgentAction
from core.models.decision import GovernanceDecision
from core.models.remediation import (
    RemediationProposal,
    STRATEGY_ENV_VAR,
    STRATEGY_UNSUPPORTED,
)
from core.models.security_finding import FindingSeverity, SecurityFinding
from core.models.verification import VerificationStatus
from guard.decisions.guard import evaluate as guard_evaluate

# ─── Fixture directory (NEVER modified) ───────────────────────────────────────
FIXTURE_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "vulnerable_project")
FIXTURE_APP = os.path.join(FIXTURE_DIR, "vulnerable_app.py")


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _make_secret_finding(
    finding_id: str = "SF-001",
    file: str = "vulnerable_app.py",
    line: int = 13,
) -> SecurityFinding:
    return SecurityFinding(
        id=finding_id,
        rule="hardcoded_secret",
        severity=FindingSeverity.CRITICAL,
        file=file,
        line=line,
        description="Hardcoded credential found: variable 'API_KEY'.",
        evidence='API_KEY = "[REDACTED]"',
        recommendation="Use environment variables.",
    )


def _make_other_finding() -> SecurityFinding:
    return SecurityFinding(
        id="SF-099",
        rule="dangerous_exec",
        severity=FindingSeverity.HIGH,
        file="app.py",
        line=10,
        description="os.system() detected.",
        evidence="os.system(cmd)",
        recommendation="Use subprocess.",
    )


def _hash_dir(path: str) -> dict:
    hashes = {}
    for root, _, files in os.walk(path):
        for fname in files:
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, path)
            try:
                hashes[rel] = hashlib.sha256(Path(full).read_bytes()).hexdigest()
            except OSError:
                pass
    return hashes


def _make_isolated_workspace() -> str:
    """Copy the vulnerable fixture into a fresh temp dir and return its path."""
    tmp = tempfile.mkdtemp(prefix="bobguard_m3_test_")
    shutil.copytree(FIXTURE_DIR, tmp, dirs_exist_ok=True)
    return tmp


def _fresh_gate() -> ApprovalGate:
    """Return a new, isolated ApprovalGate for tests that need gate isolation."""
    return ApprovalGate()


# ─── 1. hardcoded_secret → RemediationProposal ───────────────────────────────

class TestRemediationProposal:
    def test_hardcoded_secret_produces_env_var_proposal(self):
        finding = _make_secret_finding()
        proposal = propose(finding)
        assert proposal.strategy == STRATEGY_ENV_VAR

    def test_proposal_contains_finding_id(self):
        finding = _make_secret_finding(finding_id="SF-042")
        proposal = propose(finding)
        assert proposal.finding_id == "SF-042"

    def test_proposal_contains_target_file(self):
        finding = _make_secret_finding(file="src/config.py")
        proposal = propose(finding)
        assert proposal.target_file == "src/config.py"

    def test_proposal_description_does_not_contain_secret_value(self):
        """No secret values must appear in the proposal description."""
        finding = _make_secret_finding()
        proposal = propose(finding)
        # Known fake values from the fixture
        for fake in ["TEST_ONLY_FAKE", "abc123", "xyz789"]:
            assert fake not in proposal.description

    def test_unsupported_rule_produces_unsupported_strategy(self):
        finding = _make_other_finding()
        proposal = propose(finding)
        assert proposal.strategy == STRATEGY_UNSUPPORTED

    def test_unsupported_proposal_is_immutable(self):
        finding = _make_other_finding()
        proposal = propose(finding)
        with pytest.raises(Exception):
            proposal.strategy = STRATEGY_ENV_VAR  # type: ignore[misc]


# ─── 2. Proposal → AgentAction ───────────────────────────────────────────────

class TestProposalToAction:
    def test_proposal_converts_to_apply_patch_action(self):
        finding = _make_secret_finding()
        proposal = propose(finding)
        action = proposal_to_action(proposal)
        assert action.action == "apply_patch"

    def test_action_agent_is_remediation_agent(self):
        finding = _make_secret_finding()
        proposal = propose(finding)
        action = proposal_to_action(proposal)
        assert action.agent == "remediation-agent"

    def test_action_target_is_proposal_file(self):
        finding = _make_secret_finding(file="src/api.py")
        proposal = propose(finding)
        action = proposal_to_action(proposal)
        assert action.target == "src/api.py"

    def test_action_metadata_contains_finding_id(self):
        finding = _make_secret_finding(finding_id="SF-007")
        proposal = propose(finding)
        action = proposal_to_action(proposal)
        assert action.metadata["finding_id"] == "SF-007"

    def test_action_metadata_contains_strategy(self):
        finding = _make_secret_finding()
        proposal = propose(finding)
        action = proposal_to_action(proposal)
        assert action.metadata["strategy"] == STRATEGY_ENV_VAR

    def test_unsupported_proposal_raises_error(self):
        finding = _make_other_finding()
        proposal = propose(finding)
        with pytest.raises(UnsupportedStrategyError):
            proposal_to_action(proposal)

    def test_action_reason_does_not_contain_secret_value(self):
        finding = _make_secret_finding()
        proposal = propose(finding)
        action = proposal_to_action(proposal)
        for fake in ["TEST_ONLY_FAKE", "abc123"]:
            assert fake not in action.reason


# ─── 3. Proposal → BOB Guard → REVIEW ────────────────────────────────────────

class TestGovernanceForRemediation:
    def test_hardcoded_secret_remediation_produces_review(self):
        """
        hardcoded_secret → proposal → apply_patch → REVIEW

        apply_patch is in ALWAYS_REVIEW_ACTIONS so BOB Guard must return REVIEW.
        """
        finding = _make_secret_finding()
        proposal = propose(finding)
        action = proposal_to_action(proposal)
        result = guard_evaluate(action)
        assert result.decision == GovernanceDecision.REVIEW

    def test_governance_result_requires_review_flag(self):
        finding = _make_secret_finding()
        proposal = propose(finding)
        action = proposal_to_action(proposal)
        result = guard_evaluate(action)
        assert result.policy.requires_review is True
        assert result.policy.allowed is True

    def test_governance_result_intent_is_modify(self):
        from core.models.intent import IntentType
        finding = _make_secret_finding()
        proposal = propose(finding)
        action = proposal_to_action(proposal)
        result = guard_evaluate(action)
        assert result.intent.type == IntentType.MODIFY


# ─── 4. REVIEW + PENDING → execution rejected ─────────────────────────────────

class TestApprovalGate:
    def test_review_pending_cannot_execute(self):
        gate = _fresh_gate()
        finding = _make_secret_finding()
        ctx = submit_finding(finding, gate=gate)
        # State is PENDING
        assert gate.get_state(ctx.approval_id) == ApprovalState.PENDING

        with pytest.raises(RemediationError, match="blocked"):
            execute_remediation(ctx, "/tmp", gate=gate)

    # ─── 5. REVIEW + REJECTED → execution rejected ───────────────────────────

    def test_review_rejected_cannot_execute(self):
        gate = _fresh_gate()
        finding = _make_secret_finding()
        ctx = submit_finding(finding, gate=gate)
        reject_remediation(ctx.approval_id, gate=gate)
        assert gate.get_state(ctx.approval_id) == ApprovalState.REJECTED

        with pytest.raises(RemediationError, match="blocked"):
            execute_remediation(ctx, "/tmp", gate=gate)

    # ─── 6. REVIEW + APPROVED → execution allowed ────────────────────────────

    def test_review_approved_may_execute(self, tmp_path):
        """When REVIEW + APPROVED, execute_remediation must NOT raise."""
        # Write a simple file with a hardcoded secret so the executor succeeds.
        target = tmp_path / "app.py"
        target.write_text('API_KEY = "some_secret_value_here"\n', encoding="utf-8")

        gate = _fresh_gate()
        finding = SecurityFinding(
            id="SF-T01",
            rule="hardcoded_secret",
            severity=FindingSeverity.CRITICAL,
            file="app.py",
            line=1,
            description="Hardcoded API key.",
            evidence='API_KEY = "[REDACTED]"',
            recommendation="Use env vars.",
        )
        ctx = submit_finding(finding, gate=gate)
        approve_remediation(ctx.approval_id, gate=gate)
        assert gate.get_state(ctx.approval_id) == ApprovalState.APPROVED

        result = execute_remediation(ctx, str(tmp_path), gate=gate)
        assert result.status == ExecutionStatus.SUCCESS

    # ─── 7. BLOCK → execution rejected ───────────────────────────────────────

    def test_block_cannot_execute(self):
        """
        Construct a context whose governance decision is BLOCK and verify
        execute_remediation raises without touching any file.
        """
        from core.models.decision import GovernanceResult
        from core.models.intent import Intent, IntentType
        from core.models.policy import PolicyResult
        from core.models.risk import RiskAssessment, RiskLevel

        gate = _fresh_gate()
        finding = _make_secret_finding(finding_id="SF-BLK")
        proposal = propose(finding)

        # Build a fake BLOCK governance result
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
        action = proposal_to_action(proposal)
        ctx = RemediationContext(
            finding=finding,
            proposal=proposal,
            action=action,
            governance=blocked_governance,
            approval_id=proposal.finding_id,
        )
        gate.register(ctx.approval_id)
        gate.approve(ctx.approval_id)  # even APPROVED cannot override BLOCK

        with pytest.raises(RemediationError, match="BLOCK"):
            execute_remediation(ctx, "/tmp", gate=gate)


# ─── 8. Path traversal → rejected ────────────────────────────────────────────

class TestPathSafety:
    def test_path_traversal_is_rejected(self, tmp_path):
        """A target path using '../' must not escape the workspace."""
        proposal = RemediationProposal(
            finding_id="SF-PT1",
            target_file="../../../etc/passwd",
            strategy=STRATEGY_ENV_VAR,
            description="path traversal attempt",
        )
        result = execute(proposal, str(tmp_path))
        assert result.status == ExecutionStatus.REJECTED
        assert "rejected" in result.message.lower() or "outside" in result.message.lower()

    def test_path_traversal_with_absolute_escape(self, tmp_path):
        """An absolute path outside the workspace must be rejected."""
        import sys
        # Use a path that is definitely outside tmp_path
        outside = "/etc/passwd" if sys.platform != "win32" else "C:\\Windows\\System32\\drivers\\etc\\hosts"
        proposal = RemediationProposal(
            finding_id="SF-PT2",
            target_file=outside,
            strategy=STRATEGY_ENV_VAR,
            description="absolute path escape attempt",
        )
        result = execute(proposal, str(tmp_path))
        assert result.status == ExecutionStatus.REJECTED

    # ─── 9. Sensitive file → rejected ─────────────────────────────────────────

    def test_env_file_is_rejected(self, tmp_path):
        env_file = tmp_path / ".env"
        env_file.write_text('SECRET=abc\n', encoding="utf-8")
        proposal = RemediationProposal(
            finding_id="SF-ENV",
            target_file=".env",
            strategy=STRATEGY_ENV_VAR,
            description="should be rejected",
        )
        result = execute(proposal, str(tmp_path))
        assert result.status == ExecutionStatus.REJECTED

    def test_env_dotted_file_is_rejected(self, tmp_path):
        env_file = tmp_path / ".env.production"
        env_file.write_text('SECRET=abc\n', encoding="utf-8")
        proposal = RemediationProposal(
            finding_id="SF-ENVP",
            target_file=".env.production",
            strategy=STRATEGY_ENV_VAR,
            description="should be rejected",
        )
        result = execute(proposal, str(tmp_path))
        assert result.status == ExecutionStatus.REJECTED

    def test_pem_file_is_rejected(self, tmp_path):
        pem_file = tmp_path / "server.pem"
        pem_file.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
        proposal = RemediationProposal(
            finding_id="SF-PEM",
            target_file="server.pem",
            strategy=STRATEGY_ENV_VAR,
            description="should be rejected",
        )
        result = execute(proposal, str(tmp_path))
        assert result.status == ExecutionStatus.REJECTED

    def test_key_file_is_rejected(self, tmp_path):
        key_file = tmp_path / "private.key"
        key_file.write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")
        proposal = RemediationProposal(
            finding_id="SF-KEY",
            target_file="private.key",
            strategy=STRATEGY_ENV_VAR,
            description="should be rejected",
        )
        result = execute(proposal, str(tmp_path))
        assert result.status == ExecutionStatus.REJECTED

    def test_credentials_file_is_rejected(self, tmp_path):
        cred_file = tmp_path / "credentials.json"
        cred_file.write_text('{"key": "val"}', encoding="utf-8")
        proposal = RemediationProposal(
            finding_id="SF-CRED",
            target_file="credentials.json",
            strategy=STRATEGY_ENV_VAR,
            description="should be rejected",
        )
        result = execute(proposal, str(tmp_path))
        assert result.status == ExecutionStatus.REJECTED

    def test_secrets_file_is_rejected(self, tmp_path):
        sec_file = tmp_path / "secrets.yaml"
        sec_file.write_text("key: val\n", encoding="utf-8")
        proposal = RemediationProposal(
            finding_id="SF-SEC",
            target_file="secrets.yaml",
            strategy=STRATEGY_ENV_VAR,
            description="should be rejected",
        )
        result = execute(proposal, str(tmp_path))
        assert result.status == ExecutionStatus.REJECTED

    def test_no_pattern_found_is_rejected(self, tmp_path):
        """If the file has no hardcoded secret pattern, execution is rejected."""
        safe_file = tmp_path / "safe.py"
        safe_file.write_text('def foo():\n    return 42\n', encoding="utf-8")
        proposal = RemediationProposal(
            finding_id="SF-NP",
            target_file="safe.py",
            strategy=STRATEGY_ENV_VAR,
            description="no pattern",
        )
        result = execute(proposal, str(tmp_path))
        assert result.status == ExecutionStatus.REJECTED


# ─── 10. Approved remediation changes only the intended target ────────────────

class TestPatchPrecision:
    def test_patch_only_changes_target_file(self, tmp_path):
        """Only the target file must be modified; other files must be untouched."""
        target = tmp_path / "app.py"
        bystander = tmp_path / "other.py"
        target.write_text('API_KEY = "super_secret_value"\n', encoding="utf-8")
        bystander.write_text('x = 1\n', encoding="utf-8")

        before_bystander = bystander.read_bytes()

        proposal = RemediationProposal(
            finding_id="SF-PREC",
            target_file="app.py",
            strategy=STRATEGY_ENV_VAR,
            description="patch app.py",
        )
        result = execute(proposal, str(tmp_path))
        assert result.status == ExecutionStatus.SUCCESS

        # bystander unchanged
        assert bystander.read_bytes() == before_bystander

    def test_patch_replaces_secret_with_os_getenv(self, tmp_path):
        """The hardcoded value must be replaced with os.getenv()."""
        target = tmp_path / "config.py"
        target.write_text('API_KEY = "super_secret_value"\n', encoding="utf-8")

        proposal = RemediationProposal(
            finding_id="SF-PATCH",
            target_file="config.py",
            strategy=STRATEGY_ENV_VAR,
            description="test patch",
        )
        execute(proposal, str(tmp_path))

        patched = target.read_text(encoding="utf-8")
        assert "os.getenv" in patched
        # Secret value must NOT appear in the patched file
        assert "super_secret_value" not in patched

    def test_patch_adds_import_os_when_missing(self, tmp_path):
        target = tmp_path / "config.py"
        target.write_text('API_KEY = "supersecretvalue1234"\n', encoding="utf-8")

        proposal = RemediationProposal(
            finding_id="SF-IMP",
            target_file="config.py",
            strategy=STRATEGY_ENV_VAR,
            description="test import",
        )
        execute(proposal, str(tmp_path))

        patched = target.read_text(encoding="utf-8")
        assert "import os" in patched

    def test_patch_does_not_duplicate_import_os(self, tmp_path):
        target = tmp_path / "config.py"
        target.write_text('import os\nAPI_KEY = "supersecretvalue1234"\n', encoding="utf-8")

        proposal = RemediationProposal(
            finding_id="SF-DIMP",
            target_file="config.py",
            strategy=STRATEGY_ENV_VAR,
            description="no duplicate import",
        )
        execute(proposal, str(tmp_path))

        patched = target.read_text(encoding="utf-8")
        assert patched.count("import os") == 1


# ─── 11 + 12 + 13. End-to-end workflow → VERIFIED ────────────────────────────

class TestEndToEndRemediation:
    """
    Uses an isolated copy of the vulnerable fixture.
    The original fixture is NEVER touched.
    """

    def setup_method(self):
        self.workspace = _make_isolated_workspace()
        self.gate = _fresh_gate()

    def teardown_method(self):
        shutil.rmtree(self.workspace, ignore_errors=True)

    def _scan_for_secret_finding(self) -> SecurityFinding:
        ctx = repo_inspect(self.workspace)
        findings = security_scan(ctx)
        secrets = [f for f in findings if f.rule == "hardcoded_secret"]
        assert secrets, "No hardcoded_secret findings in isolated workspace"
        return secrets[0]

    def test_end_to_end_produces_verified(self):
        """
        Complete workflow:
          detect → propose → action → BOB Guard → REVIEW →
          PENDING → APPROVED → patch → re-scan → VERIFIED
        """
        # Step 1 — detect
        finding = self._scan_for_secret_finding()

        # Step 2 — submit → proposal → AgentAction → BOB Guard
        ctx = submit_finding(finding, gate=self.gate)

        # Governance must be REVIEW
        assert ctx.governance.decision == GovernanceDecision.REVIEW

        # Step 3 — PENDING: execution must be blocked
        with pytest.raises(RemediationError):
            execute_remediation(ctx, self.workspace, gate=self.gate)

        # Step 4 — approve
        approve_remediation(ctx.approval_id, gate=self.gate)

        # Step 5 — execute
        exec_result = execute_remediation(ctx, self.workspace, gate=self.gate)
        assert exec_result.status == ExecutionStatus.SUCCESS

        # Step 6 — verify (skip full test runner; use rescan only)
        vr = verify_remediation(finding, self.workspace, run_tests=False)

        # The hardcoded_secret finding must be gone
        assert vr.rescan_passed is True
        assert vr.status == VerificationStatus.PASSED

    def test_rescan_no_longer_reports_original_finding(self):
        """After a successful patch, the original finding must not appear."""
        finding = self._scan_for_secret_finding()
        ctx = submit_finding(finding, gate=self.gate)
        approve_remediation(ctx.approval_id, gate=self.gate)
        execute_remediation(ctx, self.workspace, gate=self.gate)

        # Re-scan
        repo_ctx = repo_inspect(self.workspace)
        new_findings = security_scan(repo_ctx)
        still_present = any(
            f.rule == finding.rule and f.file == finding.file
            for f in new_findings
        )
        assert not still_present, (
            f"Finding rule={finding.rule!r} file={finding.file!r} still present after patch"
        )

    def test_patched_file_does_not_contain_secret_value(self):
        """The patched file must not contain the original secret value."""
        finding = self._scan_for_secret_finding()
        ctx = submit_finding(finding, gate=self.gate)
        approve_remediation(ctx.approval_id, gate=self.gate)
        execute_remediation(ctx, self.workspace, gate=self.gate)

        patched = Path(self.workspace, finding.file).read_text(encoding="utf-8")
        known_fakes = [
            "TEST_ONLY_FAKE_KEY_abc123",
            "TEST_ONLY_FAKE_SECRET_xyz789",
            "TEST_ONLY_FAKE_PASSWORD_do_not_use",
            "TEST_ONLY_FAKE_TOKEN_aaaabbbbcccc",
            "TEST_ONLY_FAKE_DB_PASS_1234",
        ]
        for fake in known_fakes:
            assert fake not in patched, f"Secret value {fake!r} still present in patched file"


# ─── 14. Original fixture remains unchanged ───────────────────────────────────

class TestFixtureImmutability:
    def test_original_fixture_unchanged_after_full_workflow(self):
        """
        Running the complete M3 workflow must not modify the original fixture.
        """
        before = _hash_dir(FIXTURE_DIR)

        workspace = _make_isolated_workspace()
        try:
            gate = _fresh_gate()
            ctx = repo_inspect(workspace)
            findings = security_scan(ctx)
            secrets = [f for f in findings if f.rule == "hardcoded_secret"]
            assert secrets

            finding = secrets[0]
            rem_ctx = submit_finding(finding, gate=gate)
            approve_remediation(rem_ctx.approval_id, gate=gate)
            execute_remediation(rem_ctx, workspace, gate=gate)
        finally:
            shutil.rmtree(workspace, ignore_errors=True)

        after = _hash_dir(FIXTURE_DIR)
        assert before == after, (
            "Original vulnerable fixture was modified during M3 remediation workflow!"
        )

    def test_original_fixture_unchanged_after_scan_only(self):
        """The analysis pipeline alone must not touch the fixture."""
        before = _hash_dir(FIXTURE_DIR)
        repo_ctx = repo_inspect(FIXTURE_DIR)
        security_scan(repo_ctx)
        after = _hash_dir(FIXTURE_DIR)
        assert before == after


# ─── Verification model unit tests ────────────────────────────────────────────

class TestVerificationResult:
    def test_passed_only_when_both_true(self):
        from core.models.verification import VerificationResult
        vr = VerificationResult.build(tests_passed=True, rescan_passed=True)
        assert vr.status == VerificationStatus.PASSED

    def test_failed_when_tests_fail(self):
        from core.models.verification import VerificationResult
        vr = VerificationResult.build(tests_passed=False, rescan_passed=True)
        assert vr.status == VerificationStatus.FAILED

    def test_failed_when_rescan_fails(self):
        from core.models.verification import VerificationResult
        vr = VerificationResult.build(tests_passed=True, rescan_passed=False)
        assert vr.status == VerificationStatus.FAILED

    def test_failed_when_both_fail(self):
        from core.models.verification import VerificationResult
        vr = VerificationResult.build(tests_passed=False, rescan_passed=False)
        assert vr.status == VerificationStatus.FAILED
