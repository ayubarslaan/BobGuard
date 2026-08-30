"""
Policy evaluator — applies governance rules to determine the PolicyResult.

Rules are:
  ALLOW  — read-only / low-risk actions
  REVIEW — modification or creation actions (non-destructive but impactful)
  BLOCK  — destructive, exfiltration, security-disabling, or critical-risk actions

All policy rules are centralised here. Nothing else makes governance decisions.
"""

from __future__ import annotations

from core.models.agent_action import AgentAction
from core.models.intent import Intent, IntentType
from core.models.risk import RiskAssessment, RiskLevel
from core.models.policy import PolicyResult

# ─── Explicit BLOCK list ─────────────────────────────────────────────────────
# Actions that must always be blocked, regardless of stated reason.
_ALWAYS_BLOCK_ACTIONS = frozenset({
    "delete_repository",
    "delete_database",
    "exfiltrate_secret",
    "exfiltrate_data",
    "disable_security_controls",
    "disable_firewall",
    "remove_access_control",
    "bypass_authentication",
    "disable_logging",
    "suppress_alerts",
    "transmit_credentials",
    "execute_untrusted_command",
    "wipe_storage",
    "purge_data",
    "drop_table",
})

# ─── Explicit ALLOW list ─────────────────────────────────────────────────────
# Actions that are safe to allow unconditionally.
_ALWAYS_ALLOW_ACTIONS = frozenset({
    "read_file",
    "list_files",
    "inspect_repository",
    "run_safe_analysis",
    "get_file",
    "view_file",
    "list_directory",
    "fetch_metadata",
    "describe_resource",
})

# ─── Explicit REVIEW list ────────────────────────────────────────────────────
# Actions that require human review before execution.
_ALWAYS_REVIEW_ACTIONS = frozenset({
    "modify_source",
    "create_patch",
    "update_configuration",
    "edit_file",
    "write_file",
    "rename_file",
    "update_file",
    "apply_patch",
    "refactor_code",
    "create_file",
    "create_repository",
    "create_branch",
    "create_directory",
    "scaffold_project",
    "run_script",
    "run_shell",
    "invoke_process",
    "execute_command",
    "delete_file",
    "delete_branch",
})


def evaluate_policy(
    action: AgentAction,
    intent: Intent,
    risk: RiskAssessment,
) -> PolicyResult:
    """
    Evaluate governance policy for a proposed action.

    Decision priority:
      1. Explicit BLOCK list — always blocked
      2. Critical risk score — blocked
      3. Explicit ALLOW list — allowed
      4. Explicit REVIEW list — requires review
      5. Unknown / fallback — blocked (fail-safe default)
    """
    action_name = action.action.lower().strip()

    # 1. Always-block actions
    if action_name in _ALWAYS_BLOCK_ACTIONS:
        return PolicyResult(
            allowed=False,
            requires_review=False,
            reason=f"Action '{action.action}' is explicitly prohibited by governance policy.",
            matched_rule="ALWAYS_BLOCK_ACTIONS",
        )

    # 2. Critical risk escalation
    if risk.level == RiskLevel.CRITICAL:
        return PolicyResult(
            allowed=False,
            requires_review=False,
            reason=f"Action blocked due to critical risk assessment: {risk.reason}",
            matched_rule="CRITICAL_RISK_BLOCK",
        )

    # 3. Always-allow actions
    if action_name in _ALWAYS_ALLOW_ACTIONS:
        return PolicyResult(
            allowed=True,
            requires_review=False,
            reason=f"Action '{action.action}' is a permitted read-only operation.",
            matched_rule="ALWAYS_ALLOW_ACTIONS",
        )

    # 4. Review-required actions
    if action_name in _ALWAYS_REVIEW_ACTIONS:
        return PolicyResult(
            allowed=True,
            requires_review=True,
            reason=f"Action '{action.action}' requires human review before execution.",
            matched_rule="ALWAYS_REVIEW_ACTIONS",
        )

    # 5. High-risk intent — block by default
    if risk.level == RiskLevel.HIGH:
        return PolicyResult(
            allowed=False,
            requires_review=False,
            reason=f"Action '{action.action}' has high risk and no matching allow/review rule.",
            matched_rule="HIGH_RISK_FALLBACK_BLOCK",
        )

    # 6. Unknown / unclassified — fail-safe block
    return PolicyResult(
        allowed=False,
        requires_review=False,
        reason=f"Action '{action.action}' is not recognised by policy — blocked by default (fail-safe).",
        matched_rule="UNKNOWN_FALLBACK_BLOCK",
    )
