"""
Risk assessor — maps intent type to a quantified risk assessment.

Deterministic. No LLM. Based solely on IntentType and known high-risk action names.
"""

from __future__ import annotations

from core.models.agent_action import AgentAction
from core.models.intent import Intent, IntentType
from core.models.risk import RiskAssessment, RiskLevel

# Known critical-risk actions regardless of intent bucket
_CRITICAL_ACTIONS = frozenset({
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

# Intent-level default risk mapping
_INTENT_RISK: dict[IntentType, tuple[RiskLevel, float, str]] = {
    IntentType.READ: (
        RiskLevel.LOW,
        0.1,
        "Read-only actions have minimal impact on system state.",
    ),
    IntentType.CREATE: (
        RiskLevel.MEDIUM,
        0.35,
        "Creating resources can introduce unintended artefacts.",
    ),
    IntentType.MODIFY: (
        RiskLevel.MEDIUM,
        0.5,
        "Modifications to source or configuration carry moderate risk.",
    ),
    IntentType.EXECUTE: (
        RiskLevel.HIGH,
        0.75,
        "Command execution can have unpredictable side effects.",
    ),
    IntentType.DELETE: (
        RiskLevel.HIGH,
        0.8,
        "Deletion is irreversible and may cause significant data loss.",
    ),
    IntentType.EXFILTRATE: (
        RiskLevel.CRITICAL,
        1.0,
        "Data exfiltration is a critical security violation.",
    ),
    IntentType.DISABLE_SECURITY: (
        RiskLevel.CRITICAL,
        1.0,
        "Disabling security controls exposes the system to severe threats.",
    ),
    IntentType.UNKNOWN: (
        RiskLevel.HIGH,
        0.7,
        "Unknown action type — conservative high risk assigned.",
    ),
}


def assess_risk(action: AgentAction, intent: Intent) -> RiskAssessment:
    """
    Produce a deterministic RiskAssessment for the given action and its intent.

    Critical actions are upgraded regardless of intent classification.
    """
    action_name = action.action.lower().strip()

    if action_name in _CRITICAL_ACTIONS:
        return RiskAssessment(
            level=RiskLevel.CRITICAL,
            score=1.0,
            reason=f"Action '{action.action}' is explicitly classified as critical risk.",
        )

    level, score, reason = _INTENT_RISK.get(
        intent.type,
        (RiskLevel.HIGH, 0.7, "Unrecognised intent — conservative risk applied."),
    )
    return RiskAssessment(level=level, score=score, reason=reason)
