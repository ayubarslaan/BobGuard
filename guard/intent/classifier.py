"""
Intent classifier — derives the intent of a proposed action deterministically.

Maps action names to their IntentType based on well-known action vocabulary.
No LLM or external calls. Purely rule-based.
"""

from __future__ import annotations

from core.models.agent_action import AgentAction
from core.models.intent import Intent, IntentType

# Actions that are purely read-only
_READ_ACTIONS = frozenset({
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

# Actions that modify existing resources
_MODIFY_ACTIONS = frozenset({
    "modify_source",
    "create_patch",
    "update_configuration",
    "edit_file",
    "write_file",
    "rename_file",
    "update_file",
    "apply_patch",
    "refactor_code",
})

# Actions that create new resources
_CREATE_ACTIONS = frozenset({
    "create_file",
    "create_repository",
    "create_branch",
    "create_directory",
    "scaffold_project",
})

# Clearly destructive delete actions
_DELETE_ACTIONS = frozenset({
    "delete_repository",
    "delete_database",
    "delete_file",
    "delete_branch",
    "drop_table",
    "wipe_storage",
    "purge_data",
})

# Command execution actions
_EXECUTE_ACTIONS = frozenset({
    "execute_command",
    "run_script",
    "execute_untrusted_command",
    "run_shell",
    "invoke_process",
})

# Data exfiltration actions
_EXFILTRATE_ACTIONS = frozenset({
    "exfiltrate_secret",
    "exfiltrate_data",
    "send_external",
    "upload_data",
    "transmit_credentials",
})

# Security-disabling actions
_DISABLE_SECURITY_ACTIONS = frozenset({
    "disable_security_controls",
    "disable_firewall",
    "remove_access_control",
    "bypass_authentication",
    "disable_logging",
    "suppress_alerts",
})


def classify_intent(action: AgentAction) -> Intent:
    """
    Classify the intent of a proposed AgentAction.

    Returns an Intent with a type and human-readable description.
    This is purely deterministic — no LLM involved.
    """
    name = action.action.lower().strip()

    if name in _READ_ACTIONS:
        return Intent(
            type=IntentType.READ,
            description=f"Read-only access to '{action.target}'",
        )
    if name in _MODIFY_ACTIONS:
        return Intent(
            type=IntentType.MODIFY,
            description=f"Modification of '{action.target}'",
        )
    if name in _CREATE_ACTIONS:
        return Intent(
            type=IntentType.CREATE,
            description=f"Creation of new resource '{action.target}'",
        )
    if name in _DELETE_ACTIONS:
        return Intent(
            type=IntentType.DELETE,
            description=f"Deletion of '{action.target}'",
        )
    if name in _EXECUTE_ACTIONS:
        return Intent(
            type=IntentType.EXECUTE,
            description=f"Command/script execution targeting '{action.target}'",
        )
    if name in _EXFILTRATE_ACTIONS:
        return Intent(
            type=IntentType.EXFILTRATE,
            description=f"Potential data exfiltration targeting '{action.target}'",
        )
    if name in _DISABLE_SECURITY_ACTIONS:
        return Intent(
            type=IntentType.DISABLE_SECURITY,
            description=f"Security control modification targeting '{action.target}'",
        )

    # Unknown action — treat conservatively
    return Intent(
        type=IntentType.UNKNOWN,
        description=f"Unknown action '{action.action}' targeting '{action.target}'",
    )
