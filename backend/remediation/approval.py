"""
Approval Gate — server-side in-memory store for remediation approvals.

States:
    PENDING   — created but not yet reviewed
    APPROVED  — a human operator has explicitly approved execution
    REJECTED  — a human operator has rejected execution

Execution rules (enforced by the service, not here):
    REVIEW + PENDING   → cannot execute
    REVIEW + REJECTED  → cannot execute
    REVIEW + APPROVED  → may execute
    BLOCK              → cannot execute (regardless of approval state)
    ALLOW              → may execute (no approval required)

Security properties:
    - Approval state is server-side only.
    - Clients cannot supply a boolean to bypass the gate.
    - There is no authentication (out of scope for M3).
    - State is in-memory and does not persist across restarts.
"""

from __future__ import annotations

from enum import Enum
from threading import Lock
from typing import Dict, Optional


class ApprovalState(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


class ApprovalGate:
    """
    In-memory store for per-proposal approval state.

    Thread-safe via a simple Lock — sufficient for a single-process M3 proof.
    """

    def __init__(self) -> None:
        self._store: Dict[str, ApprovalState] = {}
        self._lock = Lock()

    def register(self, proposal_id: str) -> None:
        """Register a new proposal in PENDING state. Idempotent if already registered."""
        with self._lock:
            if proposal_id not in self._store:
                self._store[proposal_id] = ApprovalState.PENDING

    def approve(self, proposal_id: str) -> None:
        """Transition a proposal from PENDING to APPROVED."""
        with self._lock:
            if proposal_id not in self._store:
                raise KeyError(f"Unknown proposal_id: {proposal_id!r}")
            self._store[proposal_id] = ApprovalState.APPROVED

    def reject(self, proposal_id: str) -> None:
        """Transition a proposal to REJECTED."""
        with self._lock:
            if proposal_id not in self._store:
                raise KeyError(f"Unknown proposal_id: {proposal_id!r}")
            self._store[proposal_id] = ApprovalState.REJECTED

    def get_state(self, proposal_id: str) -> Optional[ApprovalState]:
        """Return the current state, or None if the proposal is not registered."""
        with self._lock:
            return self._store.get(proposal_id)

    def is_approved(self, proposal_id: str) -> bool:
        """Return True only if the proposal is in the APPROVED state."""
        return self.get_state(proposal_id) == ApprovalState.APPROVED

    def reset(self) -> None:
        """Clear all stored state.  For use in tests only."""
        with self._lock:
            self._store.clear()


# Module-level singleton — the service and routes share this instance.
_gate = ApprovalGate()


def get_gate() -> ApprovalGate:
    """Return the shared ApprovalGate singleton."""
    return _gate
