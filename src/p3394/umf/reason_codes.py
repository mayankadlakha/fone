"""UMF reason-code vocabulary for agent.error messages.

Spec: specs/03-universal-message-format.md §3 "Standard Error Message Type"
      and "Reason code vocabulary".

Design decisions (plan/phase-01-umf.md §3 A1, A3):
  A1: Pydantic v2 is the single source of truth.
  A3: Finite controlled vocabularies are Enum.

Extensibility (plan/phase-01-umf.md §5.4):
  Agents MAY carry namespaced extension codes (e.g. "acme.foo_error") that are
  NOT in the ReasonCode enum.  The union type ReasonCodeValue = ReasonCode | str
  supports this.  When the value is a plain str, it MUST match the namespaced
  form regex; bare un-namespaced strings are rejected at validation time (see
  errors.py's AgentErrorBody.reason_code validator).
"""

from __future__ import annotations

import re
from enum import StrEnum

__all__ = [
    "NAMESPACED_CODE_RE",
    "ReasonCode",
    "ReasonCodeValue",
]

# ---------------------------------------------------------------------------
# Extensibility regex
# ---------------------------------------------------------------------------

#: Regex that namespaced extension codes MUST match:  <lower_ns>.<action>[.<…>]
#: Each component: starts with a lowercase letter, then lowercase letters,
#: digits, or underscores.  At least two dot-separated components are required.
NAMESPACED_CODE_RE: re.Pattern[str] = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")


# ---------------------------------------------------------------------------
# Enum
# ---------------------------------------------------------------------------


class ReasonCode(StrEnum):
    """Minimum-viable reason-code vocabulary for agent.error messages.

    Spec: §3 "Reason code vocabulary" — nine values listed below.

    Wire values are snake_case strings (StrEnum maps .value to the member
    string directly).  Python names are UPPER_SNAKE_CASE per plan A3.

    Extension codes beyond this enum MUST use the namespaced form
    ``<lower_namespace>.<snake_action>`` (e.g. ``"acme.delegation_scope_widened"``).
    See ReasonCodeValue and errors.AgentErrorBody for the enforcement mechanism.
    """

    MALFORMED_INPUT = "malformed_input"
    """Body could not be parsed against content_type."""

    AUTHENTICATION_FAILED = "authentication_failed"
    """Credential extraction or validation failed at the adapter (§3, §5)."""

    SEMANTIC_BLOCK_VIOLATION = "semantic_block_violation"
    """Body violated the intersected semantic block contract (§3, §5)."""

    UNKNOWN_CAPABILITY = "unknown_capability"
    """metadata.invoked_capability is not in the agent's capability.declarations
    or not accessible via the caller's resolved relationship."""

    SESSION_ID_NOT_RESOLVED = "session_id_not_resolved"
    """canonical_session_id (or parent_session_id on a bootstrap) cannot be
    resolved to a known session."""

    SESSION_TERMINAL_STATE = "session_terminal_state"
    """The targeted session is closed, failed, aborted, or archived."""

    EPOCH_STALE = "epoch_stale"
    """The sender's session_epoch is too far behind the owner's current value."""

    RATE_LIMITED = "rate_limited"
    """Relationship-level rate limit exceeded.

    retry_after_ms MUST be populated when this code is used (Phase 1 promotes
    the spec's SHOULD to MUST because retry_after_ms is the only actionable
    field for back-off logic; the promotion is documented in AgentErrorBody).
    """

    INTERNAL_ERROR = "internal_error"
    """An unclassified failure on the responder side."""


# ---------------------------------------------------------------------------
# Extensibility union
# ---------------------------------------------------------------------------

#: Union of the spec-defined enum and free-form namespaced extension strings.
#:
#: When used as a field type in AgentErrorBody, Pydantic accepts either a
#: ReasonCode enum member *or* a plain str.  The AgentErrorBody field validator
#: then enforces NAMESPACED_CODE_RE for any plain-str value so that bare
#: un-namespaced strings are rejected.
ReasonCodeValue = ReasonCode | str
