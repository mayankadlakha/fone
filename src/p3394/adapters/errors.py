"""Phase 4 adapter-area code constants + ``adapter_violation`` helper.

Sub-agent 4.5 deliverable per plan/phase-04-adapters-cli.md §5.5.

This is the single source of truth for adapter-area invariant codes
(``ADP-``, ``CLI-``, ``RTE-``, ``BRT-``, ``PRC-``) and their mapping to
``ReasonCode`` values for the ``agent.error`` envelope. Modules in
``p3394.adapters`` and ``p3394.cli`` import from here so a code rename
or reason-code change is single-point.

Sibling modules already construct ``SecurityViolation`` directly with
bare string codes (4.1 / 4.2 / 4.3 / 4.4 landed before this file). The
helper here is a convenience plus a defensive guard: a code that is
NOT in ``CODE_TO_REASON`` raises ``KeyError`` at construction time, so
typos surface fast.

Spec: specs/02-channel-and-channel-adapter.md *Standard Error Response*.
Plan: plan/phase-04-adapters-cli.md §3 A13 (area-prefixed taxonomy),
      §5.5.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from p3394.security import SecurityViolation, ViolationSeverity
from p3394.umf import ReasonCode

__all__ = [
    "ADP_001",
    "ADP_002",
    "ADP_003",
    "ADP_004",
    "ADP_005",
    "ADP_006",
    "ADP_007",
    "ADP_008",
    "ADP_100_W",
    "CLI_001",
    "CLI_002",
    "CLI_003",
    "CLI_004",
    "CLI_005",
    "CLI_006",
    "CLI_007",
    "CLI_008",
    "CLI_009",
    "CLI_100_W",
    "CODE_TO_REASON",
    "PRC_001",
    "PRC_002",
    "PRC_003",
    "RTE_001",
    "RTE_002",
    "RTE_003",
    "adapter_violation",
]


# ---------------------------------------------------------------------------
# Code constants
# ---------------------------------------------------------------------------

# ADP — adapter framework + base class (sub-agent 4.1 territory).
ADP_001 = "ADP-001"  # unknown channel kind / missing manifest tuple
ADP_002 = "ADP-002"  # adapter re-registration
ADP_003 = "ADP-003"  # responsibilities drift (Phase 2 M-002 restate)
ADP_004 = "ADP-004"  # pipeline ordering (structural; defensive)
ADP_005 = "ADP-005"  # silent-drop attempt / malformed input
ADP_006 = "ADP-006"  # correlation_id preservation
ADP_007 = "ADP-007"  # session-identity fabrication
ADP_008 = "ADP-008"  # passed_variables interpretation
ADP_100_W = "ADP-100-W"  # custom-channel registration warning

# CLI — CLI channel adapter + verbs (sub-agents 4.2 + 4.3).
CLI_001 = "CLI-001"  # principal_source != os_user on the CLI tuple
CLI_002 = "CLI-002"  # security.inbound.mode != implicit on the CLI tuple
CLI_003 = "CLI-003"  # unknown -s verb
CLI_004 = "CLI-004"  # missing / forbidden -s session_id
CLI_005 = "CLI-005"  # malformed -m payload
CLI_006 = "CLI-006"  # unreadable -z archive
CLI_007 = "CLI-007"  # -p prompt exceeds capability semantic-block cap
CLI_008 = "CLI-008"  # -s create envelope MUST omit canonical_session_id
CLI_009 = "CLI-009"  # unknown / ambiguous --capability
CLI_100_W = "CLI-100-W"  # development-default registry / handler in use

# RTE — HandleMessageRouter dispatch (sub-agent 4.4).
RTE_001 = "RTE-001"  # unknown speech-act prefix
RTE_002 = "RTE-002"  # session.* on a non-owner_capable manifest
RTE_003 = "RTE-003"  # agent.error re-routing (terminal-sink violation)

# PRC — principal-mapping / relationship-mapping protocols (4.1 + 4.2).
PRC_001 = "PRC-001"  # principal_mapping_registry has no entry
PRC_002 = "PRC-002"  # relationship_mapping_rules did not match + no default
PRC_003 = "PRC-003"  # relationship rules first-match drift (defensive)


# ---------------------------------------------------------------------------
# CODE_TO_REASON mapping
# ---------------------------------------------------------------------------


_CODE_TO_REASON_MUTABLE: dict[str, ReasonCode] = {
    # ADP-
    ADP_001: ReasonCode.UNKNOWN_CAPABILITY,
    ADP_002: ReasonCode.INTERNAL_ERROR,
    ADP_003: ReasonCode.MALFORMED_INPUT,
    ADP_004: ReasonCode.INTERNAL_ERROR,
    ADP_005: ReasonCode.MALFORMED_INPUT,
    ADP_006: ReasonCode.MALFORMED_INPUT,
    ADP_007: ReasonCode.MALFORMED_INPUT,
    ADP_008: ReasonCode.MALFORMED_INPUT,
    ADP_100_W: ReasonCode.UNKNOWN_CAPABILITY,
    # CLI-
    CLI_001: ReasonCode.MALFORMED_INPUT,
    CLI_002: ReasonCode.MALFORMED_INPUT,
    CLI_003: ReasonCode.MALFORMED_INPUT,
    CLI_004: ReasonCode.MALFORMED_INPUT,
    CLI_005: ReasonCode.MALFORMED_INPUT,
    CLI_006: ReasonCode.MALFORMED_INPUT,
    CLI_007: ReasonCode.SEMANTIC_BLOCK_VIOLATION,
    CLI_008: ReasonCode.MALFORMED_INPUT,
    CLI_009: ReasonCode.UNKNOWN_CAPABILITY,
    CLI_100_W: ReasonCode.INTERNAL_ERROR,
    # RTE-
    RTE_001: ReasonCode.UNKNOWN_CAPABILITY,
    RTE_002: ReasonCode.UNKNOWN_CAPABILITY,
    RTE_003: ReasonCode.INTERNAL_ERROR,
    # PRC-
    PRC_001: ReasonCode.AUTHENTICATION_FAILED,
    PRC_002: ReasonCode.AUTHENTICATION_FAILED,
    PRC_003: ReasonCode.INTERNAL_ERROR,
}

CODE_TO_REASON: Mapping[str, ReasonCode] = MappingProxyType(_CODE_TO_REASON_MUTABLE)


# ---------------------------------------------------------------------------
# adapter_violation helper
# ---------------------------------------------------------------------------


def adapter_violation(
    code: str,
    *,
    message: str,
    json_pointer: str,
    severity: ViolationSeverity = ViolationSeverity.ERROR,
    spec_citation: str = "specs/02-channel-and-channel-adapter.md",
) -> SecurityViolation:
    """Construct a ``SecurityViolation`` for an adapter-area code.

    ``code`` MUST be a registered adapter-area code (in
    ``CODE_TO_REASON``); a typo or unregistered code raises ``KeyError``
    so it surfaces immediately rather than at runtime in a CI failure
    log.

    ``severity`` defaults to ERROR; callers MAY pass
    ``ViolationSeverity.WARNING`` for ``-W`` suffixed codes
    (``ADP-100-W``, ``CLI-100-W``, ``BRT-100-W``).

    Args:
        code: Adapter-area code constant (one of the strings above).
        message: Short human-readable summary.
        json_pointer: Path within the offending envelope.
        severity: ``ERROR`` (denies) or ``WARNING`` (reports only).
        spec_citation: Override for the default §2 citation.

    Returns:
        A ``SecurityViolation`` with ``reason_code`` resolved via
        ``CODE_TO_REASON[code]``.

    Raises:
        KeyError: ``code`` is not a registered adapter-area constant.
    """
    reason_code = CODE_TO_REASON[code]  # raises KeyError on unknown code
    return SecurityViolation(
        code=code,
        severity=severity,
        message=message,
        spec_citation=spec_citation,
        json_pointer=json_pointer,
        reason_code=reason_code,
    )
