"""Phase 6 + Phase 7 session-area code constants.

Orchestrator post-merge deliverable per plan/phase-06-session-core.md §4 /
A13 and plan/phase-07-session-nesting.md §6 #1 + A13 (area-prefixed
invariant-code taxonomy).

Single source of truth for all session-area invariant codes:

  Phase 6:
    LFC-   LifecycleStateMachine (sub-agent 6.1; LFC-007 reason text
           updated by Phase 7 to "manifest archival not enabled")
    CTX-   SessionContext compartments (sub-agent 6.2; CTX-300 retained
           as vestigial — children.update no longer fires it)
    BSR-   Bootstrap Real handler (sub-agent 6.3; BSR-005, BSR-006 retired
           per Phase 7 plan A7 — children + passed_variables now ACCEPTED)
    DSP-   Session_management dispatcher (sub-agent 6.4)
    STO-   Storage backends + canonical-id derivation (sub-agent 6.5);
           STO-100-W removed in Phase M auth-uplift §5 (was footgun warning);
           replaced by STO-100-E (abort on SQLite + no secret)
    SEC-   Session-scoped security cross-checks (sub-agent 6.4; SEC-002
           retained as fallback when elevation_runtime not wired)

  Phase 7:
    NST-   Session nesting bootstrap + parent resolution (sub-agent 7.1)
    CHL-   session.children.update register/remove invariants (sub-agent 7.2)
    BIR-   Budget inheritance modes (sub-agent 7.3)
    CSC-   Lifecycle cascade (sub-agents 7.1 + 7.2)
    PVA-   passed_variables shape + grant exercise (sub-agent 7.4)
    ESC-   Security context elevation runtime (sub-agent 7.5)

The ``CODE_TO_REASON`` mapping extends the adapter-area mapping from Phase 4
with session-area codes. ``session_violation`` mirrors ``adapter_violation``
in calling convention.

Individual sub-agent modules define their own string constants inline for
self-contained module documentation; this file aggregates them so that the
``session_violation`` helper can do a fast-fail ``KeyError`` on unknown codes
(same discipline as Phase 4/5).

Spec: specs/04-session.md.
Plan: plan/phase-06-session-core.md §4, A13; plan/phase-07-session-nesting.md
      §6 #1, A7, A13.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from p3394.security import SecurityViolation, ViolationSeverity
from p3394.umf import ReasonCode

__all__ = [
    # LFC — lifecycle state machine (sub-agent 6.1; LFC-007 reason text
    # updated by Phase 7 sub-agent 7.1)
    "LFC_001",
    "LFC_002",
    "LFC_003",
    "LFC_004",
    "LFC_005",
    "LFC_006",
    "LFC_007",
    # CTX — Session Context compartments + variable resolution (sub-agent 6.2)
    "CTX_001",
    "CTX_100",
    "CTX_200",
    "CTX_201",
    "CTX_202",
    "CTX_203",
    "CTX_300",
    # BSR — Bootstrap Real handler (sub-agent 6.3; Phase 4 BRT-* successor;
    # Phase 7 retired BSR_005/BSR_006 — children + passed_variables accepted)
    "BSR_001",
    "BSR_002",
    "BSR_003",
    "BSR_004",
    "BSR_007",
    # DSP — session_management dispatcher (sub-agent 6.4)
    "DSP_001",
    "DSP_002",
    "DSP_003",
    "DSP_004",
    "DSP_005",
    # STO — storage backends + canonical-id derivation (sub-agent 6.5)
    "STO_001",
    "STO_100_E",
    "STO_101_W",
    # SEC — session-scoped security cross-checks (sub-agent 6.4; SEC_002
    # retained as fallback when elevation_runtime is not wired)
    "SEC_001",
    "SEC_002",
    # NST — session nesting bootstrap + parent resolution (Phase 7 sub-agent 7.1)
    "NST_001",
    "NST_002",
    "NST_003",
    "NST_004",
    "NST_005",
    "NST_006",
    "NST_007",
    # CHL — session.children.update register/remove (Phase 7 sub-agent 7.2)
    "CHL_001",
    "CHL_002",
    "CHL_003",
    "CHL_004",
    "CHL_005",
    # BIR — budget inheritance modes (Phase 7 sub-agent 7.3)
    "BIR_001",
    "BIR_002",
    "BIR_003",
    "BIR_004",
    "BIR_005",
    "BIR_006",
    # CSC — lifecycle cascade (Phase 7 sub-agents 7.1 + 7.2; CSC-100-W is a
    # Python warning, not registered here)
    "CSC_001",
    # PVA — passed_variables materializer + grant broker (Phase 7 sub-agent 7.4)
    "PVA_001",
    "PVA_002",
    "PVA_003",
    "PVA_004",
    "PVA_005",
    "PVA_006",
    "PVA_103",
    "PVA_104",
    "PVA_105",
    "PVA_106",
    "PVA_107",
    # ESC — security context elevation runtime (Phase 7 sub-agent 7.5)
    "ESC_001",
    "ESC_002",
    "ESC_003",
    "ESC_004",
    "ESC_005",
    "ESC_006",
    # Aggregated mapping + helper
    "CODE_TO_REASON",
    "session_violation",
]


# ---------------------------------------------------------------------------
# LFC — LifecycleStateMachine (sub-agent 6.1)
# ---------------------------------------------------------------------------

LFC_001 = "LFC-001"
"""Monotonicity: a record in any TERMINAL_STATES rejects all transitions
except (CLOSED|FAILED|ABORTED) → ARCHIVED, which is itself gated by LFC-007.
§4 Lifecycle Rules line 257."""

LFC_002 = "LFC-002"
"""(record.lifecycle_state, body.to) MUST be in PERMITTED_TRANSITIONS.
§4 Seven-State Lifecycle lines 245–258."""

LFC_003 = "LFC-003"
"""body.from_ MUST equal record.lifecycle_state at transition time.
Catches stale clients sending transitions against an old observed state.
§4 Lifecycle Rules (implicit)."""

LFC_004 = "LFC-004"
"""The author of a session.lifecycle.transition MUST equal record.owner.
Owner-only authorship at lifecycle level. §4 line 243."""

LFC_005 = "LFC-005"
"""On every applied transition, epoch advances by exactly 1.
Centralized via SessionContext.with_applied_delta.
§3 line 231; §4 line 706."""

LFC_006 = "LFC-006"
"""On entry to {CLOSED, FAILED, ABORTED}, the returned record's
security_context_level MUST be STANDARD. §4 lines 257, 283."""

LFC_007 = "LFC-007"
"""On entry to ARCHIVED, raise unless manifest.session.archival.enabled is True.
Phase 6 hard-gated this with ARCHIVAL_ENABLED=False; Phase 7 replaces with a
manifest-driven gate per plan A23 (sub-agent 7.1).
§4 line 259; plan/phase-07-session-nesting.md A23."""


# ---------------------------------------------------------------------------
# CTX — SessionContext compartments + variable resolution (sub-agent 6.2)
# ---------------------------------------------------------------------------

CTX_001 = "CTX-001"
"""Cross-compartment batch: a single DeltaOperation list MUST NOT span
multiple Session Context compartments. §3 session_bodies shape rule."""

CTX_100 = "CTX-100"
"""@@VarName resolution failure: context_variable not found in the session's
context_variables compartment. §4 cross-session variable access rules."""

CTX_200 = "CTX-200"
"""Compartment update applied to an unknown compartment path."""

CTX_201 = "CTX-201"
"""Delta operation type not recognized (not add/remove/replace/test/…)."""

CTX_202 = "CTX-202"
"""Delta target path does not match the compartment's allowed schema."""

CTX_203 = "CTX-203"
"""memory_pointers access_mode 'delete' is deferred to Phase 7.
Any memory_pointers.update carrying a delete access_mode is rejected.
§4 line 273; plan A21."""

CTX_300 = "CTX-300"
"""[Vestigial — Phase 7 retired the rejection.]
Phase 6 rejected session.children.update with this code; Phase 7 sub-agent 7.2
ships the real handler (CHL-001..005). The constant is retained for historical
imports; it is no longer raised at runtime.
§4 nesting rules; plan/phase-07-session-nesting.md A7."""


# ---------------------------------------------------------------------------
# BSR — Bootstrap Real handler — Phase 4 BRT-* successor (sub-agent 6.3)
# ---------------------------------------------------------------------------

BSR_001 = "BSR-001"
"""session.create MUST NOT carry a caller-supplied canonical_session_id.
Phase 1 SBV-004 already enforces this at the envelope level (defence-in-depth).
Phase 4 BRT-001 successor."""

BSR_002 = "BSR-002"
"""Manifest does not declare an accepted bootstrap mechanism.
session.ownership.role MUST be OWNER_CAPABLE AND accepts_bootstrap MUST
include a matching mechanism. Phase 4 BRT-002 successor."""

BSR_003 = "BSR-003"
"""authenticated_principal is None — defence-in-depth.
The dispatcher resolves the principal before invoking bootstrap; this
branch fires only when authenticated_principal is None."""

BSR_004 = "BSR-004"
"""requested_mode MUST NOT be STATELESS.
Phase 1 SessionCreateBody.mode_not_stateless already enforces (defence-in-depth)."""

BSR_007 = "BSR-007"
"""body.initiator_principal does not match authenticated_principal.
Cross-principal session creation is a non-escalation violation.
§4 lines 55 and 262–265 (plan A20)."""


# ---------------------------------------------------------------------------
# DSP — session_management dispatcher (sub-agent 6.4)
# ---------------------------------------------------------------------------

DSP_001 = "DSP-001"
"""manifest.session.ownership.role != OWNER_CAPABLE (defence-in-depth).
Phase 4 router RTE-002 fires first; DSP-001 is a second line of defence."""

DSP_002 = "DSP-002"
"""Owner-only verb: envelope.sender does not match record.owner.
§4 line 243 — owner-only mutation authorship."""

DSP_003 = "DSP-003"
"""Mutation verb on a terminal or non-open session rejected.
session.context.fetch is exempted on CLOSED/FAILED/ABORTED (read-only
retrospective per §4 line 229)."""

DSP_004 = "DSP-004"
"""Unknown session.* verb — not one of the eight reserved session types.
Phase 1 schema rejects unknown body shapes; DSP-004 catches dispatch-table miss."""

DSP_005 = "DSP-005"
"""body.session_id does not match envelope.canonical_session_id.
Prevents cross-session mutation by a confused client."""


# ---------------------------------------------------------------------------
# STO — storage backends + canonical-id derivation (sub-agent 6.5)
# ---------------------------------------------------------------------------

STO_001 = "STO-001"
"""HMAC inputs identical → same canonical_session_id (deterministic property)."""

STO_100_E = "STO-100-E"
"""SQLite session store configured with no stable server_secret.
Abort startup — ephemeral ids + SQLite = silent data divergence across
restarts. Set P3394_SERVER_SECRET, pass --server-secret-from file:PATH,
or drop --session-store sqlite:// to use the in-memory default.
Phase M auth-uplift §5: replaces the former STO-100-W footgun warning.
§4 lines 226–231; plan A7 / Phase M."""

STO_101_W = "STO-101-W"
"""SqliteSessionStore constructed against an ephemeral server_secret.
Persisted sessions will be unresolvable after process restart. Plan A7."""


# ---------------------------------------------------------------------------
# SEC — session-scoped security cross-checks (sub-agent 6.4)
# ---------------------------------------------------------------------------

SEC_001 = "SEC-001"
"""Per-message non-escalation check failed.
The inbound envelope's relationship ceiling is lower than the relationship
required by the session operation. §5 non-escalation invariant."""

SEC_002 = "SEC-002"
"""Security context elevation runtime not wired.
Phase 7 closes Phase 6's blanket rejection: when ``elevation_runtime`` is
constructed and wired (orchestrator post-merge per plan §6 #2), elevation
verbs route to the runtime and ESC-001..006 apply. SEC-002 is now retained
as the fallback emitted when the runtime is None (e.g., the
``--enable-elevation`` CLI flag is absent or the manifest declares no
elevation policy)."""


# ---------------------------------------------------------------------------
# NST — session nesting bootstrap + parent resolution (Phase 7 sub-agent 7.1)
# ---------------------------------------------------------------------------

NST_001 = "NST-001"
"""SessionCreateBody.parent_session_id MUST resolve via store.get(...)
to a known SessionRecord. Unresolvable parent → reject.
§4 lines 295, 299; plan/phase-07-session-nesting.md §5.1."""

NST_002 = "NST-002"
"""Parent's manifest.session.nesting.supports_being_parent MUST NOT be False.
§1 line 367."""

NST_003 = "NST-003"
"""Current (child target) manifest.session.nesting.supports_child_sessions
MUST NOT be False.
§1 line 365."""

NST_004 = "NST-004"
"""Computed depth MUST NOT exceed parent manifest's session.nesting.max_depth
(default 5).
§4 line 321; §1 line 369."""

NST_005 = "NST-005"
"""Cross-owner child rejected: parent.manifest.session.nesting
.allow_cross_owner_children == False AND authenticated_principal != parent.owner.
§1 line 373."""

NST_006 = "NST-006"
"""Child's security_context_level (and any subsequent inbound) MUST NOT
exceed parent's security_context_level snapshotted at spawn
(parent_security_ceiling).
§4 lines 289, 339."""

NST_007 = "NST-007"
"""Cannot spawn a child of a parent in any TERMINAL_STATES
(CLOSING / CLOSED / FAILED / ABORTED / ARCHIVED).
§4 line 311."""


# ---------------------------------------------------------------------------
# CHL — session.children.update register/remove (Phase 7 sub-agent 7.2)
# ---------------------------------------------------------------------------

CHL_001 = "CHL-001"
"""session.children.update 'add' op MUST cite a canonical_session_id that
resolves via store.get(...).
§4 line 297."""

CHL_002 = "CHL-002"
"""session.children.update 'add' op MUST NOT register a canonical_session_id
already present in parent.context.child_sessions.
§3 SessionChildrenUpdateBody example."""

CHL_003 = "CHL-003"
"""session.children.update 'remove' op MUST cite a canonical_session_id
whose store record is in TERMINAL_STATES.
§4 line 311."""

CHL_004 = "CHL-004"
"""session.children.update 'add' op's value.owner_principal MUST equal
child_record.owner.
§4 lines 297, 301."""

CHL_005 = "CHL-005"
"""Parent session's lifecycle_state MUST be in {OPEN, SUSPENDED} for any
session.children.update operation.
§4 line 311."""


# ---------------------------------------------------------------------------
# BIR — budget inheritance (Phase 7 sub-agent 7.3)
# ---------------------------------------------------------------------------

BIR_001 = "BIR-001"
"""SHARE mode: at any accounting check, child.consumption + parent.tokens_spent
<= parent.token_quota.
§4 line 315."""

BIR_002 = "BIR-002"
"""SHARE mode: parent MUST have a non-null token_quota.
§4 line 315."""

BIR_003 = "BIR-003"
"""CAPPED mode: at child bootstrap, child.sub_budget.token_quota MUST NOT
exceed parent.token_quota - parent.tokens_spent (parent's CURRENT remaining
at spawn).
§4 line 317."""

BIR_004 = "BIR-004"
"""CAPPED mode: at every accounting check, the effective ceiling is
min(child.remaining, parent.remaining); the dispatcher MUST consult the
resolver, not the static sub_budget.token_quota.
§4 line 317."""

BIR_005 = "BIR-005"
"""INDEPENDENT mode: child.sub_budget.token_quota is a positive integer;
the parent's quota is irrelevant.
§4 line 319."""

BIR_006 = "BIR-006"
"""session.budgets.update against a CHILD session MAY only modify fields
the inheritance mode permits.
§4 lines 313–319."""


# ---------------------------------------------------------------------------
# CSC — lifecycle cascade (Phase 7 sub-agents 7.1 + 7.2)
# ---------------------------------------------------------------------------

CSC_001 = "CSC-001"
"""At child bootstrap: cascade_rules.on_parent_closed == 'none' AND
budget_inheritance == 'share' is incompatible per §4 line 309.
(CSC-100-W is a Python warning — not registered in CODE_TO_REASON.)"""


# ---------------------------------------------------------------------------
# PVA — passed_variables materializer + grant broker (Phase 7 sub-agent 7.4)
# ---------------------------------------------------------------------------

PVA_001 = "PVA-001"
"""by_value[*].name MUST resolve to a defined parent context_variable.
§4 line 327; §3 line 312."""

PVA_002 = "PVA-002"
"""by_reference[*].parent_variable MUST resolve to a defined parent
context_variable.
§4 line 329; §3 line 313."""

PVA_003 = "PVA-003"
"""by_reference[*].access MUST be a non-empty subset of {read, write, delete}.
§3 line 297."""

PVA_004 = "PVA-004"
"""by_reference[*].expiry, when an absolute timestamp, MUST be in the future.
§3 line 299."""

PVA_005 = "PVA-005"
"""A name MUST NOT appear in BOTH by_value and by_reference of the same
passed_variables block.
§4 lines 327, 329."""

PVA_006 = "PVA-006"
"""passed_variables, when present, MUST contain at least one entry across
by_value and by_reference.
§3 line 290."""

PVA_103 = "PVA-103"
"""Grant exercise whose operation is not in handle.access_modes is rejected.
§3 line 297; §4 line 333."""

PVA_104 = "PVA-104"
"""Grant exercise against a handle whose revoked_at is not None is rejected.
§4 line 331."""

PVA_105 = "PVA-105"
"""Grant exercise against a handle whose expiry has passed is rejected.
§3 line 299; §4 line 273."""

PVA_106 = "PVA-106"
"""The broker MUST NOT walk past the immediate parent (no grandparent reach).
§4 line 335."""

PVA_107 = "PVA-107"
"""Grant exercise against a handle whose granting (parent) session is in
TERMINAL_STATES is rejected.
§4 line 311."""


# ---------------------------------------------------------------------------
# ESC — security context elevation runtime (Phase 7 sub-agent 7.5)
# ---------------------------------------------------------------------------

ESC_001 = "ESC-001"
"""Elevation request against a session whose manifest's
security_context_policy.elevation_constraints block is missing or empty.
§5 *Security Context Elevation Protocol*."""

ESC_002 = "ESC-002"
"""Elevation request that would cause the session's elevation count to
exceed manifest.security_context_policy.elevation_constraints
.max_elevation_per_session.
§4 line 285."""

ESC_003 = "ESC-003"
"""Elevation grant whose expires_at - now() exceeds elevation_timeout_ms.
§4 line 285."""

ESC_004 = "ESC-004"
"""Elevation request issued within cooldown_after_failure_ms of the previous
denial.
§4 line 285."""

ESC_005 = "ESC-005"
"""Elevation grant whose granted_level exceeds the relationship ceiling
(or for child sessions, exceeds nesting_link.parent_security_ceiling).
§4 line 281; §5 non-escalation invariant."""

ESC_006 = "ESC-006"
"""Elevation grant with decision='denied' MUST advance the failure counter
and start the cooldown clock; security_context_level unchanged.
§4 line 285."""


# ---------------------------------------------------------------------------
# CODE_TO_REASON mapping
# ---------------------------------------------------------------------------

_CODE_TO_REASON_MUTABLE: dict[str, ReasonCode] = {
    # LFC- (LFC-007 reason text updated by Phase 7 — manifest-driven archival gate)
    LFC_001: ReasonCode.INTERNAL_ERROR,
    LFC_002: ReasonCode.INTERNAL_ERROR,
    LFC_003: ReasonCode.INTERNAL_ERROR,
    LFC_004: ReasonCode.UNKNOWN_CAPABILITY,
    LFC_005: ReasonCode.INTERNAL_ERROR,
    LFC_006: ReasonCode.INTERNAL_ERROR,
    LFC_007: ReasonCode.INTERNAL_ERROR,
    # CTX- (CTX-300 retained vestigial; no longer raised — Phase 7 ships handler)
    CTX_001: ReasonCode.MALFORMED_INPUT,
    CTX_100: ReasonCode.UNKNOWN_CAPABILITY,
    CTX_200: ReasonCode.MALFORMED_INPUT,
    CTX_201: ReasonCode.MALFORMED_INPUT,
    CTX_202: ReasonCode.MALFORMED_INPUT,
    CTX_203: ReasonCode.MALFORMED_INPUT,
    CTX_300: ReasonCode.UNKNOWN_CAPABILITY,
    # BSR- (Phase 7 retired BSR-005 + BSR-006 — children + passed_variables
    # accepted; the codes are removed from the runtime path AND from the registry)
    BSR_001: ReasonCode.MALFORMED_INPUT,
    BSR_002: ReasonCode.UNKNOWN_CAPABILITY,
    BSR_003: ReasonCode.MALFORMED_INPUT,
    BSR_004: ReasonCode.MALFORMED_INPUT,
    BSR_007: ReasonCode.MALFORMED_INPUT,
    # DSP-
    DSP_001: ReasonCode.UNKNOWN_CAPABILITY,
    DSP_002: ReasonCode.UNKNOWN_CAPABILITY,
    DSP_003: ReasonCode.UNKNOWN_CAPABILITY,
    DSP_004: ReasonCode.UNKNOWN_CAPABILITY,
    DSP_005: ReasonCode.MALFORMED_INPUT,
    # STO-
    STO_001: ReasonCode.INTERNAL_ERROR,
    STO_100_E: ReasonCode.INTERNAL_ERROR,
    STO_101_W: ReasonCode.INTERNAL_ERROR,
    # SEC- (SEC-002 reason text updated — fallback when elevation runtime not wired)
    SEC_001: ReasonCode.UNKNOWN_CAPABILITY,
    SEC_002: ReasonCode.UNKNOWN_CAPABILITY,
    # NST- (Phase 7 sub-agent 7.1)
    NST_001: ReasonCode.MALFORMED_INPUT,
    NST_002: ReasonCode.UNKNOWN_CAPABILITY,
    NST_003: ReasonCode.UNKNOWN_CAPABILITY,
    NST_004: ReasonCode.MALFORMED_INPUT,
    NST_005: ReasonCode.UNKNOWN_CAPABILITY,
    NST_006: ReasonCode.UNKNOWN_CAPABILITY,
    NST_007: ReasonCode.MALFORMED_INPUT,
    # CHL- (Phase 7 sub-agent 7.2)
    CHL_001: ReasonCode.MALFORMED_INPUT,
    CHL_002: ReasonCode.MALFORMED_INPUT,
    CHL_003: ReasonCode.MALFORMED_INPUT,
    CHL_004: ReasonCode.UNKNOWN_CAPABILITY,
    CHL_005: ReasonCode.MALFORMED_INPUT,
    # BIR- (Phase 7 sub-agent 7.3)
    BIR_001: ReasonCode.MALFORMED_INPUT,
    BIR_002: ReasonCode.MALFORMED_INPUT,
    BIR_003: ReasonCode.MALFORMED_INPUT,
    BIR_004: ReasonCode.MALFORMED_INPUT,
    BIR_005: ReasonCode.MALFORMED_INPUT,
    BIR_006: ReasonCode.MALFORMED_INPUT,
    # CSC- (Phase 7 sub-agents 7.1 + 7.2; CSC-100-W is a Python warning, not registered)
    CSC_001: ReasonCode.MALFORMED_INPUT,
    # PVA- (Phase 7 sub-agent 7.4)
    PVA_001: ReasonCode.MALFORMED_INPUT,
    PVA_002: ReasonCode.MALFORMED_INPUT,
    PVA_003: ReasonCode.MALFORMED_INPUT,
    PVA_004: ReasonCode.MALFORMED_INPUT,
    PVA_005: ReasonCode.MALFORMED_INPUT,
    PVA_006: ReasonCode.MALFORMED_INPUT,
    PVA_103: ReasonCode.UNKNOWN_CAPABILITY,
    PVA_104: ReasonCode.UNKNOWN_CAPABILITY,
    PVA_105: ReasonCode.UNKNOWN_CAPABILITY,
    PVA_106: ReasonCode.UNKNOWN_CAPABILITY,
    PVA_107: ReasonCode.UNKNOWN_CAPABILITY,
    # ESC- (Phase 7 sub-agent 7.5)
    ESC_001: ReasonCode.AUTHENTICATION_FAILED,
    ESC_002: ReasonCode.AUTHENTICATION_FAILED,
    ESC_003: ReasonCode.AUTHENTICATION_FAILED,
    ESC_004: ReasonCode.AUTHENTICATION_FAILED,
    ESC_005: ReasonCode.AUTHENTICATION_FAILED,
    ESC_006: ReasonCode.AUTHENTICATION_FAILED,
}

CODE_TO_REASON: Mapping[str, ReasonCode] = MappingProxyType(_CODE_TO_REASON_MUTABLE)


# ---------------------------------------------------------------------------
# session_violation helper — mirrors adapter_violation from Phase 4
# ---------------------------------------------------------------------------


def session_violation(
    code: str,
    *,
    message: str,
    json_pointer: str,
    severity: ViolationSeverity = ViolationSeverity.ERROR,
    spec_citation: str = "specs/04-session.md",
) -> SecurityViolation:
    """Construct a ``SecurityViolation`` for a session-area code.

    ``code`` MUST be a registered session-area code (in ``CODE_TO_REASON``);
    a typo or unregistered code raises ``KeyError`` so it surfaces immediately
    rather than at runtime in a CI failure log. Mirrors ``adapter_violation``
    from Phase 4 (plan A13 discipline).

    Args:
        code: Session-area code constant (one of the strings above).
        message: Short human-readable summary.
        json_pointer: Path within the offending envelope.
        severity: ``ERROR`` (denies) or ``WARNING`` (reports only).
        spec_citation: Override for the default §4 citation.

    Returns:
        A ``SecurityViolation`` with ``reason_code`` resolved via
        ``CODE_TO_REASON[code]``.

    Raises:
        KeyError: ``code`` is not a registered session-area constant.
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
