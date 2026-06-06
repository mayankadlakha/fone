"""``RealSessionManagementHandler`` — Phase 6 session_management dispatcher.

Phase 6 deliverable per plan/phase-06-session-core.md §5.4.

This module implements the Phase 4 ``SessionManagementHandler`` Protocol
with real semantics, replacing ``SessionManagementBootstrapStub`` root-and-branch
(plan A9). The swap is one orchestrator commit — no surgery on the router or
the adapter base.

Dispatch table (plan §5.4):
  ``session.create``                      → bootstrap.bootstrap(...)
  ``session.context_variables.update``    → _handle_compartment_update
  ``session.participants.update``         → _handle_compartment_update
  ``session.budgets.update``              → _handle_compartment_update
  ``session.memory_pointers.update``      → _handle_compartment_update
  ``session.children.update``             → _handle_phase_7_pending (CTX-300)
  ``session.lifecycle.transition``        → _handle_lifecycle_transition
  ``session.context.fetch``               → _handle_context_fetch
  ``session.<unknown>``                   → DSP-004

Invariant codes enforced here:
  DSP-001  manifest.session.ownership.role == OWNER_CAPABLE (defence-in-depth)
  DSP-002  Owner-only verbs: envelope.sender must equal record.owner
  DSP-003  Mutation verbs on terminal sessions rejected; fetch exempted on
           CLOSED/FAILED/ABORTED but NOT on ARCHIVED
  DSP-004  Unknown ``session.*`` verb
  DSP-005  body.session_id must equal envelope.canonical_session_id
  SEC-001  Per-message non-escalation (non_escalation_allows)
  SEC-002  Elevation request rejected as phase-7-pending

Pre-dispatch lazy idle-timeout (plan A19):
  On every non-``session.create`` envelope, the dispatcher fetches the
  ``SessionRecord``, computes ``elapsed_ms = now - record.last_activity_at``,
  and synthesizes lifecycle transitions (open → suspended on soft timeout;
  suspended → closing → closed on hard timeout) via the ``LifecycleStateMachine``
  before dispatching the inbound.

Spec: specs/04-session.md *Authorization is Per-Message* (line 279),
      *Security Context Reset on Terminal* (lines 257, 283),
      *Lifecycle Rules* (lines 242–259).
Plan: plan/phase-06-session-core.md A3/A4/A5/A10/A19/A24, §5.4.
"""

from __future__ import annotations

import typing
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from p3394.manifest import SessionOwnershipRole
from p3394.security import (
    SecurityViolation,
    ViolationSeverity,
    non_escalation_allows,
    relationship_ceiling_for,
    same_party,
    violation_to_agent_error,
)
from p3394.session.context import SessionContextError
from p3394.session.lifecycle import (
    TERMINAL_STATES,
    LifecycleStateMachine,
    SessionLifecycleError,
)
from p3394.session.storage import SessionRecord, SessionStore
from p3394.umf import (
    EnvelopeMetadata,
    LifecycleState,
    ReasonCode,
    SecurityContextLevel,
    ServicePrincipal,
    UmfEnvelope,
)
from p3394.umf.session_bodies import (
    DeltaOp,
    SessionBudgetsUpdateBody,
    SessionChildrenUpdateBody,
    SessionContextFetchBody,
    SessionContextFetchResponseBody,
    SessionContextVariablesUpdateBody,
    SessionElevationGrantBody,
    SessionElevationRequestBody,
    SessionLifecycleTransitionBody,
    SessionMemoryPointersUpdateBody,
    SessionParticipantsUpdateBody,
)

if TYPE_CHECKING:
    from p3394.manifest import AgentManifest
    from p3394.security import PrincipalExtractor
    from p3394.session.cascade import LifecycleCascadeOrchestrator
    from p3394.session.elevation import ElevationRuntime
    from p3394.session.nesting import BudgetInheritanceResolver

__all__ = [
    "CHL_001",
    "CHL_002",
    "CHL_003",
    "CHL_004",
    "CHL_005",
    "RealSessionManagementHandler",
]

# ---------------------------------------------------------------------------
# Invariant code constants
# ---------------------------------------------------------------------------

DSP_001 = "DSP-001"
DSP_002 = "DSP-002"
DSP_003 = "DSP-003"
DSP_004 = "DSP-004"
DSP_005 = "DSP-005"
SEC_001 = "SEC-001"
SEC_002 = "SEC-002"
CTX_300 = "CTX-300"

# 7.2 BEGIN — children.update invariant codes (plan §5.2 CHL-001..005)
CHL_001 = "CHL-001"
CHL_002 = "CHL-002"
CHL_003 = "CHL-003"
CHL_004 = "CHL-004"
CHL_005 = "CHL-005"
# 7.2 END

# Known session.* verbs that this dispatcher handles (the eight reserved types).
# Anything else starting with ``session.`` is DSP-004.
_COMPARTMENT_UPDATE_TYPES: frozenset[str] = frozenset(
    {
        "session.context_variables.update",
        "session.participants.update",
        "session.budgets.update",
        "session.memory_pointers.update",
    }
)

_KNOWN_SESSION_TYPES: frozenset[str] = frozenset(
    {
        "session.create",
        "session.context_variables.update",
        "session.participants.update",
        "session.budgets.update",
        "session.memory_pointers.update",
        "session.children.update",
        "session.lifecycle.transition",
        "session.context.fetch",
        # 7.5 BEGIN — elevation verbs
        "session.elevation.request",
        "session.elevation.grant",
        # 7.5 END
    }
)

# Terminal states where fetch is still allowed (read-only retrospective).
# ARCHIVED is excluded — even fetch is rejected on archived sessions.
_FETCH_ALLOWED_TERMINAL_STATES: frozenset[LifecycleState] = frozenset(
    {LifecycleState.CLOSED, LifecycleState.FAILED, LifecycleState.ABORTED}
)

# States where lazy idle-timeout synthesized transitions start.
_IDLE_CHECK_ACTIVE_STATES: frozenset[LifecycleState] = frozenset(
    {LifecycleState.OPEN, LifecycleState.SUSPENDED}
)

# 7.2 BEGIN — states that trigger lifecycle cascade (plan §5.2 / OQ-41)
_CASCADE_TRIGGER_STATES: frozenset[LifecycleState] = frozenset(
    {
        LifecycleState.CLOSING,
        LifecycleState.CLOSED,
        LifecycleState.FAILED,
        LifecycleState.ABORTED,
        LifecycleState.ARCHIVED,
    }
)
# 7.2 END

_CITATION_S4 = "specs/04-session.md"


# ---------------------------------------------------------------------------
# Internal violation factory
# ---------------------------------------------------------------------------


def _violation(
    code: str,
    message: str,
    *,
    json_pointer: str = "/message_type",
    reason_code: ReasonCode = ReasonCode.UNKNOWN_CAPABILITY,
    severity: ViolationSeverity = ViolationSeverity.ERROR,
) -> SecurityViolation:
    return SecurityViolation(
        code=code,
        severity=severity,
        message=message,
        spec_citation=_CITATION_S4,
        json_pointer=json_pointer,
        reason_code=reason_code,
    )


def _error_envelope(
    violation: SecurityViolation,
    envelope: UmfEnvelope,
) -> UmfEnvelope:
    """Lift a SecurityViolation into an ``agent.error`` response envelope."""
    return violation_to_agent_error(
        violation,
        message_id=f"dsp-err:{envelope.message_id}:{uuid.uuid4().hex[:8]}",
        sender=envelope.recipient,
        recipient=envelope.sender,
        correlation_id=envelope.message_id,
        canonical_session_id=envelope.canonical_session_id,
    )


# ---------------------------------------------------------------------------
# RealSessionManagementHandler
# ---------------------------------------------------------------------------


class RealSessionManagementHandler:
    """Phase 6 implementation of the Phase 4 ``SessionManagementHandler`` Protocol.

    Replaces ``SessionManagementBootstrapStub`` root-and-branch (plan A9). The
    Protocol surface (``async def handle(envelope, *, manifest) -> UmfEnvelope``)
    is unchanged — Phase 4's ``HandleMessageRouter`` wires either implementation
    interchangeably.

    Construction:
      - ``store``: A ``SessionStore`` implementation (``InMemorySessionStore``
        or ``SqliteSessionStore``). Sub-agent 6.5 ships these; the dispatcher
        accepts the Protocol surface.
      - ``bootstrap``: Any object with an async ``bootstrap(envelope, *,
        manifest, authenticated_principal)`` method. Sub-agent 6.3 ships
        ``RealSessionBootstrap``; loosely typed here because 6.3 is in flight.
      - ``lifecycle_machine``: ``LifecycleStateMachine`` from sub-agent 6.1.
      - ``principal_extractor``: ``PrincipalExtractor`` from Phase 3.

    Spec: specs/04-session.md *Authorization is Per-Message* (line 279).
    Plan: plan/phase-06-session-core.md §5.4, A3/A4/A5/A19/A24.
    """

    def __init__(
        self,
        *,
        store: SessionStore,
        bootstrap: object,  # RealSessionBootstrap; loose typing — 6.3 in flight
        lifecycle_machine: LifecycleStateMachine,
        principal_extractor: PrincipalExtractor,
        budget_resolver: BudgetInheritanceResolver | None = None,
        elevation_runtime: ElevationRuntime | None = None,
        cascade_orchestrator: LifecycleCascadeOrchestrator | None = None,
    ) -> None:
        self._store = store
        self._bootstrap = bootstrap
        self._lifecycle_machine = lifecycle_machine
        self._principal_extractor = principal_extractor
        # 7.3 BEGIN
        self._budget_resolver = budget_resolver
        # Orchestrator post-merge wires the concrete BudgetInheritanceResolverImpl.
        # 7.3 END
        # 7.2 BEGIN
        self._cascade_orchestrator = cascade_orchestrator
        # None default; orchestrator post-merge wires the concrete
        # LifecycleCascadeOrchestrator. When None, cascade is skipped (no-op).
        # 7.2 END
        # 7.5 BEGIN
        self._elevation_runtime = elevation_runtime
        # None default; orchestrator post-merge wires (gated by --enable-elevation
        # flag per plan A18). When None, elevation verbs return a SEC-002 error.
        # 7.5 END

    async def handle(
        self,
        envelope: UmfEnvelope,
        *,
        manifest: AgentManifest,
    ) -> UmfEnvelope:
        """Dispatch + apply + persist + respond.

        DSP-001 defence-in-depth check runs first. Then principal extraction.
        Then (for non-create verbs) lazy idle-timeout check. Then per-message
        SEC-001/SEC-002 non-escalation checks. Then handler dispatch.

        Spec: §4 line 279 (authorization is per-message).
        Plan: plan/phase-06-session-core.md §5.4.
        """
        # ------------------------------------------------------------------
        # DSP-001: manifest MUST be OWNER_CAPABLE (defence-in-depth; the
        # Phase 4 router already enforces RTE-002 at routing time).
        # ------------------------------------------------------------------
        if not _is_owner_capable(manifest):
            return _error_envelope(
                _violation(
                    DSP_001,
                    (
                        "session_management handler requires the manifest to declare "
                        "session.ownership.role == 'owner_capable'; this manifest "
                        "does not (DSP-001 defence-in-depth). "
                        "Phase 4 router already enforces RTE-002 at routing time."
                    ),
                    json_pointer="/manifest/session/ownership/role",
                    reason_code=ReasonCode.UNKNOWN_CAPABILITY,
                ),
                envelope,
            )

        # ------------------------------------------------------------------
        # Route session.create directly to bootstrap (no principal extraction
        # needed here — bootstrap owns A20 / BSR-007 principal verification).
        # ------------------------------------------------------------------
        if envelope.message_type == "session.create":
            # authenticated_principal comes from metadata.service_principal
            # (populated by the adapter pipeline) or from a placeholder value.
            authenticated_principal = _extract_principal_from_envelope(envelope)
            if authenticated_principal is None:
                return _error_envelope(
                    _violation(
                        "DSP-INTERNAL",
                        "Cannot resolve authenticated_principal from envelope; "
                        "service_principal metadata absent on session.create "
                        "(adapter pipeline should have populated it).",
                        json_pointer="/metadata/service_principal",
                        reason_code=ReasonCode.INTERNAL_ERROR,
                    ),
                    envelope,
                )
            # Loose typing: 6.3 is in flight; bootstrap accepts the Protocol surface
            # async def bootstrap(envelope, *, manifest, authenticated_principal).
            # We cast to Any here to avoid attr-defined errors until 6.3 lands.
            bootstrap_any: typing.Any = self._bootstrap
            return await bootstrap_any.bootstrap(  # type: ignore[no-any-return]
                envelope,
                manifest=manifest,
                authenticated_principal=authenticated_principal,
            )

        # ------------------------------------------------------------------
        # For all other session.* verbs: validate the verb is known.
        # (DSP-004 is checked here before we try to look up the session.)
        # ------------------------------------------------------------------
        if envelope.message_type not in _KNOWN_SESSION_TYPES:
            return _error_envelope(
                _violation(
                    DSP_004,
                    (
                        f"message_type {envelope.message_type!r} matches the "
                        "'session.*' prefix but is not one of the eight reserved "
                        "session verb types (DSP-004). Phase 1 schema rejects "
                        "unknown body shapes; DSP-004 catches the dispatch-table miss."
                    ),
                    json_pointer="/message_type",
                    reason_code=ReasonCode.UNKNOWN_CAPABILITY,
                ),
                envelope,
            )

        # ------------------------------------------------------------------
        # Fetch the session record. session_id is in envelope.canonical_session_id.
        # ------------------------------------------------------------------
        canonical_session_id = envelope.canonical_session_id
        if canonical_session_id is None:
            return _error_envelope(
                _violation(
                    DSP_003,
                    (
                        "canonical_session_id is absent on a non-create session.* "
                        "envelope; cannot look up session state."
                    ),
                    json_pointer="/canonical_session_id",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                ),
                envelope,
            )

        record = await self._store.get(canonical_session_id)
        if record is None:
            return _error_envelope(
                _violation(
                    DSP_003,
                    (
                        f"Session {canonical_session_id!r} not found in the store; "
                        "the session may have expired or never existed (DSP-003)."
                    ),
                    json_pointer="/canonical_session_id",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                ),
                envelope,
            )

        # ------------------------------------------------------------------
        # A19: lazy idle-timeout enforcement.
        # ------------------------------------------------------------------
        record, timed_out = await self._apply_lazy_idle_timeout(record)

        # ------------------------------------------------------------------
        # SEC-001: per-message non-escalation check.
        # ------------------------------------------------------------------
        sec_err = self._check_non_escalation(envelope, record, manifest)
        if sec_err is not None:
            return _error_envelope(sec_err, envelope)

        # ------------------------------------------------------------------
        # Dispatch to the specific handler.
        # ------------------------------------------------------------------
        if envelope.message_type == "session.children.update":
            # Pre-merge stub for sub-agent 7.2.
            # Phase 6 CTX-300 short-circuit removed (plan A7 / §7 Phase 7 cleanup).
            # Sub-agent 7.2 lands _handle_children_update; this stub routes
            # to it so the dispatch table is wired before 7.2 merges.
            return await self._handle_children_update(
                envelope, record, manifest, canonical_session_id
            )

        if envelope.message_type == "session.lifecycle.transition":
            return await self._handle_lifecycle_transition(
                envelope, record, manifest, canonical_session_id
            )

        if envelope.message_type == "session.context.fetch":
            return await self._handle_context_fetch(envelope, record, canonical_session_id)

        if envelope.message_type in _COMPARTMENT_UPDATE_TYPES:
            return await self._handle_compartment_update(
                envelope, record, manifest, canonical_session_id, timed_out
            )

        # 7.5 BEGIN — elevation dispatch
        if envelope.message_type == "session.elevation.request":
            return await self._handle_elevation_request(envelope, record, manifest)

        if envelope.message_type == "session.elevation.grant":
            return await self._handle_elevation_grant(envelope, record, manifest)
        # 7.5 END

        # Should not be reachable — _KNOWN_SESSION_TYPES is exhaustive.
        return _error_envelope(  # pragma: no cover
            _violation(
                DSP_004,
                f"Unexpected message_type {envelope.message_type!r} slipped through "
                "dispatch table (internal error).",
                reason_code=ReasonCode.INTERNAL_ERROR,
            ),
            envelope,
        )

    # -----------------------------------------------------------------------
    # Lazy idle-timeout (plan A19)
    # -----------------------------------------------------------------------

    async def _apply_lazy_idle_timeout(
        self,
        record: SessionRecord,
    ) -> tuple[SessionRecord, bool]:
        """Apply lazy idle-timeout transitions if applicable.

        Returns (updated_record, timed_out_flag).

        When the hard timeout has elapsed, cascades through any non-terminal
        states to CLOSED. When only the soft (idle) timeout has elapsed and
        the session is OPEN, transitions to SUSPENDED.

        After any synthesized transition the record is persisted. The
        timed_out_flag is True when at least one synthesized transition fired.

        Plan A19 / §5.4 implementation guidance.
        """
        now = datetime.now(tz=UTC)
        budgets = record.context.budgets_and_constraints
        elapsed_ms = (now - record.last_activity_at).total_seconds() * 1000

        # Only check active (non-terminal) states.
        if record.lifecycle_state in TERMINAL_STATES:
            return record, False
        if record.lifecycle_state not in _IDLE_CHECK_ACTIVE_STATES:
            return record, False

        # Synthesize a ServicePrincipal that equals the record owner for FSM.
        author = record.owner

        timed_out = False

        # Hard timeout: cascade to CLOSED (via intermediate states as needed).
        if budgets.hard_timeout_ms is not None and elapsed_ms > budgets.hard_timeout_ms:
            timed_out = True
            # Cascade: OPEN/SUSPENDED → CLOSING → CLOSED
            current = record
            if current.lifecycle_state in (LifecycleState.OPEN, LifecycleState.SUSPENDED):
                body_to_closing = _synthetic_transition_body(
                    from_=current.lifecycle_state.value,
                    to="closing",
                    session_id=record.canonical_session_id,
                    epoch=current.context.epoch,
                )
                current = _safe_transition(
                    self._lifecycle_machine, current, body_to_closing, author=author
                )
            if current.lifecycle_state == LifecycleState.CLOSING:
                body_to_closed = _synthetic_transition_body(
                    from_="closing",
                    to="closed",
                    session_id=record.canonical_session_id,
                    epoch=current.context.epoch,
                )
                current = _safe_transition(
                    self._lifecycle_machine, current, body_to_closed, author=author
                )
            record = current
            await self._store.put(record)
            # 7.2 BEGIN — OQ-41: lazy idle-timeout cascade hook (plan §5.2)
            # When hard timeout synthesizes a CLOSED transition and the record
            # has child sessions, invoke cascade. Best-effort (plan A19).
            # No nested asyncio.run (ST-018) — already inside async context.
            if (
                self._cascade_orchestrator is not None
                and record.lifecycle_state in _CASCADE_TRIGGER_STATES
                and record.context.child_sessions
            ):
                await self._cascade_orchestrator.cascade(record, record.lifecycle_state)
            # 7.2 END
            return record, timed_out

        # Soft (idle) timeout: OPEN → SUSPENDED only.
        if (
            budgets.idle_timeout_ms is not None
            and elapsed_ms > budgets.idle_timeout_ms
            and record.lifecycle_state == LifecycleState.OPEN
        ):
            timed_out = True
            body_suspend = _synthetic_transition_body(
                from_="open",
                to="suspended",
                session_id=record.canonical_session_id,
                epoch=record.context.epoch,
            )
            record = _safe_transition(self._lifecycle_machine, record, body_suspend, author=author)
            await self._store.put(record)
            return record, timed_out

        return record, timed_out

    # -----------------------------------------------------------------------
    # DSP-002 / DSP-003 helpers
    # -----------------------------------------------------------------------

    def _check_owner_authorship(
        self,
        envelope: UmfEnvelope,
        record: SessionRecord,
    ) -> SecurityViolation | None:
        """DSP-002: envelope.sender MUST equal record.owner for owner-only verbs."""
        # We use the envelope sender field (a string) as a stand-in for the
        # resolved authenticated principal when metadata.service_principal
        # is not populated. The canonical check is same_party on ServicePrincipal,
        # which requires both to be ServicePrincipal instances.
        # Fall back to string comparison of sender vs owner.person when the
        # metadata does not carry a full ServicePrincipal.
        inbound_principal = _extract_principal_from_envelope(envelope)
        if inbound_principal is not None:
            if not same_party(inbound_principal, record.owner):
                return _violation(
                    DSP_002,
                    (
                        f"Owner-only verb {envelope.message_type!r} requires the "
                        "sender to be the session owner; the resolved principal "
                        f"{inbound_principal.person!r} does not match the recorded "
                        f"owner {record.owner.person!r} (DSP-002)."
                    ),
                    json_pointer="/sender",
                    reason_code=ReasonCode.UNKNOWN_CAPABILITY,
                )
        else:
            # Fall back to string comparison of envelope.sender vs owner.person.
            if envelope.sender != record.owner.person:
                return _violation(
                    DSP_002,
                    (
                        f"Owner-only verb {envelope.message_type!r} requires the "
                        f"sender {envelope.sender!r} to match the recorded session "
                        f"owner {record.owner.person!r} (DSP-002 string fallback)."
                    ),
                    json_pointer="/sender",
                    reason_code=ReasonCode.UNKNOWN_CAPABILITY,
                )
        return None

    def _check_participant_membership(
        self,
        envelope: UmfEnvelope,
        record: SessionRecord,
    ) -> SecurityViolation | None:
        """DSP-002 (fetch variant): sender must be in record.context.participants.

        ``ParticipantEntry.principal_id`` is a string identifier. We compare
        it against the envelope sender string and (when metadata carries a
        full ServicePrincipal) against the resolved principal's ``person``
        field, since that is what bootstrap populates as the principal_id.
        """
        inbound_principal = _extract_principal_from_envelope(envelope)
        sender_str = envelope.sender

        # Build the effective sender id (prefer resolved principal.person).
        effective_id = inbound_principal.person if inbound_principal is not None else sender_str

        # Check against participants tuple (ParticipantEntry.principal_id is a str).
        for participant in record.context.participants:
            pid: str = getattr(participant, "principal_id", "")
            if pid and pid in (effective_id, sender_str):
                return None  # found

        # Also accept if the sender IS the session owner (owner is always a participant).
        if inbound_principal is not None and same_party(inbound_principal, record.owner):
            return None
        if sender_str == record.owner.person:
            return None

        return _violation(
            DSP_002,
            (
                f"session.context.fetch requires the sender {envelope.sender!r} to "
                "appear in the session's participants list or to be the session owner; "
                "the sender is not recognized (DSP-002)."
            ),
            json_pointer="/sender",
            reason_code=ReasonCode.UNKNOWN_CAPABILITY,
        )

    @staticmethod
    def _check_terminal_state(
        envelope: UmfEnvelope,
        record: SessionRecord,
        *,
        allow_closed_fetch: bool = False,
    ) -> SecurityViolation | None:
        """DSP-003: reject mutation verbs on terminal sessions.

        For ``session.context.fetch``:
          - Allowed against CLOSED, FAILED, ABORTED (read-only retrospective).
          - Rejected against ARCHIVED (DSP-003).
        For all other verbs: rejected against any TERMINAL_STATE.
        """
        if record.lifecycle_state not in TERMINAL_STATES:
            return None  # not terminal — OK

        if allow_closed_fetch and record.lifecycle_state in _FETCH_ALLOWED_TERMINAL_STATES:
            return None  # retrospective fetch on closed/failed/aborted — OK

        return _violation(
            DSP_003,
            (
                f"Session {record.canonical_session_id!r} is in terminal state "
                f"{record.lifecycle_state.value!r}; mutation verbs are rejected "
                f"(DSP-003). session.context.fetch is allowed on "
                "closed/failed/aborted but NOT on archived."
            ),
            json_pointer="/canonical_session_id",
            reason_code=ReasonCode.MALFORMED_INPUT,
        )

    # -----------------------------------------------------------------------
    # SEC-001 / SEC-002 helpers
    # -----------------------------------------------------------------------

    def _check_non_escalation(
        self,
        envelope: UmfEnvelope,
        record: SessionRecord,
        manifest: AgentManifest,
    ) -> SecurityViolation | None:
        """SEC-001: per-message non-escalation check (§4 line 279).

        Verifies that the envelope's claimed security_context_level does not
        exceed the relationship ceiling declared in the manifest.
        """
        claimed_level = envelope.metadata.security_context_level
        if claimed_level is None:
            return None  # no claim — skip

        relationship_name = (
            envelope.metadata.relationship.value
            if envelope.metadata.relationship is not None
            else "client"  # conservative default
        )
        ceiling = relationship_ceiling_for(relationship_name, manifest)

        if not non_escalation_allows(ceiling, claimed_level):
            return _violation(
                SEC_001,
                (
                    f"Non-escalation invariant violated: envelope claims "
                    f"security_context_level={claimed_level!r} but the relationship "
                    f"ceiling is {ceiling!r} (SEC-001; §4 line 279 'authorization "
                    "is per-message')."
                ),
                json_pointer="/metadata/security_context_level",
                reason_code=ReasonCode.AUTHENTICATION_FAILED,
            )
        return None

    @staticmethod
    def _check_elevation_rejected(
        envelope: UmfEnvelope,
        record: SessionRecord,
    ) -> SecurityViolation | None:
        """SEC-002: elevation transition is phase-7-pending.

        If the inbound envelope claims ELEVATED but the stored session's
        security_context_level is STANDARD, the interactive elevation
        protocol is required — which is Phase 7.

        Note: SEC-001 has already verified the claimed level does not
        exceed the relationship ceiling; this check is specifically about
        the level TRANSITION from stored to claimed.
        """
        claimed_level = envelope.metadata.security_context_level
        if claimed_level is None:
            return None

        # Only relevant when the claimed level is ELEVATED (or higher) AND
        # the session's stored level is STANDARD (i.e., a transition is implied).
        stored_level = record.security_context_level
        if (
            claimed_level == SecurityContextLevel.ELEVATED
            and stored_level == SecurityContextLevel.STANDARD
        ):
            return _violation(
                SEC_002,
                (
                    "Security context elevation from STANDARD to ELEVATED requires "
                    "the interactive elevation protocol (Phase 7 / R3.2). "
                    "Phase 6 honours the non-escalation ceiling (SEC-001) but does "
                    "NOT implement the interactive elevation handshake (SEC-002)."
                ),
                json_pointer="/metadata/security_context_level",
                reason_code=ReasonCode.AUTHENTICATION_FAILED,
            )
        return None

    # -----------------------------------------------------------------------
    # DSP-005 session_id cross-check
    # -----------------------------------------------------------------------

    @staticmethod
    def _check_session_id_match(
        envelope: UmfEnvelope,
        body_session_id: str | None,
        canonical_session_id: str,
    ) -> SecurityViolation | None:
        """DSP-005: body.session_id (when present) MUST equal envelope.canonical_session_id."""
        if body_session_id is None:
            return None
        if body_session_id != canonical_session_id:
            return _violation(
                DSP_005,
                (
                    f"DSP-005: body.session_id {body_session_id!r} does not match "
                    f"envelope.canonical_session_id {canonical_session_id!r}. "
                    "Phase 1 deferred this check; Phase 6 enforces it."
                ),
                json_pointer="/body/session_id",
                reason_code=ReasonCode.MALFORMED_INPUT,
            )
        return None

    # -----------------------------------------------------------------------
    # Sub-handlers
    # -----------------------------------------------------------------------

    async def _handle_compartment_update(
        self,
        envelope: UmfEnvelope,
        record: SessionRecord,
        manifest: AgentManifest,
        canonical_session_id: str,
        timed_out: bool,
    ) -> UmfEnvelope:
        """Handle the four compartment-update verbs.

        Checks DSP-002 (owner-only) and DSP-003 (terminal state).
        Calls record.context.with_applied_delta to produce the new context.
        Persists and returns an ack envelope.
        """
        # DSP-002: owner-only authorship
        authz_err = self._check_owner_authorship(envelope, record)
        if authz_err is not None:
            return _error_envelope(authz_err, envelope)

        # DSP-003: terminal state rejection
        terminal_err = self._check_terminal_state(envelope, record)
        if terminal_err is not None:
            return _error_envelope(terminal_err, envelope)

        # Apply delta via SessionContext.with_applied_delta (sub-agent 6.2).
        # This is the epoch-advance site for compartment mutations (plan A11).
        body = envelope.body
        if not isinstance(
            body,
            (
                SessionContextVariablesUpdateBody,
                SessionParticipantsUpdateBody,
                SessionBudgetsUpdateBody,
                SessionMemoryPointersUpdateBody,
            ),
        ):
            return _error_envelope(
                _violation(
                    DSP_004,
                    f"Unexpected body type {type(body).__name__!r} for "
                    f"message_type {envelope.message_type!r}.",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                ),
                envelope,
            )

        # 7.3 BEGIN — BIR-006: validate session.budgets.update against child mode.
        if (
            isinstance(body, SessionBudgetsUpdateBody)
            and record.nesting_link is not None
            and self._budget_resolver is not None
        ):
            from p3394.session.budget import validate_session_budgets_update

            bir6_err = validate_session_budgets_update(
                record.nesting_link.budget_inheritance,
                len(body.operations),
            )
            if bir6_err is not None:
                return _error_envelope(bir6_err, envelope)
        # 7.3 END

        now = datetime.now(tz=UTC)
        try:
            new_context = record.context.with_applied_delta(body)
        except SessionContextError as exc:
            return _error_envelope(exc.violation, envelope)

        new_record = record.model_copy(
            update={
                "context": new_context,
                "last_activity_at": now,
            }
        )

        async with self._store.lock(canonical_session_id):
            await self._store.put(new_record)

        # A24-style ack: echo message_type + ".response" with updated epoch.
        response_type = envelope.message_type + ".response"
        response_metadata = EnvelopeMetadata(
            session_lifecycle=new_record.lifecycle_state,
            session_owner=new_record.owner,
            session_epoch=new_record.context.epoch,
            invoked_capability="session_management",
        )
        return UmfEnvelope(
            message_id=f"dsp-resp:{envelope.message_id}:{uuid.uuid4().hex[:8]}",
            sender=envelope.recipient,
            recipient=envelope.sender,
            message_type=response_type,
            content_type="application/json",
            body=body,
            correlation_id=envelope.message_id,
            canonical_session_id=canonical_session_id,
            metadata=response_metadata,
        )

    async def _handle_lifecycle_transition(
        self,
        envelope: UmfEnvelope,
        record: SessionRecord,
        manifest: AgentManifest,
        canonical_session_id: str,
    ) -> UmfEnvelope:
        """Handle ``session.lifecycle.transition``.

        A24: announce-not-request. The dispatcher returns a copy of the
        inbound envelope with updated metadata (no separate response type).

        Checks: DSP-002 (owner-only), DSP-003, DSP-005 (body.session_id).
        Applies via LifecycleStateMachine.transition, persists, returns.
        """
        body = envelope.body
        if not isinstance(body, SessionLifecycleTransitionBody):
            return _error_envelope(
                _violation(
                    DSP_004,
                    f"Expected SessionLifecycleTransitionBody; got {type(body).__name__!r}.",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                ),
                envelope,
            )

        # DSP-005: body.session_id must match envelope.canonical_session_id
        sid_err = self._check_session_id_match(envelope, body.session_id, canonical_session_id)
        if sid_err is not None:
            return _error_envelope(sid_err, envelope)

        # DSP-002: owner-only — participant-authored transitions rejected
        authz_err = self._check_owner_authorship(envelope, record)
        if authz_err is not None:
            return _error_envelope(authz_err, envelope)

        # DSP-003: terminal state check
        terminal_err = self._check_terminal_state(envelope, record)
        if terminal_err is not None:
            return _error_envelope(terminal_err, envelope)

        # Apply transition via LifecycleStateMachine (plan A4: sync).
        # The FSM is the authoritative epoch-advance site for lifecycle changes.
        # Phase 7: pass manifest so LFC-007 can consult archival opt-in (plan A23).
        try:
            new_record = self._lifecycle_machine.transition(
                record, body, author=record.owner, manifest=manifest
            )
        except SessionLifecycleError as exc:
            return _error_envelope(exc.violation, envelope)

        async with self._store.lock(canonical_session_id):
            await self._store.put(new_record)

        # 7.2 BEGIN — lifecycle cascade hook (OQ-41 + plan §5.2)
        # When the new state is a cascade-trigger state AND the parent has
        # registered child sessions, invoke the cascade orchestrator.
        # Best-effort: cascade failures are absorbed by the orchestrator (plan A19).
        # No nested asyncio.run (ST-018) — we are already inside an async context.
        if (
            self._cascade_orchestrator is not None
            and new_record.lifecycle_state in _CASCADE_TRIGGER_STATES
            and new_record.context.child_sessions
        ):
            await self._cascade_orchestrator.cascade(new_record, new_record.lifecycle_state)
        # 7.2 END

        # A24: return inbound envelope with updated metadata.
        # (announce-not-request; the transition message IS the announcement)
        updated_metadata = EnvelopeMetadata(
            **{
                **envelope.metadata.model_dump(mode="python"),
                "session_lifecycle": new_record.lifecycle_state,
                "session_epoch": new_record.context.epoch,
                "session_owner": new_record.owner,
                "invoked_capability": "session_management",
            }
        )
        return UmfEnvelope(
            message_id=f"dsp-lfc:{envelope.message_id}:{uuid.uuid4().hex[:8]}",
            sender=envelope.recipient,
            recipient=envelope.sender,
            message_type=envelope.message_type,
            content_type=envelope.content_type,
            body=body,
            correlation_id=envelope.message_id,
            canonical_session_id=canonical_session_id,
            metadata=updated_metadata,
        )

    async def _handle_context_fetch(
        self,
        envelope: UmfEnvelope,
        record: SessionRecord,
        canonical_session_id: str,
    ) -> UmfEnvelope:
        """Handle ``session.context.fetch``.

        Any-participant verb (DSP-002 relaxed to participant membership check).
        Allowed against CLOSED/FAILED/ABORTED (read-only retrospective; §4 line 229).
        Rejected against ARCHIVED (DSP-003).
        """
        body = envelope.body
        if not isinstance(body, SessionContextFetchBody):
            return _error_envelope(
                _violation(
                    DSP_004,
                    f"Expected SessionContextFetchBody; got {type(body).__name__!r}.",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                ),
                envelope,
            )

        # DSP-005: body.session_id must match envelope.canonical_session_id
        sid_err = self._check_session_id_match(
            envelope, getattr(body, "session_id", None), canonical_session_id
        )
        if sid_err is not None:
            return _error_envelope(sid_err, envelope)

        # DSP-002: any-participant check (NOT owner-only for fetch)
        participant_err = self._check_participant_membership(envelope, record)
        if participant_err is not None:
            return _error_envelope(participant_err, envelope)

        # DSP-003: terminal state check (fetch exemption for closed/failed/aborted)
        terminal_err = self._check_terminal_state(envelope, record, allow_closed_fetch=True)
        if terminal_err is not None:
            return _error_envelope(terminal_err, envelope)

        # Build the fetch response (plan A23).
        snapshot = record.context.snapshot()
        response_body = SessionContextFetchResponseBody(
            canonical_session_id=canonical_session_id,
            session_epoch=record.context.epoch,
            session_context=snapshot,
        )
        response_metadata = EnvelopeMetadata(
            session_lifecycle=record.lifecycle_state,
            session_owner=record.owner,
            session_epoch=record.context.epoch,
            invoked_capability="session_management",
        )
        return UmfEnvelope(
            message_id=f"dsp-fetch:{envelope.message_id}:{uuid.uuid4().hex[:8]}",
            sender=envelope.recipient,
            recipient=envelope.sender,
            message_type="session.context.fetch.response",
            content_type="application/json",
            body=response_body,
            correlation_id=envelope.message_id,
            canonical_session_id=canonical_session_id,
            metadata=response_metadata,
        )

    # 7.5 BEGIN — elevation handlers

    async def _handle_elevation_request(
        self,
        envelope: UmfEnvelope,
        record: SessionRecord,
        manifest: AgentManifest,
    ) -> UmfEnvelope:
        """Handle ``session.elevation.request`` — route to ElevationRuntime.

        When no ElevationRuntime is wired (``self._elevation_runtime is None``),
        returns a SEC-002 error. Otherwise delegates to
        ``ElevationRuntime.request_elevation``.

        Plan: plan/phase-07-session-nesting.md §5.5 (sub-agent 7.5).
        """
        if self._elevation_runtime is None:
            return _error_envelope(
                _violation(
                    SEC_002,
                    (
                        "Security context elevation requires the elevation runtime "
                        "to be wired (--enable-elevation flag; plan A18). "
                        "The elevation runtime is not configured in this deployment "
                        "(SEC-002)."
                    ),
                    json_pointer="/message_type",
                    reason_code=ReasonCode.AUTHENTICATION_FAILED,
                ),
                envelope,
            )

        body = envelope.body
        if not isinstance(body, SessionElevationRequestBody):
            return _error_envelope(
                _violation(
                    DSP_004,
                    f"Expected SessionElevationRequestBody; got {type(body).__name__!r}.",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                ),
                envelope,
            )

        return await self._elevation_runtime.request_elevation(
            envelope, body, record, manifest=manifest
        )

    async def _handle_elevation_grant(
        self,
        envelope: UmfEnvelope,
        record: SessionRecord,
        manifest: AgentManifest,
    ) -> UmfEnvelope:
        """Handle ``session.elevation.grant`` — route to ElevationRuntime.

        When no ElevationRuntime is wired, returns SEC-002. Otherwise
        delegates to ``ElevationRuntime.issue_grant``.

        Plan: plan/phase-07-session-nesting.md §5.5 (sub-agent 7.5).
        """
        if self._elevation_runtime is None:
            return _error_envelope(
                _violation(
                    SEC_002,
                    (
                        "Security context elevation requires the elevation runtime "
                        "to be wired (--enable-elevation flag; plan A18). "
                        "The elevation runtime is not configured in this deployment "
                        "(SEC-002)."
                    ),
                    json_pointer="/message_type",
                    reason_code=ReasonCode.AUTHENTICATION_FAILED,
                ),
                envelope,
            )

        body = envelope.body
        if not isinstance(body, SessionElevationGrantBody):
            return _error_envelope(
                _violation(
                    DSP_004,
                    f"Expected SessionElevationGrantBody; got {type(body).__name__!r}.",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                ),
                envelope,
            )

        return await self._elevation_runtime.issue_grant(envelope, body, record, manifest=manifest)

    # 7.5 END

    # 7.2 BEGIN — _handle_children_update real implementation

    async def _handle_children_update(
        self,
        envelope: UmfEnvelope,
        record: SessionRecord,
        manifest: AgentManifest,
        canonical_session_id: str,
    ) -> UmfEnvelope:
        """Handle ``session.children.update`` — CHL-001..005 enforcement.

        Sub-agent 7.2 deliverable per plan/phase-07-session-nesting.md §5.2.
        The Phase 6 CTX-300 short-circuit is removed (plan A7).

        Enforces:
          CHL-001: add op's canonical_session_id MUST resolve via store.get().
          CHL-002: add op's canonical_session_id MUST NOT already exist in
                   parent.context.child_sessions.
          CHL-003: remove op MUST cite a child whose store record is TERMINAL.
          CHL-004: add op's value.owner_principal MUST equal child_record.owner.
          CHL-005: parent's lifecycle_state MUST be in {OPEN, SUSPENDED}.

        Spec: §4 *Nesting* lines 295–311.
        Plan: plan/phase-07-session-nesting.md §5.2.
        """
        # Body type check.
        body = envelope.body
        if not isinstance(body, SessionChildrenUpdateBody):
            return _error_envelope(
                _violation(
                    DSP_004,
                    f"Expected SessionChildrenUpdateBody; got {type(body).__name__!r}.",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                ),
                envelope,
            )

        # DSP-005: body.session_id must match envelope.canonical_session_id
        sid_err = self._check_session_id_match(
            envelope, getattr(body, "session_id", None), canonical_session_id
        )
        if sid_err is not None:
            return _error_envelope(sid_err, envelope)

        # DSP-002: owner-only authorship
        authz_err = self._check_owner_authorship(envelope, record)
        if authz_err is not None:
            return _error_envelope(authz_err, envelope)

        # CHL-005: parent MUST be in {OPEN, SUSPENDED}.
        if record.lifecycle_state not in _IDLE_CHECK_ACTIVE_STATES:
            return _error_envelope(
                _violation(
                    CHL_005,
                    (
                        f"session.children.update requires parent lifecycle_state "
                        f"in {{open, suspended}}; parent {canonical_session_id!r} "
                        f"is {record.lifecycle_state.value!r} (CHL-005)."
                    ),
                    json_pointer="/canonical_session_id",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                ),
                envelope,
            )

        # Build the current set of registered child ids for duplicate checks.
        registered_child_ids: set[str] = {
            e.canonical_session_id for e in record.context.child_sessions
        }

        # Validate each operation.
        for op in body.operations:
            # Extract child_id from path: /child_sessions/<child_id>
            prefix = "/child_sessions/"
            if not op.path.startswith(prefix):
                return _error_envelope(
                    _violation(
                        DSP_004,
                        f"children.update op path {op.path!r} does not start with "
                        f"{prefix!r} (DSP-004 prefix violation).",
                        json_pointer="/body/operations",
                        reason_code=ReasonCode.MALFORMED_INPUT,
                    ),
                    envelope,
                )
            child_id = op.path[len(prefix) :]
            if not child_id:
                return _error_envelope(
                    _violation(
                        DSP_004,
                        f"children.update op path {op.path!r} has empty child id segment.",
                        json_pointer="/body/operations",
                        reason_code=ReasonCode.MALFORMED_INPUT,
                    ),
                    envelope,
                )

            if op.op in (DeltaOp.ADD, DeltaOp.SET, DeltaOp.REPLACE):
                # CHL-001: child must resolve in the store.
                child_record = await self._store.get(child_id)
                if child_record is None:
                    return _error_envelope(
                        _violation(
                            CHL_001,
                            (
                                f"session.children.update add: child session "
                                f"{child_id!r} does not resolve in the store "
                                "(CHL-001). Parents must only register children "
                                "that exist."
                            ),
                            json_pointer=op.path,
                            reason_code=ReasonCode.MALFORMED_INPUT,
                        ),
                        envelope,
                    )

                # CHL-002: no duplicate registration.
                if child_id in registered_child_ids:
                    return _error_envelope(
                        _violation(
                            CHL_002,
                            (
                                f"session.children.update add: child session "
                                f"{child_id!r} is already registered in parent "
                                f"{canonical_session_id!r} child_sessions (CHL-002)."
                            ),
                            json_pointer=op.path,
                            reason_code=ReasonCode.MALFORMED_INPUT,
                        ),
                        envelope,
                    )

                # CHL-004: owner_principal must match child record's owner.
                if isinstance(op.value, dict):
                    entry_owner_principal = op.value.get("owner_principal", "")
                else:
                    entry_owner_principal = getattr(op.value, "owner_principal", "")
                if str(entry_owner_principal) != child_record.owner.person:
                    return _error_envelope(
                        _violation(
                            CHL_004,
                            (
                                f"session.children.update add: value.owner_principal "
                                f"{entry_owner_principal!r} does not match child "
                                f"record's owner {child_record.owner.person!r} (CHL-004)."
                            ),
                            json_pointer=op.path,
                            reason_code=ReasonCode.MALFORMED_INPUT,
                        ),
                        envelope,
                    )

                # Track newly registered id for subsequent duplicate checks.
                registered_child_ids.add(child_id)

            elif op.op == DeltaOp.REMOVE:
                # CHL-003: child must be in TERMINAL_STATES before removal.
                child_record = await self._store.get(child_id)
                if child_record is not None and child_record.lifecycle_state not in TERMINAL_STATES:
                    return _error_envelope(
                        _violation(
                            CHL_003,
                            (
                                f"session.children.update remove: child session "
                                f"{child_id!r} is in non-terminal state "
                                f"{child_record.lifecycle_state.value!r}; can only "
                                "remove from parent's child_sessions when the child "
                                "is in a terminal state (CHL-003)."
                            ),
                            json_pointer=op.path,
                            reason_code=ReasonCode.MALFORMED_INPUT,
                        ),
                        envelope,
                    )

        # All invariants satisfied — apply the delta.
        now = datetime.now(tz=UTC)
        try:
            new_context = record.context.with_applied_delta(body)
        except SessionContextError as exc:
            return _error_envelope(exc.violation, envelope)

        new_record = record.model_copy(
            update={
                "context": new_context,
                "last_activity_at": now,
            }
        )

        async with self._store.lock(canonical_session_id):
            await self._store.put(new_record)

        # A24-style ack: echo message_type + ".response" with updated epoch.
        response_type = envelope.message_type + ".response"
        response_metadata = EnvelopeMetadata(
            session_lifecycle=new_record.lifecycle_state,
            session_owner=new_record.owner,
            session_epoch=new_record.context.epoch,
            invoked_capability="session_management",
        )
        return UmfEnvelope(
            message_id=f"dsp-resp:{envelope.message_id}:{uuid.uuid4().hex[:8]}",
            sender=envelope.recipient,
            recipient=envelope.sender,
            message_type=response_type,
            content_type="application/json",
            body=body,
            correlation_id=envelope.message_id,
            canonical_session_id=canonical_session_id,
            metadata=response_metadata,
        )

    # 7.2 END


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------


def _is_owner_capable(manifest: AgentManifest) -> bool:
    """Return True iff the manifest declares session.ownership.role == OWNER_CAPABLE."""
    session = manifest.session
    if session is None or session.ownership is None:
        return False
    return session.ownership.role == SessionOwnershipRole.OWNER_CAPABLE


def _extract_principal_from_envelope(envelope: UmfEnvelope) -> ServicePrincipal | None:
    """Extract the authenticated principal from the envelope's service_principal metadata.

    The adapter pipeline populates ``envelope.metadata.service_principal`` after
    token extraction. If absent, returns None (the dispatcher raises INTERNAL_ERROR).
    """
    return envelope.metadata.service_principal


def _synthetic_transition_body(
    *,
    from_: str,
    to: str,
    session_id: str,
    epoch: int,
) -> SessionLifecycleTransitionBody:
    """Build a SessionLifecycleTransitionBody for lazy idle-timeout enforcement.

    The body is constructed for internal use by the dispatcher (A19); it
    carries the ``author`` as the session owner (enforced externally).

    Note: Not all (from_, to) pairs are valid at the Phase 1 wire level.
    ``PROVISIONING → OPEN`` is the only transition not reachable via wire
    bodies; the pairs used here are ``open → suspended``, ``open → closing``,
    ``suspended → closing``, ``closing → closed`` — all wire-valid.
    """
    return SessionLifecycleTransitionBody.model_validate(
        {
            "from": from_,
            "to": to,
            "expected_epoch": epoch,
            "session_id": session_id,
            "reason": "lazy-idle-timeout-synthesized",
        }
    )


def _safe_transition(
    machine: LifecycleStateMachine,
    record: SessionRecord,
    body: SessionLifecycleTransitionBody,
    *,
    author: ServicePrincipal,
) -> SessionRecord:
    """Apply a lifecycle transition, returning the original record on failure.

    Used by the lazy idle-timeout code paths where a synthesized transition
    may occasionally fail (e.g., if the record was already updated concurrently).
    The ``# pragma: no cover`` branch is the failure path — it should never be
    reached in well-ordered execution (plan A5 per-session lock prevents races).
    """
    try:
        return machine.transition(record, body, author=author)
    except SessionLifecycleError:  # pragma: no cover
        return record
