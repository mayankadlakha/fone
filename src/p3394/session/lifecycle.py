"""Session lifecycle state machine — seven-state FSM per §4.

Phase 6 deliverable per plan/phase-06-session-core.md §5.1.
Phase 7 extension (sub-agent 7.1): LFC-007 gate is now manifest-driven
instead of the unconditional ARCHIVAL_ENABLED=False guard. Archival
requires ``manifest.session.archival.enabled is True``; the
``ARCHIVAL_ENABLED`` class constant is removed (replaced by a runtime
manifest check per plan/phase-07-session-nesting.md A23 / §5.1).

This module is **pre-landed by the orchestrator** with the public surface
(``PERMITTED_TRANSITIONS`` table, ``TERMINAL_STATES`` set,
``SessionLifecycleError``, ``LifecycleStateMachine`` class signature).
Sub-agent 6.1 fills in the ``transition`` body and ships
``tests/session/test_lifecycle.py``.

Invariant codes enforced (LFC-001 .. LFC-007) — see plan §5.1 invariants
table for the full citation set.

Spec: specs/04-session.md *Lifecycle State*, *Lifecycle Rules*.
Plan: plan/phase-06-session-core.md A6 / A8 / A11 / A17, §5.1;
      plan/phase-07-session-nesting.md A23 / §5.1 (LFC-007 flip).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from p3394.security import SecurityViolation, ViolationSeverity, same_party
from p3394.umf import (
    LifecycleState,
    ReasonCode,
    SecurityContextLevel,
    ServicePrincipal,
    SessionLifecycleTransitionBody,
)

if TYPE_CHECKING:
    from p3394.manifest import AgentManifest
    from p3394.session.storage import SessionRecord

__all__ = [
    "PERMITTED_TRANSITIONS",
    "TERMINAL_STATES",
    "LifecycleStateMachine",
    "SessionLifecycleError",
]


# ---------------------------------------------------------------------------
# Permitted (from, to) transition set (§4 lines 245–258)
# ---------------------------------------------------------------------------

PERMITTED_TRANSITIONS: frozenset[tuple[LifecycleState, LifecycleState]] = frozenset(
    {
        (LifecycleState.PROVISIONING, LifecycleState.OPEN),
        (LifecycleState.OPEN, LifecycleState.SUSPENDED),
        (LifecycleState.SUSPENDED, LifecycleState.OPEN),
        (LifecycleState.OPEN, LifecycleState.CLOSING),
        (LifecycleState.SUSPENDED, LifecycleState.CLOSING),
        (LifecycleState.CLOSING, LifecycleState.CLOSED),
        (LifecycleState.OPEN, LifecycleState.FAILED),
        (LifecycleState.SUSPENDED, LifecycleState.FAILED),
        (LifecycleState.CLOSING, LifecycleState.FAILED),
        (LifecycleState.OPEN, LifecycleState.ABORTED),
        (LifecycleState.SUSPENDED, LifecycleState.ABORTED),
        (LifecycleState.CLOSING, LifecycleState.ABORTED),
        # ARCHIVED transitions exist in the table but are gated by LFC-007.
        (LifecycleState.CLOSED, LifecycleState.ARCHIVED),
        (LifecycleState.FAILED, LifecycleState.ARCHIVED),
        (LifecycleState.ABORTED, LifecycleState.ARCHIVED),
    }
)
"""Set of (from, to) pairs that the LifecycleStateMachine accepts.

§4 lines 245–258. ARCHIVED transitions are present but gated by the
manifest opt-in (``manifest.session.archival.enabled is True``); Phase 7
replaces the Phase 6 ``ARCHIVAL_ENABLED = False`` constant with this
manifest-driven check (plan A23 / LFC-007 flip)."""


TERMINAL_STATES: frozenset[LifecycleState] = frozenset(
    {
        LifecycleState.CLOSED,
        LifecycleState.FAILED,
        LifecycleState.ABORTED,
        LifecycleState.ARCHIVED,
    }
)
"""Lifecycle states from which only ARCHIVED is reachable (LFC-001).

§4 line 257: terminal states reset the security context to STANDARD and
reject all transitions other than the manifest-gated archival path
(LFC-007; Phase 7 manifest-driven opt-in per plan A23)."""


# ---------------------------------------------------------------------------
# Exception
# ---------------------------------------------------------------------------


class SessionLifecycleError(Exception):
    """Raised by ``LifecycleStateMachine.transition`` on rule failure.

    Carries the originating ``SecurityViolation`` so adapters can lift it
    into an ``agent.error`` envelope via Phase 3's
    ``violation_to_agent_error``.
    """

    def __init__(self, violation: SecurityViolation) -> None:
        super().__init__(violation.message)
        self.violation = violation


# ---------------------------------------------------------------------------
# LifecycleStateMachine
# ---------------------------------------------------------------------------


class LifecycleStateMachine:
    """Pure functional state machine over ``SessionRecord.lifecycle_state``.

    Phase 6 implements every transition reachable in ``session`` mode
    (PROVISIONING → OPEN, OPEN ⇄ SUSPENDED, OPEN/SUSPENDED → CLOSING →
    CLOSED, OPEN/SUSPENDED/CLOSING → FAILED/ABORTED). The ARCHIVED
    transition is now manifest-driven (Phase 7 / plan A23 / LFC-007 flip):
    it requires ``manifest.session.archival.enabled is True``; without the
    opt-in the transition is rejected with LFC-007.

    Phase 7 change: ``ARCHIVAL_ENABLED`` class constant is removed. The
    archival gate is now evaluated from the ``manifest`` parameter on each
    call to ``transition``. Existing Phase 6 callers that pass
    ``manifest=None`` (default) continue to work — they receive LFC-007
    with the new "archival requires manifest.session.archival.enabled = true"
    message when attempting ARCHIVED, which is identical in effect to the
    Phase 6 unconditional rejection.

    The machine is **stateless**: every public method is a class method
    that takes a record + body + author and returns a new record.
    Construction is unnecessary; sub-agents may instantiate for
    ergonomics but the dispatcher uses the class methods directly.

    Plan: plan/phase-07-session-nesting.md A23 / §5.1 (LFC-007 flip).
    """

    @classmethod
    def transition(
        cls,
        record: SessionRecord,
        body: SessionLifecycleTransitionBody,
        *,
        author: ServicePrincipal,
        manifest: AgentManifest | None = None,
    ) -> SessionRecord:
        """Apply a lifecycle transition; return a NEW frozen ``SessionRecord``.

        Enforces LFC-001 through LFC-007 in fail-fast order:

          LFC-004: ``author`` MUST equal ``record.owner`` (owner-only
                   authorship). Checked first — authz before state checks.
          LFC-003: body.from_ MUST equal record.lifecycle_state (catches
                   stale clients sending transitions against an old state).
          LFC-001: Monotonicity — TERMINAL_STATES reject all transitions
                   except to ARCHIVED (itself gated by LFC-007).
          LFC-002: (record.lifecycle_state, body.to) MUST be in
                   PERMITTED_TRANSITIONS.
          LFC-007: On entry to ARCHIVED, requires
                   ``manifest.session.archival.enabled is True``; raises if
                   manifest is None, manifest.session is None,
                   manifest.session.archival is None, or
                   manifest.session.archival.enabled is False.
                   (Phase 7 manifest-driven gate; replaces the Phase 6
                   ``ARCHIVAL_ENABLED = False`` constant.)
          LFC-005: epoch advances by exactly 1 (centralized here via
                   model_copy; see note below).
          LFC-006: On entry to {CLOSED, FAILED, ABORTED}, the returned
                   record's security_context_level resets to STANDARD.
          Archival write: On successful ARCHIVED transition,
                   ``archived_at`` and ``archived_by_principal`` are
                   populated on the returned record.

        Args:
          record: The current frozen ``SessionRecord``.
          body: The validated ``SessionLifecycleTransitionBody`` from the
              inbound envelope (Phase 1 already shape-checks the
              (from_, to) pair against the wire-level permitted set).
          author: The session owner ``ServicePrincipal`` resolved from
              the inbound envelope's ``metadata.session_owner`` /
              ``sender`` (the dispatcher passes the resolved value).
          manifest: The serving agent's ``AgentManifest``. Required only
              when the target is ARCHIVED (LFC-007 gate); all other
              transitions accept ``None`` safely. Phase 6 callers that
              do not pass ``manifest`` default to ``None`` and are
              unaffected for non-archival transitions.

        Returns:
          A new frozen ``SessionRecord`` with updated ``lifecycle_state``,
          advanced ``epoch``, (on terminal entry) reset
          ``security_context_level``, and (on ARCHIVED entry) populated
          ``archived_at`` + ``archived_by_principal``.

        Raises:
          SessionLifecycleError: any LFC-* invariant violation.

        Notes:
          LFC-005 / §3 line 231 / §4 line 706 — epoch must advance by
          exactly 1 per applied transition.  Sub-agent 6.2 owns
          ``SessionContext.with_applied_delta`` which is the canonical
          epoch-advance site for compartment mutations.  Lifecycle
          transitions do NOT mutate any compartment; they advance only
          the epoch.  We therefore use ``record.context.model_copy(
          update={"epoch": record.context.epoch + 1})`` directly, citing
          this as the sole exception to the "epoch only via
          with_applied_delta" rule (plan A11 covers compartment updates;
          lifecycle transitions are a separate code path that must also
          advance epoch per §4 line 706).
        """
        # ------------------------------------------------------------------
        # LFC-004: author MUST equal record.owner (owner-only authorship).
        # Use same_party (TOK-006) — field-by-field canonical predicate.
        # ------------------------------------------------------------------
        if not same_party(author, record.owner):
            raise SessionLifecycleError(
                SecurityViolation(
                    code="LFC-004",
                    severity=ViolationSeverity.ERROR,
                    message=(
                        "session.lifecycle.transition MUST be authored by the session "
                        "owner; the provided author does not match the recorded owner"
                    ),
                    spec_citation="specs/04-session.md line 243",
                    json_pointer="/metadata/sender",
                    reason_code=ReasonCode.UNKNOWN_CAPABILITY,
                )
            )

        # ------------------------------------------------------------------
        # LFC-003: body.from_ MUST equal record.lifecycle_state.
        # body.from_ is a string Literal; compare against enum .value.
        # ------------------------------------------------------------------
        if body.from_ != record.lifecycle_state.value:
            raise SessionLifecycleError(
                SecurityViolation(
                    code="LFC-003",
                    severity=ViolationSeverity.ERROR,
                    message=(
                        f"session.lifecycle.transition body.from={body.from_!r} does "
                        f"not match current lifecycle_state={record.lifecycle_state.value!r}; "
                        "stale transition body"
                    ),
                    spec_citation="specs/04-session.md Lifecycle Rules",
                    json_pointer="/body/from",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                )
            )

        # ------------------------------------------------------------------
        # Resolve target_state from body.to string.
        # ------------------------------------------------------------------
        target_state = LifecycleState(body.to)

        # ------------------------------------------------------------------
        # LFC-001: Monotonicity — terminal states only allow ARCHIVED.
        # Checked before LFC-002 so the error code is LFC-001 when a
        # terminal record is the source, matching the spec's priority.
        # ------------------------------------------------------------------
        if (
            record.lifecycle_state in TERMINAL_STATES
            and target_state is not LifecycleState.ARCHIVED
        ):
            raise SessionLifecycleError(
                SecurityViolation(
                    code="LFC-001",
                    severity=ViolationSeverity.ERROR,
                    message=(
                        f"monotonicity violation: lifecycle_state="
                        f"{record.lifecycle_state.value!r} is a terminal state; "
                        f"only transition to 'archived' is permitted (gated by LFC-007), "
                        f"but requested target={target_state.value!r}"
                    ),
                    spec_citation="specs/04-session.md Lifecycle Rules line 257",
                    json_pointer="/body/to",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                )
            )

        # ------------------------------------------------------------------
        # LFC-002: (from, to) pair MUST be in PERMITTED_TRANSITIONS.
        # ------------------------------------------------------------------
        if (record.lifecycle_state, target_state) not in PERMITTED_TRANSITIONS:
            raise SessionLifecycleError(
                SecurityViolation(
                    code="LFC-002",
                    severity=ViolationSeverity.ERROR,
                    message=(
                        f"transition ({record.lifecycle_state.value!r}, "
                        f"{target_state.value!r}) is not permitted; "
                        "see PERMITTED_TRANSITIONS table"
                    ),
                    spec_citation="specs/04-session.md Seven-State Lifecycle lines 245-258",
                    json_pointer="/body/to",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                )
            )

        # ------------------------------------------------------------------
        # LFC-007: ARCHIVED transition requires manifest opt-in.
        # Phase 7 manifest-driven gate (plan A23 / §5.1 LFC-007 flip):
        # archival requires manifest.session.archival.enabled is True.
        # When manifest is None (Phase 6 callers) or when the archival
        # block is absent/disabled, LFC-007 fires with the new reason text.
        # ------------------------------------------------------------------
        if target_state is LifecycleState.ARCHIVED:
            archival_enabled = (
                manifest is not None
                and manifest.session is not None
                and manifest.session.archival is not None
                and manifest.session.archival.enabled is True
            )
            if not archival_enabled:
                raise SessionLifecycleError(
                    SecurityViolation(
                        code="LFC-007",
                        severity=ViolationSeverity.ERROR,
                        message=(
                            "archival requires manifest.session.archival.enabled = true; "
                            "the manifest does not opt in to archival or no manifest "
                            "was supplied (LFC-007)"
                        ),
                        spec_citation="specs/04-session.md line 259; "
                        "plan/phase-07-session-nesting.md A23",
                        json_pointer="/body/to",
                        reason_code=ReasonCode.INTERNAL_ERROR,
                    )
                )

        # ------------------------------------------------------------------
        # LFC-005: epoch advances by exactly 1.
        # Lifecycle transitions do not mutate any compartment — only epoch.
        # Using model_copy(update={...}) on the frozen SessionContext is the
        # correct Pydantic v2 pattern for copy-on-write frozen models.
        # Sub-agent 6.2 owns with_applied_delta for compartment mutations;
        # the lifecycle FSM is the one other site that must advance epoch
        # per §4 line 706 ("MUST advance by exactly 1").
        # ------------------------------------------------------------------
        new_context = record.context.model_copy(update={"epoch": record.context.epoch + 1})

        # ------------------------------------------------------------------
        # LFC-006: On entry to {CLOSED, FAILED, ABORTED}, security context
        # MUST reset to STANDARD (§4 line 257, line 283).
        # ARCHIVED is gated by LFC-007 and cannot be reached here in Phase 6;
        # when Phase 7 enables archival, the security reset for ARCHIVED is
        # out of scope per the §4 citation which names only the three states.
        # ------------------------------------------------------------------
        terminal_reset_states = frozenset(
            {LifecycleState.CLOSED, LifecycleState.FAILED, LifecycleState.ABORTED}
        )
        new_security_context_level = (
            SecurityContextLevel.STANDARD
            if target_state in terminal_reset_states
            else record.security_context_level
        )

        # ------------------------------------------------------------------
        # Return a new frozen SessionRecord with updated fields.
        # last_activity_at is refreshed to now (UTC) per plan A19 — the
        # dispatcher's lazy idle-check compares now against this stamp on
        # every subsequent inbound message.
        #
        # Phase 7: on ARCHIVED transition, populate archived_at +
        # archived_by_principal (plan A23; spec §4 line 259 archival marker).
        # ------------------------------------------------------------------
        now = datetime.now(tz=UTC)
        extra_updates: dict[str, object] = {}
        if target_state is LifecycleState.ARCHIVED:
            extra_updates["archived_at"] = now
            extra_updates["archived_by_principal"] = author

        return record.model_copy(
            update={
                "lifecycle_state": target_state,
                "context": new_context,
                "security_context_level": new_security_context_level,
                "last_activity_at": now,
                **extra_updates,
            }
        )
