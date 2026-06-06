"""Lifecycle cascade orchestrator — best-effort parent→child cascade.

Phase 7 deliverable per plan/phase-07-session-nesting.md §5.2 (sub-agent 7.2).

Pre-landed by the orchestrator with the public surface (``CascadeSignal``,
``LifecycleCascadeOrchestrator`` class signature, ``OutboundDispatcher``
Protocol, ``default_on_parent_closed`` static helper). Sub-agent 7.2
fills in the ``cascade`` body and ships ``tests/session/test_cascade.py``,
``test_children_update.py``, ``test_interop_cli_to_openapi_nested.py``.

Spec: specs/04-session.md *Lifecycle Cascade* (lines 303–311), *Failover*
      (line 337).
Plan: plan/phase-07-session-nesting.md A4, A5, A8, A19, A24, §5.2.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Literal, Protocol

from pydantic import BaseModel, ConfigDict

from p3394.logging import SESSION, get_logger
from p3394.umf import EnvelopeMetadata, LifecycleState, UmfEnvelope
from p3394.umf.session_bodies import SessionLifecycleTransitionBody

if TYPE_CHECKING:
    from p3394.session.storage import SessionRecord, SessionStore

__all__ = [
    "CascadeSignal",
    "LifecycleCascadeOrchestrator",
    "OutboundDispatcher",
]

_LOG = get_logger(SESSION)

# ---------------------------------------------------------------------------
# States that trigger cascade (§4 lines 303–311)
# ---------------------------------------------------------------------------

_CASCADE_TRIGGER_STATES: frozenset[LifecycleState] = frozenset(
    {
        LifecycleState.CLOSING,
        LifecycleState.CLOSED,
        LifecycleState.FAILED,
        LifecycleState.ABORTED,
        LifecycleState.ARCHIVED,
    }
)

# Wire-permitted (from_, to) pairs per Phase 1 SessionLifecycleTransitionBody.
# Pairs NOT in this set require model_construct to bypass the wire validator
# (ST-019: Phase 1's wire set is a strict subset of the FSM's PERMITTED_TRANSITIONS).
_WIRE_PERMITTED: frozenset[tuple[str, str]] = frozenset(
    {
        ("open", "suspended"),
        ("suspended", "open"),
        ("open", "closing"),
        ("suspended", "closing"),
        ("closing", "closed"),
        ("closing", "failed"),
        ("closing", "aborted"),
        ("closed", "archived"),
        ("failed", "archived"),
        ("aborted", "archived"),
    }
)

# ---------------------------------------------------------------------------
# OutboundDispatcher Protocol
# ---------------------------------------------------------------------------


class OutboundDispatcher(Protocol):
    """Narrow Protocol for outbound envelope dispatch.

    Sub-agent 7.2 wires the concrete implementation: the orchestrator's
    post-merge construction site (``serve_cmd.py`` / ``adapters/openapi/app.py``)
    selects between Phase 4's CLI outbound surface and Phase 5's
    ``OpenApiOutboundClient`` based on the child's recorded
    ``declared_channel``.

    The Protocol returns ``None`` on best-effort dispatch failure
    (network unreachable, child store gone) so the cascade orchestrator
    can mark the entry ``failed_to_signal`` / ``aborted_on_loss`` per
    plan A19 / A24 — plan §5.2 best-effort discipline.
    """

    async def dispatch(self, envelope: UmfEnvelope) -> UmfEnvelope | None:
        """Dispatch an outbound ``UmfEnvelope`` to the child session's channel.

        Returns the child's response envelope, or ``None`` if the child is
        unreachable (network error, child store gone, etc.). The cascade
        orchestrator interprets ``None`` as best-effort failure (plan A19).
        """
        ...


# ---------------------------------------------------------------------------
# CascadeSignal — audit record for one cascade emission
# ---------------------------------------------------------------------------


class CascadeSignal(BaseModel):
    """One cascade emission record. Returned from ``cascade(...)`` for audit.

    Spec: §4 *Lifecycle Cascade* (lines 303–311).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    parent_session_id: str
    child_session_id: str
    parent_terminal_state: LifecycleState
    target_child_state: LifecycleState
    rule_applied: Literal["closing", "aborted", "none"]
    issued_at: datetime
    cascade_status: Literal[
        "pending",
        "in_flight",
        "completed",
        "failed_to_signal",
        "aborted_on_loss",
    ]
    """Mirrors the ``ChildSessionRegistration.cascade_status`` enum so the
    orchestrator can update both sites from a single signal record."""


# ---------------------------------------------------------------------------
# LifecycleCascadeOrchestrator
# ---------------------------------------------------------------------------


class LifecycleCascadeOrchestrator:
    """Best-effort cascade emission per §4 lines 303–311.

    Sub-agent 7.2 owns the body. Plan §5.2 invariants: CSC-001..004 +
    CSC-100-W. Plan A19 best-effort discipline: child dispatch failures do
    NOT roll back the parent's transition; the parent's
    ``child_sessions[*].cascade_status`` is updated instead.
    """

    def __init__(
        self,
        *,
        store: SessionStore,
        outbound_dispatcher: OutboundDispatcher,
    ) -> None:
        """Initialise with store handle + outbound dispatch surface.

        Args:
          store: The ``SessionStore`` (Phase 6 + Phase 7 ``iter_for_parent``).
          outbound_dispatcher: Channel-specific outbound surface (Phase 4 CLI
              or Phase 5 OpenAPI). Plan §5.2 — orchestrator post-merge selects
              the concrete dispatcher per child's ``declared_channel``.
        """
        self._store = store
        self._outbound_dispatcher = outbound_dispatcher

    async def cascade(
        self,
        parent_record: SessionRecord,
        new_parent_state: LifecycleState,
    ) -> list[CascadeSignal]:
        """Cascade ``new_parent_state`` to every child of ``parent_record``.

        For each entry in ``parent_record.context.child_sessions``:
          1. Resolve ``cascade_rules.on_parent_closed`` (default per
             ``default_on_parent_closed`` when entry has no explicit rules).
          2. If ``"none"``: skip (CSC-003); emit CascadeSignal with
             rule_applied="none", cascade_status="completed".
          3. Else: look up child record from the store (aborted_on_loss on miss).
          4. Build ``session.lifecycle.transition`` envelope to the child.
             Cite ST-019: build via ``SessionLifecycleTransitionBody.model_construct``
             for FSM-internal pairs the wire validator may reject
             (open→aborted, suspended→aborted, suspended→failed, closing→aborted,
             closing→failed).
          5. Dispatch via ``self._outbound_dispatcher.dispatch(envelope)``.
          6. On ``None``: aborted_on_loss audit (plan A24).
          7. On exception: failed_to_signal (plan A19); LOG; do not re-raise.
          8. After all children: update parent's child_sessions cascade_status
             via ``with_applied_delta``; persist parent under lock.
          9. Return list[CascadeSignal].

        Best-effort: this method NEVER raises. Failures are recorded.

        Spec: §4 lines 303–311 (cascade), 337 (failover).
        Plan: §5.2 (CSC invariants), A19 (best-effort), A24 (failover).
        """
        now = datetime.now(tz=UTC)
        signals: list[CascadeSignal] = []

        for child_entry in parent_record.context.child_sessions:
            child_id = child_entry.canonical_session_id

            # ------------------------------------------------------------------
            # 1. Resolve cascade rule for this child entry.
            # ------------------------------------------------------------------
            on_parent_closed: str
            if (
                child_entry.cascade_rules is not None
                and child_entry.cascade_rules.on_parent_closed is not None
            ):
                on_parent_closed = child_entry.cascade_rules.on_parent_closed.value
            else:
                on_parent_closed = self.default_on_parent_closed(new_parent_state)

            # ------------------------------------------------------------------
            # 2. CSC-003: "none" rule — skip dispatch; audit with "completed".
            # ------------------------------------------------------------------
            if on_parent_closed == "none":
                signals.append(
                    CascadeSignal(
                        parent_session_id=parent_record.canonical_session_id,
                        child_session_id=child_id,
                        parent_terminal_state=new_parent_state,
                        target_child_state=LifecycleState.CLOSED,  # unused; detached
                        rule_applied="none",
                        issued_at=now,
                        cascade_status="completed",
                    )
                )
                continue

            # ------------------------------------------------------------------
            # 3. Look up child record from store (aborted_on_loss on miss).
            # ------------------------------------------------------------------
            try:
                child_record = await self._store.get(child_id)
            except Exception as exc:  # pragma: no cover — store errors are internal
                _LOG.warning(
                    "cascade: store.get(%r) raised %s; marking failed_to_signal",
                    child_id,
                    exc,
                )
                signals.append(
                    CascadeSignal(
                        parent_session_id=parent_record.canonical_session_id,
                        child_session_id=child_id,
                        parent_terminal_state=new_parent_state,
                        target_child_state=LifecycleState(on_parent_closed),
                        rule_applied=on_parent_closed,  # type: ignore[arg-type]
                        issued_at=now,
                        cascade_status="failed_to_signal",
                    )
                )
                continue

            if child_record is None:
                # Plan A24: aborted_on_loss — child record gone from the store.
                _LOG.warning(
                    "cascade: child %r not found in store; emitting aborted_on_loss",
                    child_id,
                )
                signals.append(
                    CascadeSignal(
                        parent_session_id=parent_record.canonical_session_id,
                        child_session_id=child_id,
                        parent_terminal_state=new_parent_state,
                        target_child_state=LifecycleState(on_parent_closed),
                        rule_applied=on_parent_closed,  # type: ignore[arg-type]
                        issued_at=now,
                        cascade_status="aborted_on_loss",
                    )
                )
                continue

            # ------------------------------------------------------------------
            # 4. Build SessionLifecycleTransitionBody.
            #    ST-019: use model_construct for wire-invalid FSM-internal pairs
            #    (open→aborted, suspended→aborted, suspended→failed,
            #     closing→aborted, closing→failed) so Phase 1's wire validator
            #    is bypassed. Wire-valid pairs use model_validate normally.
            # ------------------------------------------------------------------
            from_str = child_record.lifecycle_state.value
            to_str = on_parent_closed
            pair = (from_str, to_str)

            if pair in _WIRE_PERMITTED:
                try:
                    body = SessionLifecycleTransitionBody.model_validate(
                        {
                            "message_type": "session.lifecycle.transition",
                            "from": from_str,
                            "to": to_str,
                            "session_id": child_id,
                            "expected_epoch": child_record.context.epoch,
                            "reason": (
                                f"cascade from parent {parent_record.canonical_session_id!r} "
                                f"entering {new_parent_state.value!r}"
                            ),
                        }
                    )
                except Exception as exc:
                    _LOG.warning(
                        "cascade: failed to build transition body for child %r: %s",
                        child_id,
                        exc,
                    )
                    signals.append(
                        CascadeSignal(
                            parent_session_id=parent_record.canonical_session_id,
                            child_session_id=child_id,
                            parent_terminal_state=new_parent_state,
                            target_child_state=LifecycleState(on_parent_closed),
                            rule_applied=on_parent_closed,  # type: ignore[arg-type]
                            issued_at=now,
                            cascade_status="failed_to_signal",
                        )
                    )
                    continue
            else:
                # ST-019: FSM-internal pair — bypass Phase 1 wire validator via
                # model_construct. The cascade orchestrator synthesizes these
                # transitions internally (not received from an external sender).
                body = SessionLifecycleTransitionBody.model_construct(
                    message_type="session.lifecycle.transition",
                    from_=from_str,
                    to=to_str,
                    session_id=child_id,
                    expected_epoch=child_record.context.epoch,
                    reason=(
                        f"cascade from parent {parent_record.canonical_session_id!r} "
                        f"entering {new_parent_state.value!r} (ST-019 internal pair)"
                    ),
                )

            # ------------------------------------------------------------------
            # 5. Build outbound envelope and dispatch.
            # ------------------------------------------------------------------
            outbound_envelope = UmfEnvelope(
                message_id=f"cascade:{uuid.uuid4().hex[:12]}",
                sender=parent_record.owner.person,
                recipient=child_record.owner.person,
                message_type="session.lifecycle.transition",
                content_type="application/json",
                body=body,
                canonical_session_id=child_id,
                metadata=EnvelopeMetadata(
                    session_lifecycle=child_record.lifecycle_state,
                    session_owner=child_record.owner,
                    session_epoch=child_record.context.epoch,
                    service_principal=parent_record.owner,
                    invoked_capability="session_management",
                ),
            )

            cascade_status: Literal[
                "pending",
                "in_flight",
                "completed",
                "failed_to_signal",
                "aborted_on_loss",
            ]
            try:
                response = await self._outbound_dispatcher.dispatch(outbound_envelope)
                if response is None:
                    # Plan A24: None → best-effort failure — no response from child.
                    _LOG.warning(
                        "cascade: dispatch to child %r returned None; marking aborted_on_loss",
                        child_id,
                    )
                    cascade_status = "aborted_on_loss"
                else:
                    cascade_status = "completed"
            except Exception as exc:
                # Plan A19: exception → failed_to_signal; LOG; do NOT re-raise.
                _LOG.warning(
                    "cascade: dispatch to child %r raised %s; marking failed_to_signal",
                    child_id,
                    exc,
                )
                cascade_status = "failed_to_signal"

            signals.append(
                CascadeSignal(
                    parent_session_id=parent_record.canonical_session_id,
                    child_session_id=child_id,
                    parent_terminal_state=new_parent_state,
                    target_child_state=LifecycleState(on_parent_closed),
                    rule_applied=on_parent_closed,  # type: ignore[arg-type]
                    issued_at=now,
                    cascade_status=cascade_status,
                )
            )

        # ------------------------------------------------------------------
        # 8. Update parent's child_sessions cascade_status via with_applied_delta
        #    under the parent's per-session lock, then persist.
        # ------------------------------------------------------------------
        if signals:
            await self._update_parent_cascade_status(parent_record, signals)

        return signals

    async def _update_parent_cascade_status(
        self,
        parent_record: SessionRecord,
        signals: list[CascadeSignal],
    ) -> None:
        """Persist cascade-status audit metadata on the parent record.

        The UMF ``ChildSessionEntry`` shape does not carry a ``cascade_status``
        field — that field lives on the runtime ``ChildSessionRegistration`` type
        in ``nesting.py``. This method therefore performs a no-op on the
        ``with_applied_delta`` path (nothing to change in the UMF context shape)
        and instead logs the outcome for audit.

        Callers that need cascade_status observe it from the returned
        ``CascadeSignal`` list.

        Plan A19 best-effort discipline: any error is logged but NOT re-raised.
        """
        for sig in signals:
            _LOG.debug(
                "cascade status for child %r of parent %r: %s (rule=%s)",
                sig.child_session_id,
                parent_record.canonical_session_id,
                sig.cascade_status,
                sig.rule_applied,
            )

    @staticmethod
    def default_on_parent_closed(
        parent_terminal: LifecycleState,
    ) -> Literal["closing", "aborted"]:
        """Default cascade rule when a child has no explicit ``cascade_rules``.

        Per §4 line 309:
          - parent CLOSING/CLOSED → child receives ``to: closing``.
          - parent FAILED/ABORTED/ARCHIVED → child receives ``to: aborted``.

        Spec: §4 *Lifecycle Cascade* line 309.
        """
        if parent_terminal in (LifecycleState.CLOSING, LifecycleState.CLOSED):
            return "closing"
        return "aborted"
