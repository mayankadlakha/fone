"""``passed_variables`` materializer + by-reference grant broker.

Phase 7 deliverable per plan/phase-07-session-nesting.md §5.4 (sub-agent 7.4).

Pre-landed by the orchestrator with the public surface (``ReferenceGrantHandle``,
``PassedVariablesMaterializer`` class signature, ``ReferenceGrantBroker`` class
signature). Sub-agent 7.4 fills in the bodies and ships
``tests/session/test_passed_variables.py``,
``tests/session/test_reference_grant_broker.py``.

Spec: specs/04-session.md *Invocation-time pass-through* (lines 325–333),
      *No transparent ancestor access* (line 335), *Subsequent grants*
      (line 331).
Plan: plan/phase-07-session-nesting.md A1, A4, A5, A8, A11, §5.4.

Design note: ``ReferenceGrantHandle`` objects are stored directly in the child's
``SessionContext.memory_pointers`` tuple (alongside ``MemoryPointerEntry`` objects)
via ``model_copy(update=...)``. Pydantic v2's ``model_copy`` does NOT re-validate
the update values, so the heterogeneous tuple is valid at runtime. The broker
uses ``isinstance(ptr, ReferenceGrantHandle)`` to distinguish grant handles from
ordinary memory pointers. This is the only cross-type mixing in the session layer;
it is intentional and documented here per plan A1 (Pydantic source of truth).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict

from p3394.security import SecurityViolation, ViolationSeverity
from p3394.umf import ReasonCode
from p3394.umf.session_bodies import (
    DeltaOp,
    DeltaOperation,
    PassedByReferenceEntry,
    PassedVariables,
    SessionContextVariablesUpdateBody,
    SessionMemoryPointersUpdateBody,
)

if TYPE_CHECKING:
    from p3394.session.context import SessionContext
    from p3394.session.storage import SessionRecord, SessionStore

__all__ = [
    "BrokerError",
    "PassedVariablesMaterializer",
    "PassedVariablesValidationError",
    "ReferenceGrantBroker",
    "ReferenceGrantHandle",
    # PVA-001..006 validation codes
    "PVA_001",
    "PVA_002",
    "PVA_003",
    "PVA_004",
    "PVA_005",
    "PVA_006",
    # PVA-103..107 broker exercise codes
    "PVA_103",
    "PVA_104",
    "PVA_105",
    "PVA_106",
    "PVA_107",
]

# ---------------------------------------------------------------------------
# PVA invariant code constants (plan A13 — PVA- prefix for passed_variables)
# ---------------------------------------------------------------------------

PVA_001 = "PVA-001"
"""by_value[*].name MUST resolve to a defined parent context variable.

The copy is from the parent's context_variables at materialize time.
Spec: §4 line 327; §3 line 312."""

PVA_002 = "PVA-002"
"""by_reference[*].parent_variable MUST resolve to a defined parent context variable.

Spec: §4 line 329; §3 line 313."""

PVA_003 = "PVA-003"
"""by_reference[*].access MUST be a non-empty subset of {read, write, delete}.

Phase 1 already shape-checks; PVA-003 is the runtime restatement.
Spec: §3 line 297."""

PVA_004 = "PVA-004"
"""by_reference[*].expiry, when an absolute timestamp, MUST be in the future.

Spec: §3 line 299."""

PVA_005 = "PVA-005"
"""A name MUST NOT appear in BOTH by_value and by_reference of the same block.

The child would see a context_variable AND a memory_pointer with the same
name, which is ambiguous in the @@<Name> resolution path.
Spec: §4 line 327, line 329."""

PVA_006 = "PVA-006"
"""passed_variables MUST contain at least one entry across by_value + by_reference.

Phase 1 already shape-checks; PVA-006 is the runtime restatement.
Spec: §3 line 290."""

PVA_103 = "PVA-103"
"""Grant exercise whose operation is not in the handle's access_modes is rejected.

e.g. read-only grant + write op -> reject.
Spec: §3 line 297; §4 line 333."""

PVA_104 = "PVA-104"
"""Grant exercise against a handle whose revoked_at is not None is rejected.

Spec: §4 line 331."""

PVA_105 = "PVA-105"
"""Grant exercise against a handle whose expiry has passed is rejected.

expiry is absolute (past) or 'on-child-close' and child is terminal.
Spec: §3 line 299; §4 line 273."""

PVA_106 = "PVA-106"
"""The broker MUST NOT walk past the immediate parent.

Defence-in-depth: the broker walks AT MOST one parent using the recorded
granted_by_session_id; it NEVER resolves further upward (no grandparent reach).
Spec: §4 line 335."""

PVA_107 = "PVA-107"
"""Grant exercise against a handle whose granting (parent) session is in
TERMINAL_STATES is rejected.

Spec: §4 line 311."""

# Spec citation for error messages
_CITATION_S4_PV = "specs/04-session.md lines 325-333"


# ---------------------------------------------------------------------------
# ReferenceGrantHandle — runtime representation of a by-reference grant
# ---------------------------------------------------------------------------


class ReferenceGrantHandle(BaseModel):
    """A by-reference grant resolved into a ``memory_pointers`` entry.

    Plan §5.4: lives in the child's ``SessionContext.memory_pointers`` after
    materialization at child bootstrap. The broker uses ``granted_by_session_id``
    to look up the parent for the actual operation; ``access_modes`` gates
    read/write/delete; ``revoked_at`` and ``expiry`` gate exercise time.

    Storage: stored directly in the child's ``SessionContext.memory_pointers``
    tuple alongside ``MemoryPointerEntry`` objects via ``model_copy(update=...)``.
    Pydantic v2's ``model_copy`` does NOT re-validate update values, so the
    heterogeneous tuple is valid at runtime. The broker uses
    ``isinstance(ptr, ReferenceGrantHandle)`` to distinguish grant handles.
    See module docstring for the full design rationale.

    Spec: §3 ``passed_variables.by_reference``; §4 lines 325-333.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    """The name the child sees the grant under (its key in the child's
    ``memory_pointers``)."""

    parent_variable: str
    """The parent-side variable identifier (the parent's
    ``context_variables`` key the broker translates against)."""

    granted_by_session_id: str
    """Parent's ``canonical_session_id``. Plan §5.4 PVA-106 -- the broker
    walks AT MOST one parent; this field is the authoritative anchor and is
    NEVER resolved further upward (no grandparent reach)."""

    access_modes: frozenset[Literal["read", "write", "delete"]]
    """Subset of {read, write, delete}; non-empty (PVA-003)."""

    expiry: datetime | Literal["on-child-close"]
    """Absolute timestamp or sentinel; PVA-105 rejects exercises past expiry."""

    granted_at: datetime
    """Timestamp at which the grant was materialized."""

    revoked_at: datetime | None = None
    """When the parent revokes the grant, this is populated; PVA-104
    rejects all subsequent exercises against the handle."""


# ---------------------------------------------------------------------------
# PassedVariablesValidationError — aggregate error for PVA-001..006 failures
# ---------------------------------------------------------------------------


class PassedVariablesValidationError(Exception):
    """Raised by ``PassedVariablesMaterializer.materialize_at_bootstrap`` when
    one or more PVA-001..006 invariants are violated.

    Carries the list of ``SecurityViolation`` instances so callers can lift
    them into ``agent.error`` envelopes (consistent with Phase 1's validator
    pattern).
    """

    def __init__(self, violations: list[SecurityViolation]) -> None:
        super().__init__(
            f"passed_variables validation failed with {len(violations)} violation(s): "
            + "; ".join(v.message for v in violations)
        )
        self.violations = violations


# ---------------------------------------------------------------------------
# BrokerError — public exception for PVA-103..107 failures
# ---------------------------------------------------------------------------


class BrokerError(Exception):
    """Raised by ``ReferenceGrantBroker.exercise_grant`` on PVA-103..107 failures.

    Carries the originating ``SecurityViolation`` so callers can lift it
    into an ``agent.error`` envelope via Phase 3's ``violation_to_agent_error``.
    """

    def __init__(self, violation: SecurityViolation) -> None:
        super().__init__(violation.message)
        self.violation = violation


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------


def _pva_violation(
    code: str,
    message: str,
    json_pointer: str = "/body/passed_variables",
) -> SecurityViolation:
    """Build a SecurityViolation for a PVA invariant failure."""
    return SecurityViolation(
        code=code,
        severity=ViolationSeverity.ERROR,
        message=message,
        spec_citation=_CITATION_S4_PV,
        json_pointer=json_pointer,
        reason_code=ReasonCode.MALFORMED_INPUT,
    )


def _find_grant_handle(
    record: SessionRecord,
    grant_name: str,
) -> ReferenceGrantHandle | None:
    """Search the child's memory_pointers for a ReferenceGrantHandle by name.

    The child's memory_pointers tuple may contain both ``MemoryPointerEntry``
    and ``ReferenceGrantHandle`` objects (see module docstring). This helper
    uses ``isinstance`` to discriminate grant handles.
    """
    for ptr in record.context.memory_pointers:
        if isinstance(ptr, ReferenceGrantHandle) and ptr.name == grant_name:
            return ptr
    return None


def _check_expiry_pva105(
    handle: ReferenceGrantHandle,
    child_record: SessionRecord,
    now: datetime,
) -> None:
    """Raise BrokerError(PVA-105) if the handle's expiry has passed.

    Absolute datetime: expired if expiry <= now.
    'on-child-close' sentinel: expired if the child session is terminal.
    """
    from p3394.session.lifecycle import TERMINAL_STATES

    if isinstance(handle.expiry, datetime):
        if handle.expiry <= now:
            raise BrokerError(
                _pva_violation(
                    PVA_105,
                    f"Grant {handle.name!r} expired at "
                    f"{handle.expiry.isoformat()!r} (now={now.isoformat()!r}); "
                    "cannot exercise an expired grant (PVA-105).",
                    json_pointer=f"/memory_pointers/{handle.name}/expiry",
                )
            )
    elif handle.expiry == "on-child-close" and child_record.lifecycle_state in TERMINAL_STATES:
        raise BrokerError(
            _pva_violation(
                PVA_105,
                f"Grant {handle.name!r} has expiry='on-child-close' and "
                f"the child session is in terminal state "
                f"{child_record.lifecycle_state.value!r}; "
                "cannot exercise an expired grant (PVA-105).",
                json_pointer=f"/memory_pointers/{handle.name}/expiry",
            )
        )


def _build_reference_handle(
    ref_entry: PassedByReferenceEntry,
    parent_session_id: str,
    now: datetime,
) -> ReferenceGrantHandle:
    """Construct a ``ReferenceGrantHandle`` from a ``PassedByReferenceEntry``.

    Translates the ``access`` list to a frozenset of mode literals and
    normalises the ``expiry`` field to either a ``datetime`` or the sentinel.
    """
    # The access list contains AccessMode enum instances; .value gives the str.
    access_modes: frozenset[Literal["read", "write", "delete"]] = frozenset(
        m.value for m in ref_entry.access
    )
    expiry: datetime | Literal["on-child-close"] = (
        ref_entry.expiry if isinstance(ref_entry.expiry, datetime) else "on-child-close"
    )
    return ReferenceGrantHandle(
        name=ref_entry.name,
        parent_variable=ref_entry.parent_variable,
        granted_by_session_id=parent_session_id,
        access_modes=access_modes,
        expiry=expiry,
        granted_at=now,
        revoked_at=None,
    )


# ---------------------------------------------------------------------------
# PassedVariablesMaterializer
# ---------------------------------------------------------------------------


class PassedVariablesMaterializer:
    """Materializes ``passed_variables`` blocks into child context overlays.

    Sub-agent 7.4 owns the bodies. Plan §5.4 invariants: PVA-001..006 at
    bootstrap; subsequent grants route through internal update envelopes
    (§4 line 331).

    Plan A11: epoch advance stays centralized in ``with_applied_delta``;
    the materializer produces the body shapes, the dispatcher applies them.

    Spec: §4 *Invocation-time pass-through* lines 325-333.
    """

    def materialize_at_bootstrap(
        self,
        block: PassedVariables,
        parent_context_snapshot: SessionContext,
        *,
        parent_session_id: str,
        child_canonical_id: str,
    ) -> tuple[dict[str, Any], list[ReferenceGrantHandle]]:
        """Produce (by_value_overlay, by_reference_handles) at child spawn.

        Validates PVA-001..006 in fail-fast order (all violations aggregated
        before raising so the caller receives the full picture).

        Steps:
          1. Validate PVA-006 (at least one entry); fail immediately if empty.
          2. Validate PVA-005 (no name appears in both lists).
          3. Validate PVA-001 (by_value names resolve in parent context).
          4. Validate PVA-002..004 (by_reference entries are valid).
          5. Raise ``PassedVariablesValidationError`` if any violations found.
          6. Build ``by_value_overlay`` (copy values from parent).
          7. Build ``by_reference_handles`` (one ``ReferenceGrantHandle`` per entry).

        The bootstrap caller merges ``by_value_overlay`` into the child's initial
        ``context_variables`` and stores ``by_reference_handles`` into the child's
        ``memory_pointers`` via ``model_copy`` (see module docstring).

        Spec: §4 lines 325-333.
        """
        violations: list[SecurityViolation] = []
        parent_vars = parent_context_snapshot.context_variables
        now = datetime.now(tz=UTC)

        # ------------------------------------------------------------------
        # PVA-006: at least one entry total (runtime restatement of Phase 1).
        # ------------------------------------------------------------------
        if not block.by_value and not block.by_reference:
            violations.append(
                _pva_violation(
                    PVA_006,
                    "passed_variables MUST contain at least one entry across "
                    "by_value and by_reference (PVA-006).",
                )
            )
            # No point checking further -- fail fast on empty block.
            raise PassedVariablesValidationError(violations)

        # ------------------------------------------------------------------
        # PVA-005: name MUST NOT appear in both by_value AND by_reference.
        # ------------------------------------------------------------------
        bv_name_set = {bv_e.name for bv_e in block.by_value}
        br_name_set = {br_e.name for br_e in block.by_reference}
        overlap = bv_name_set & br_name_set
        if overlap:
            violations.append(
                _pva_violation(
                    PVA_005,
                    f"Name(s) {sorted(overlap)!r} appear in both by_value and "
                    "by_reference of the same passed_variables block; this is "
                    "ambiguous in the @@<Name> resolution path (PVA-005).",
                )
            )

        # ------------------------------------------------------------------
        # PVA-001: by_value[*].name MUST resolve in parent context_variables.
        # ------------------------------------------------------------------
        for bv_e in block.by_value:
            if bv_e.name not in parent_vars:
                violations.append(
                    _pva_violation(
                        PVA_001,
                        f"by_value entry name={bv_e.name!r} does not resolve "
                        "to a defined parent context variable (PVA-001). "
                        f"Available parent variables: {sorted(parent_vars)!r}",
                        json_pointer=f"/body/passed_variables/by_value/{bv_e.name}",
                    )
                )

        # ------------------------------------------------------------------
        # PVA-002..004: by_reference[*] validation.
        # ------------------------------------------------------------------
        for br_e in block.by_reference:
            # PVA-002: parent_variable MUST resolve in parent context_variables.
            if br_e.parent_variable not in parent_vars:
                violations.append(
                    _pva_violation(
                        PVA_002,
                        f"by_reference entry name={br_e.name!r} references "
                        f"parent_variable={br_e.parent_variable!r} which does "
                        "not resolve to a defined parent context variable (PVA-002). "
                        f"Available parent variables: {sorted(parent_vars)!r}",
                        json_pointer=(
                            f"/body/passed_variables/by_reference/{br_e.name}/parent_variable"
                        ),
                    )
                )

            # PVA-003: access MUST be non-empty subset of {read, write, delete}.
            # Phase 1 already enforces the canonical shapes; this is the runtime
            # restatement -- a belt-and-suspenders check.
            if not br_e.access:
                violations.append(
                    _pva_violation(
                        PVA_003,
                        f"by_reference entry name={br_e.name!r} has an empty "
                        "access list; MUST be a non-empty subset of "
                        "{read, write, delete} (PVA-003).",
                        json_pointer=(f"/body/passed_variables/by_reference/{br_e.name}/access"),
                    )
                )

            # PVA-004: absolute expiry MUST be in the future.
            if isinstance(br_e.expiry, datetime) and br_e.expiry <= now:
                violations.append(
                    _pva_violation(
                        PVA_004,
                        f"by_reference entry name={br_e.name!r} has an absolute "
                        f"expiry={br_e.expiry.isoformat()!r} that is in the past "
                        f"(now={now.isoformat()!r}); expiry MUST be in the future "
                        "(PVA-004).",
                        json_pointer=(f"/body/passed_variables/by_reference/{br_e.name}/expiry"),
                    )
                )

        # ------------------------------------------------------------------
        # Fail-fast if any violations accumulated.
        # ------------------------------------------------------------------
        if violations:
            raise PassedVariablesValidationError(violations)

        # ------------------------------------------------------------------
        # All validations passed -- build the outputs.
        # ------------------------------------------------------------------
        by_value_overlay: dict[str, Any] = {}
        for bv_e in block.by_value:
            # Copy semantics: snapshot the value from parent at this moment.
            # The child's copy is independent of subsequent parent mutations.
            by_value_overlay[bv_e.name] = parent_vars[bv_e.name]

        by_reference_handles: list[ReferenceGrantHandle] = []
        for br_e in block.by_reference:
            handle = _build_reference_handle(br_e, parent_session_id, now)
            by_reference_handles.append(handle)

        return by_value_overlay, by_reference_handles

    def materialize_subsequent(
        self,
        block: PassedVariables,
        child_record: SessionRecord,
        parent_context_snapshot: SessionContext,
    ) -> tuple[
        SessionContextVariablesUpdateBody | None,
        SessionMemoryPointersUpdateBody | None,
    ]:
        """Produce internal update bodies for owner-authored follow-up grants.

        Spec §4 line 331: subsequent grants land via the dispatcher's
        existing ``_handle_compartment_update`` flow. Returns at most one body
        per compartment (None if that compartment has no entries in this
        block). The dispatcher applies the bodies under the child's lock,
        advancing the child's epoch via ``with_applied_delta`` per A11.

        Note: this method does NOT re-validate PVA-001..006 (the caller is
        the owner/trusted path; validation should be performed upstream).
        """
        child_id = child_record.canonical_session_id
        parent_vars = parent_context_snapshot.context_variables
        now = datetime.now(tz=UTC)

        # Build context_variables update body for by_value entries.
        cv_body: SessionContextVariablesUpdateBody | None = None
        if block.by_value:
            cv_ops: list[DeltaOperation] = []
            for bv_e in block.by_value:
                # Use the value from the parent context snapshot (copy semantics).
                value = parent_vars.get(bv_e.name)
                cv_ops.append(
                    DeltaOperation(
                        op=DeltaOp.SET,
                        path=f"/context_variables/{bv_e.name}",
                        value=value,
                    )
                )
            cv_body = SessionContextVariablesUpdateBody(
                session_id=child_id,
                expected_epoch=child_record.context.epoch,
                operations=cv_ops,
            )

        # Build memory_pointers update body for by_reference entries.
        mp_body: SessionMemoryPointersUpdateBody | None = None
        if block.by_reference:
            # Find parent_session_id from child's nesting_link.
            parent_session_id: str = ""
            if child_record.nesting_link is not None:
                parent_session_id = child_record.nesting_link.parent_session_id

            mp_ops: list[DeltaOperation] = []
            for br_e in block.by_reference:
                handle = _build_reference_handle(br_e, parent_session_id, now)
                # Append handle as a new memory_pointer entry.
                # We store the handle dict representation; the broker finds it
                # via isinstance checks at exercise time.
                mp_ops.append(
                    DeltaOperation(
                        op=DeltaOp.ADD,
                        path="/memory_pointers/-",
                        value=handle.model_dump(mode="json"),
                    )
                )
            mp_body = SessionMemoryPointersUpdateBody(
                session_id=child_id,
                expected_epoch=child_record.context.epoch,
                operations=mp_ops,
            )

        return cv_body, mp_body


# ---------------------------------------------------------------------------
# ReferenceGrantBroker
# ---------------------------------------------------------------------------


class ReferenceGrantBroker:
    """Mediates by-reference accesses across parent/child sessions.

    The only Phase 7 surface that holds two per-session locks at once.
    Plan A5: lock acquisition is in lexicographic order of canonical_session_id
    to guarantee deadlock-freedom even with overlapping concurrent grants.

    Spec: §4 lines 325-335.
    """

    def __init__(self, *, store: SessionStore) -> None:
        """Initialise with the shared ``SessionStore``.

        The broker uses ``store.lock(canonical_session_id)`` to acquire
        per-session locks (Phase 6 A5 surface, unchanged in Phase 7).
        """
        self._store = store

    async def exercise_grant(
        self,
        *,
        child_session_id: str,
        grant_name: str,
        operation: Literal["read", "write", "delete"],
        new_value: object | None = None,
    ) -> object:
        """Execute a grant operation against the parent's context.

        Steps:
          1. Look up the handle in child's ``memory_pointers`` by ``grant_name``.
          2. Verify ``operation in handle.access_modes`` (PVA-103).
          3. Verify ``handle.revoked_at is None`` (PVA-104).
          4. Verify ``handle.expiry`` is in the future / sentinel still valid
             (PVA-105).
          5. PVA-106 defence-in-depth: never resolve upward beyond the
             immediate parent. The broker uses ONLY the recorded
             ``granted_by_session_id``; it NEVER calls ``iter_for_parent``
             against the grandparent.
          6. Acquire locks in lexicographic order: min(parent_id, child_id)
             first, then max (plan A5 -- deadlock-freedom).
          7. Verify parent ``lifecycle_state`` not in TERMINAL_STATES (PVA-107).
          8. Read: return parent.context.context_variables[handle.parent_variable].
          9. Write: apply ``SessionContextVariablesUpdateBody`` replace op via
             ``with_applied_delta``; persist; parent epoch +1; child unaffected.
          10. Delete: same as write but with remove op.

        Returns the parent's current value (read), True (write), or True (delete).

        Spec: §4 lines 325-335.
        Plan A5 (deadlock-free two-lock), A11 (epoch via with_applied_delta).
        """
        from p3394.session.context import SessionContextError
        from p3394.session.lifecycle import TERMINAL_STATES

        now = datetime.now(tz=UTC)

        # ------------------------------------------------------------------
        # Step 1: fetch child record; locate the handle in memory_pointers.
        # ------------------------------------------------------------------
        child_record = await self._store.get(child_session_id)
        if child_record is None:
            raise BrokerError(
                _pva_violation(
                    PVA_103,
                    f"Child session {child_session_id!r} not found in store.",
                    json_pointer="/child_session_id",
                )
            )

        handle = _find_grant_handle(child_record, grant_name)
        if handle is None:
            raise BrokerError(
                _pva_violation(
                    PVA_103,
                    f"Grant {grant_name!r} not found in child session "
                    f"{child_session_id!r} memory_pointers.",
                    json_pointer=f"/memory_pointers/{grant_name}",
                )
            )

        # ------------------------------------------------------------------
        # Step 2: PVA-103 -- operation must be in handle.access_modes.
        # ------------------------------------------------------------------
        if operation not in handle.access_modes:
            raise BrokerError(
                _pva_violation(
                    PVA_103,
                    f"Grant {grant_name!r} does not permit operation={operation!r}; "
                    f"access_modes={set(handle.access_modes)!r} (PVA-103).",
                    json_pointer=f"/memory_pointers/{grant_name}/access_modes",
                )
            )

        # ------------------------------------------------------------------
        # Step 3: PVA-104 -- handle must not be revoked.
        # ------------------------------------------------------------------
        if handle.revoked_at is not None:
            raise BrokerError(
                _pva_violation(
                    PVA_104,
                    f"Grant {grant_name!r} was revoked at "
                    f"{handle.revoked_at.isoformat()!r}; cannot exercise a "
                    "revoked grant (PVA-104).",
                    json_pointer=f"/memory_pointers/{grant_name}/revoked_at",
                )
            )

        # ------------------------------------------------------------------
        # Step 4: PVA-105 -- handle must not be expired.
        # ------------------------------------------------------------------
        _check_expiry_pva105(handle, child_record, now)

        # ------------------------------------------------------------------
        # Step 5: PVA-106 defence-in-depth -- use ONLY granted_by_session_id;
        # NEVER resolve further upward.
        # The broker has no method that walks ancestors; this invariant is
        # structural (not a runtime check that can be bypassed).
        # Additionally verify the recorded parent matches the child's nesting_link.
        # ------------------------------------------------------------------
        parent_id = handle.granted_by_session_id
        if child_record.nesting_link is None:
            raise BrokerError(
                _pva_violation(
                    PVA_106,
                    f"Child session {child_session_id!r} has no nesting_link; "
                    "cannot exercise a by-reference grant without a parent link "
                    "(PVA-106).",
                    json_pointer="/nesting_link",
                )
            )
        if parent_id != child_record.nesting_link.parent_session_id:
            raise BrokerError(
                _pva_violation(
                    PVA_106,
                    f"Grant {grant_name!r} granted_by_session_id={parent_id!r} "
                    "does not match the child's nesting_link.parent_session_id="
                    f"{child_record.nesting_link.parent_session_id!r}; "
                    "the broker never resolves past the immediate parent (PVA-106).",
                    json_pointer=f"/memory_pointers/{grant_name}/granted_by_session_id",
                )
            )

        # ------------------------------------------------------------------
        # Step 6: acquire locks in lexicographic order (plan A5).
        # Lock min(parent_id, child_id) first to guarantee deadlock-freedom.
        # ------------------------------------------------------------------
        first_id, second_id = sorted([parent_id, child_session_id])

        async with self._store.lock(first_id), self._store.lock(second_id):
            # ----------------------------------------------------------
            # Step 7: PVA-107 -- re-read parent under lock; verify not terminal.
            # ----------------------------------------------------------
            parent_record = await self._store.get(parent_id)
            if parent_record is None:
                raise BrokerError(
                    _pva_violation(
                        PVA_107,
                        f"Parent session {parent_id!r} not found in store; "
                        "cannot exercise grant against absent parent (PVA-107).",
                        json_pointer=(f"/memory_pointers/{grant_name}/granted_by_session_id"),
                    )
                )
            if parent_record.lifecycle_state in TERMINAL_STATES:
                raise BrokerError(
                    _pva_violation(
                        PVA_107,
                        f"Parent session {parent_id!r} is in terminal state "
                        f"{parent_record.lifecycle_state.value!r}; "
                        "cannot exercise grant against a terminal parent (PVA-107).",
                        json_pointer=(f"/memory_pointers/{grant_name}/granted_by_session_id"),
                    )
                )

            parent_vars = parent_record.context.context_variables
            parent_variable = handle.parent_variable

            # ----------------------------------------------------------
            # Step 8: read operation.
            # ----------------------------------------------------------
            if operation == "read":
                if parent_variable not in parent_vars:
                    raise BrokerError(
                        _pva_violation(
                            PVA_107,
                            f"Parent variable {parent_variable!r} no longer "
                            "exists in parent context_variables; cannot read.",
                            json_pointer=(f"/memory_pointers/{grant_name}/parent_variable"),
                        )
                    )
                return parent_vars[parent_variable]

            # ----------------------------------------------------------
            # Step 9: write operation -- replace parent variable; epoch +1.
            # ----------------------------------------------------------
            if operation == "write":
                if parent_variable not in parent_vars:
                    raise BrokerError(
                        _pva_violation(
                            PVA_107,
                            f"Parent variable {parent_variable!r} does not "
                            "exist in parent context_variables; cannot write.",
                            json_pointer=(f"/memory_pointers/{grant_name}/parent_variable"),
                        )
                    )
                write_op = DeltaOperation(
                    op=DeltaOp.REPLACE,
                    path=f"/context_variables/{parent_variable}",
                    value=new_value,
                )
                write_body = SessionContextVariablesUpdateBody(
                    session_id=parent_id,
                    expected_epoch=parent_record.context.epoch,
                    operations=[write_op],
                )
                try:
                    new_context = parent_record.context.with_applied_delta(write_body)
                except SessionContextError as exc:
                    raise BrokerError(exc.violation) from exc

                new_parent = parent_record.model_copy(
                    update={
                        "context": new_context,
                        "last_activity_at": datetime.now(tz=UTC),
                    }
                )
                await self._store.put(new_parent)
                return True

            # ----------------------------------------------------------
            # Step 10: delete operation -- remove parent variable; epoch +1.
            # ----------------------------------------------------------
            # operation == "delete" (the only remaining branch)
            if parent_variable not in parent_vars:
                raise BrokerError(
                    _pva_violation(
                        PVA_107,
                        f"Parent variable {parent_variable!r} does not "
                        "exist in parent context_variables; cannot delete.",
                        json_pointer=f"/memory_pointers/{grant_name}/parent_variable",
                    )
                )
            del_op = DeltaOperation(
                op=DeltaOp.REMOVE,
                path=f"/context_variables/{parent_variable}",
            )
            del_body = SessionContextVariablesUpdateBody(
                session_id=parent_id,
                expected_epoch=parent_record.context.epoch,
                operations=[del_op],
            )
            try:
                new_context = parent_record.context.with_applied_delta(del_body)
            except SessionContextError as exc:
                raise BrokerError(exc.violation) from exc

            new_parent = parent_record.model_copy(
                update={
                    "context": new_context,
                    "last_activity_at": datetime.now(tz=UTC),
                }
            )
            await self._store.put(new_parent)
            return True

    async def revoke_grant(
        self,
        *,
        parent_session_id: str,
        grant_name: str,
    ) -> None:
        """Owner-authored revocation. Marks the handle ``revoked_at = now``.

        Idempotent. Walks every child of the parent (via
        ``store.iter_for_parent`` from sub-agent 7.2's storage extension)
        and updates the handle in each child whose ``memory_pointers``
        contains a grant whose ``granted_by_session_id == parent_session_id``
        AND whose name matches ``grant_name``.

        Spec: §4 line 331 (revocation via subsequent grant).
        """
        now = datetime.now(tz=UTC)

        # Collect all children first, then process (avoid interleaving async
        # iteration with store writes).
        children: list[SessionRecord] = []
        async for child_record in self._store.iter_for_parent(parent_session_id):
            children.append(child_record)

        for child_record in children:
            child_id = child_record.canonical_session_id

            # Find the handle matching both grant_name and granted_by_session_id.
            handle = _find_grant_handle(child_record, grant_name)
            if handle is None:
                continue
            if handle.granted_by_session_id != parent_session_id:
                continue

            # Already revoked -- idempotent.
            if handle.revoked_at is not None:
                continue

            # Build updated handle with revoked_at set.
            revoked_handle = handle.model_copy(update={"revoked_at": now})

            # Replace the handle in the child's memory_pointers.
            # We search by object identity (the same handle instance we found)
            # to avoid accidental replacement of same-named handles from
            # different parents. Since model_copy produces a new object,
            # we compare by id.
            handle_id = id(handle)
            new_pointers = tuple(
                revoked_handle if id(ptr) == handle_id else ptr
                for ptr in child_record.context.memory_pointers
            )

            # Use model_copy to bypass Pydantic re-validation (heterogeneous tuple).
            # See module docstring for design rationale.
            new_context = child_record.context.model_copy(
                update={
                    "epoch": child_record.context.epoch + 1,
                    "memory_pointers": new_pointers,
                }
            )
            new_child = child_record.model_copy(
                update={
                    "context": new_context,
                    "last_activity_at": now,
                }
            )

            async with self._store.lock(child_id):
                await self._store.put(new_child)
