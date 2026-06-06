"""Session Context — five-compartment frozen Pydantic record per §4.

Phase 6 deliverable per plan/phase-06-session-core.md §5.2.

This module is **pre-landed by the orchestrator** with the public surface
(``SessionContext`` shape, ``BudgetsAndConstraints`` shape,
``SessionContextError``, ``with_applied_delta`` / ``snapshot`` method
signatures). Sub-agent 6.2 fills in the per-compartment delta application
logic and ships ``tests/session/test_context.py``.

Frozen-Pydantic + copy-on-write semantics (plan A10): every applied delta
returns a NEW ``SessionContext`` with epoch advanced by exactly 1; readers
get a snapshot of whatever instance the store holds at read time, never a
mutating reference.

Spec: specs/04-session.md *Required Elements*, *Session Context Authorship*,
      *Memory Pointers*.
Plan: plan/phase-06-session-core.md A1 / A10 / A11 / A21, §5.2.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from p3394.security import SecurityViolation, ViolationSeverity
from p3394.umf import (
    ChildSessionEntry,
    MemoryPointerEntry,
    ParticipantEntry,
    ReasonCode,
    SessionBudgetsUpdateBody,
    SessionChildrenUpdateBody,
    SessionContextVariablesUpdateBody,
    SessionMemoryPointersUpdateBody,
    SessionParticipantsUpdateBody,
)
from p3394.umf.session_bodies import DeltaOp

__all__ = [
    "BudgetsAndConstraints",
    "SessionContext",
    "SessionContextError",
]

# ---------------------------------------------------------------------------
# Compartment path prefixes — defence-in-depth (CTX-001)
# These mirror the constants in p3394.umf.session_bodies; re-declared here
# to avoid importing private symbols from another package.
# ---------------------------------------------------------------------------

_PREFIX_CONTEXT_VARIABLES = "/context_variables/"
_PREFIX_PARTICIPANTS = "/participants/"
_PREFIX_BUDGETS = "/budgets_and_constraints/"
_PREFIX_MEMORY_POINTERS = "/memory_pointers/"

# Memory-pointer access modes supported in Phase 6 (plan A21 / CTX-200).
# "delete" is explicitly excluded until Phase 7 implements deletion semantics.
_SUPPORTED_ACCESS_MODES: frozenset[str] = frozenset({"read-only", "scoped-read", "writeback"})

# Cap on the ``available`` list reported in ContextVariableNotFound (CTX-100).
# Prevents unbounded error messages for sessions with many variables.
_MAX_AVAILABLE_VARS = 50


# ---------------------------------------------------------------------------
# Exception
# ---------------------------------------------------------------------------


class SessionContextError(Exception):
    """Raised by ``SessionContext`` mutators on validation failure.

    Carries the originating ``SecurityViolation`` so adapters can lift it
    into an ``agent.error`` envelope via Phase 3's
    ``violation_to_agent_error``.
    """

    def __init__(self, violation: SecurityViolation) -> None:
        super().__init__(violation.message)
        self.violation = violation


# ---------------------------------------------------------------------------
# Budgets and constraints (top-level — Phase 7 adds inheritance)
# ---------------------------------------------------------------------------


class BudgetsAndConstraints(BaseModel):
    """Top-level (root-session) budgets and constraints.

    Spec: §4 *Budgets and Constraints* (informative shape; the spec leaves
    the wire form open). Phase 7 adds inheritance modes
    (``independent`` / ``share_pool`` / ``inherit_cap``).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    token_quota: int | None = None
    tokens_spent: int = 0
    rate_limit_per_min: int | None = None
    idle_timeout_ms: int | None = None
    hard_timeout_ms: int | None = None
    policy_bindings: tuple[str, ...] = Field(default_factory=tuple)


# ---------------------------------------------------------------------------
# SessionContext (sub-agent 6.2 fills with_applied_delta + snapshot bodies)
# ---------------------------------------------------------------------------


class SessionContext(BaseModel):
    """Five-compartment Session Context. Frozen.

    Spec: §4 *Required Elements — session_context*.

    Compartments:
      - ``context_variables``: free-form ``dict[str, Any]``; resolved via
        ``@@VarName`` syntax (sub-agent 6.2's ``variables.py``).
      - ``participants``: ordered tuple of ``ParticipantEntry`` (Phase 1
        shape).
      - ``budgets_and_constraints``: required; ``BudgetsAndConstraints``
        instance.
      - ``memory_pointers``: ordered tuple of ``MemoryPointerEntry``
        (Phase 1 shape). Phase 6 supports ``read-only``, ``scoped-read``,
        ``writeback`` access modes; ``delete`` rejected with CTX-203.
      - ``child_sessions``: structurally present but ALWAYS empty in
        Phase 6 (Phase 7 populates).

    Frozen-Pydantic + copy-on-write (plan A10): mutators return a new
    instance with ``epoch`` advanced by exactly 1.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    epoch: int = Field(ge=0)
    context_variables: dict[str, Any] = Field(default_factory=dict)
    participants: tuple[ParticipantEntry, ...] = Field(default_factory=tuple)
    budgets_and_constraints: BudgetsAndConstraints
    memory_pointers: tuple[MemoryPointerEntry, ...] = Field(default_factory=tuple)
    child_sessions: tuple[ChildSessionEntry, ...] = Field(default_factory=tuple)

    def with_applied_delta(
        self,
        body: (
            SessionContextVariablesUpdateBody
            | SessionParticipantsUpdateBody
            | SessionBudgetsUpdateBody
            | SessionMemoryPointersUpdateBody
            | SessionChildrenUpdateBody
        ),
    ) -> SessionContext:
        """Apply an RFC-6902-style delta to the matching compartment.

        Returns a new ``SessionContext`` with ``epoch`` advanced by
        exactly 1 (LFC-005 / §3 line 231 / §4 line 706 — centralized
        epoch advance per plan A11).

        Atomic: either ALL operations apply or NONE do (validate first,
        produce result only on full-pass).

        CTX-001 defence-in-depth: every operation path is re-checked
        against the compartment prefix even though Phase 1 already
        enforces this via path-prefix validators on each body class.

        Phase 7: ``SessionChildrenUpdateBody`` is now accepted. The Phase 6
        CTX-300 rejection (``session.children.update phase-7-pending``) is
        removed. Sub-agent 7.2 lands ``_handle_children_update`` in
        dispatcher.py and invokes ``_apply_children_delta`` via this method.

        CTX-202 (cross-principal memory-pointer binding) is enforced
        upstream (in bootstrap and dispatcher, which have access to the
        resource resolver and authenticated principal). This method
        accepts whatever pointers the caller provides; CTX-202 is not
        re-enforced here.

        Raises:
          SessionContextError: per CTX-001 / CTX-002 / CTX-200 / CTX-203
              in plan §5.2 invariants table.
        """
        if isinstance(body, SessionContextVariablesUpdateBody):
            # CTX-001: path prefix defence-in-depth
            _check_prefix(body, _PREFIX_CONTEXT_VARIABLES)
            new_vars = _apply_context_variables(self.context_variables, body)
            return self.model_copy(update={"epoch": self.epoch + 1, "context_variables": new_vars})

        if isinstance(body, SessionParticipantsUpdateBody):
            _check_prefix(body, _PREFIX_PARTICIPANTS)
            new_participants = _apply_participants(self.participants, body)
            return self.model_copy(
                update={"epoch": self.epoch + 1, "participants": new_participants}
            )

        if isinstance(body, SessionBudgetsUpdateBody):
            _check_prefix(body, _PREFIX_BUDGETS)
            new_budgets = _apply_budgets(self.budgets_and_constraints, body)
            return self.model_copy(
                update={
                    "epoch": self.epoch + 1,
                    "budgets_and_constraints": new_budgets,
                }
            )

        if isinstance(body, SessionMemoryPointersUpdateBody):
            _check_prefix(body, _PREFIX_MEMORY_POINTERS)
            new_pointers = _apply_memory_pointers(self.memory_pointers, body)
            return self.model_copy(
                update={"epoch": self.epoch + 1, "memory_pointers": new_pointers}
            )

        if isinstance(body, SessionChildrenUpdateBody):
            # Phase 7: child_sessions compartment now writable (CTX-300 removed).
            # Sub-agent 7.2 lands the CHL-001..005 invariant checks in the
            # dispatcher; this path provides the basic add/replace/remove mechanics.
            new_children = _apply_children_delta(self.child_sessions, body)
            return self.model_copy(update={"epoch": self.epoch + 1, "child_sessions": new_children})

        # Unreachable in well-typed callers — all body types in the union
        # are handled above. Kept as defence-in-depth.
        raise SessionContextError(  # pragma: no cover — static type error
            SecurityViolation(
                code="CTX-002",
                severity=ViolationSeverity.ERROR,
                message=(
                    "with_applied_delta received an unrecognised body type; "
                    "internal error (all body types in the union should be handled)."
                ),
                spec_citation="specs/04-session.md lines 295–311",
                json_pointer="/body/message_type",
                reason_code=ReasonCode.INTERNAL_ERROR,
            )
        )

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-ready dict for ``session.context.fetch.response``.

        The returned dict is ``json.dumps``-compatible: no ``datetime``,
        ``Enum``, or ``BaseModel`` instances at any depth.

        CTX-201 (memory pointer expiry): pointers whose ``expiry`` field
        holds a ``datetime`` in the past are excluded from the snapshot.
        The underlying ``memory_pointers`` tuple is NOT mutated — the
        snapshot is a transient projection only.

        The sentinel ``"on-session-close"`` is NOT treated as expired;
        lifecycle-close handling belongs to the dispatcher (sub-agent 6.4).

        Phase 7: ``child_sessions`` is now populated from the live
        ``child_sessions`` tuple (Phase 6 CTX-300 deferral removed per plan A7).

        Spec: §4 *session.context.fetch* (any participant may call);
              §4 line 273 (expired pointers treated as absent).
        """
        now = datetime.now(tz=UTC)

        # Filter expired memory pointers (CTX-201).
        # A pointer is expired only when expiry is a concrete datetime in the past.
        # The sentinel "on-session-close" is never considered expired here.
        live_pointers = [
            ptr
            for ptr in self.memory_pointers
            if not (isinstance(ptr.expiry, datetime) and ptr.expiry <= now)
        ]

        return {
            "epoch": self.epoch,
            "context_variables": self.context_variables,
            "participants": [p.model_dump(mode="json") for p in self.participants],
            "budgets_and_constraints": self.budgets_and_constraints.model_dump(mode="json"),
            "memory_pointers": [ptr.model_dump(mode="json") for ptr in live_pointers],
            "child_sessions": [cs.model_dump(mode="json") for cs in self.child_sessions],
        }


# ---------------------------------------------------------------------------
# CTX-001 prefix helper (defence-in-depth)
# ---------------------------------------------------------------------------

_PREFIX_CHILD_SESSIONS = "/child_sessions/"
"""Compartment path prefix for child_sessions operations.

Phase 7 addition; mirrors the constant in p3394.umf.session_bodies.
Re-declared here per the existing pattern to avoid importing private symbols
from another package."""


def _check_prefix(
    body: (
        SessionContextVariablesUpdateBody
        | SessionParticipantsUpdateBody
        | SessionBudgetsUpdateBody
        | SessionMemoryPointersUpdateBody
    ),
    expected_prefix: str,
) -> None:
    """CTX-001: re-check compartment path prefix on every operation.

    Phase 1's body validators already enforce this; this check is
    defence-in-depth per plan §5.2 CTX-001 rationale.

    Raises SessionContextError(CTX-001) on mismatch.
    """
    for op in body.operations:
        if not op.path.startswith(expected_prefix):
            raise SessionContextError(
                SecurityViolation(
                    code="CTX-001",
                    severity=ViolationSeverity.ERROR,
                    message=(
                        f"cross-compartment path rejected: operation path "
                        f"{op.path!r} does not start with expected prefix "
                        f"{expected_prefix!r} for this body type "
                        f"(CTX-001 defence-in-depth; Phase 1 SBV-001 already "
                        f"enforces non-empty prefix-matched operations)"
                    ),
                    spec_citation="specs/03-universal-message-format.md §3 line 287",
                    json_pointer="/body/operations",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                )
            )


# ---------------------------------------------------------------------------
# Per-compartment appliers
# ---------------------------------------------------------------------------


def _parse_variable_path(path: str, prefix: str) -> str:
    """Extract the variable/field name from a JSON-pointer path.

    For ``/context_variables/my_var`` with prefix ``/context_variables/``,
    returns ``"my_var"``. Raises ``SessionContextError(CTX-002)`` when the
    name portion is empty or the path is shorter than expected.
    """
    name = path[len(prefix) :]
    if not name:
        raise SessionContextError(
            SecurityViolation(
                code="CTX-002",
                severity=ViolationSeverity.ERROR,
                message=(
                    f"operation path {path!r} does not contain a name segment "
                    f"after the compartment prefix {prefix!r}"
                ),
                spec_citation="specs/03-universal-message-format.md §3 Reserved",
                json_pointer="/body/operations",
                reason_code=ReasonCode.MALFORMED_INPUT,
            )
        )
    return name


def _parse_index_or_append(path: str, prefix: str, length: int) -> int | None:
    """Parse the index from a path like ``/participants/2`` or ``/participants/-``.

    Returns:
      - ``None`` for the RFC-6902 append sentinel ``-``.
      - An integer index (0-based) otherwise.

    Raises ``SessionContextError(CTX-002)`` when the index is not a valid
    non-negative integer and is not ``-``.
    """
    segment = path[len(prefix) :]
    if segment == "" or segment == "-":
        return None  # append semantics
    try:
        idx = int(segment)
    except ValueError as exc:
        raise SessionContextError(
            SecurityViolation(
                code="CTX-002",
                severity=ViolationSeverity.ERROR,
                message=(
                    f"operation path {path!r}: index segment {segment!r} is not "
                    "a valid non-negative integer or '-'"
                ),
                spec_citation="specs/03-universal-message-format.md §3 Reserved",
                json_pointer="/body/operations",
                reason_code=ReasonCode.MALFORMED_INPUT,
            )
        ) from exc
    if idx < 0 or idx > length:
        raise SessionContextError(
            SecurityViolation(
                code="CTX-002",
                severity=ViolationSeverity.ERROR,
                message=(
                    f"operation path {path!r}: index {idx} is out of range "
                    f"for tuple of length {length}"
                ),
                spec_citation="specs/03-universal-message-format.md §3 Reserved",
                json_pointer="/body/operations",
                reason_code=ReasonCode.MALFORMED_INPUT,
            )
        )
    return idx


# ---------------------------------------------------------------------------
# context_variables compartment
# ---------------------------------------------------------------------------


def _apply_context_variables(
    current: dict[str, Any],
    body: SessionContextVariablesUpdateBody,
) -> dict[str, Any]:
    """Apply RFC-6902-style operations to the context_variables compartment.

    Operation semantics:
      - ``add``: set semantics (lenient — allow overwrite). The spec is
        silent on strict vs. lenient add; adapters re-issue messages, so
        strict add would cause spurious failures on idempotent replays.
        Choice documented here as an explicit decision (plan §5.2 impl note).
      - ``set`` / ``replace``: ``dict[name] = value``. ``replace`` raises
        CTX-002 when the name is absent (strict per RFC-6902); ``set`` is
        lenient.
      - ``remove``: ``del dict[name]``; raises CTX-002 when absent.

    Atomic: validates all operations against a working copy, then returns
    the final copy. The ``current`` dict is never mutated.
    """
    working: dict[str, Any] = dict(current)

    for op in body.operations:
        name = _parse_variable_path(op.path, _PREFIX_CONTEXT_VARIABLES)

        if op.op == DeltaOp.ADD:
            # Set semantics for add — lenient overwrite (see docstring).
            working[name] = op.value

        elif op.op == DeltaOp.SET:
            working[name] = op.value

        elif op.op == DeltaOp.REPLACE:
            if name not in working:
                raise SessionContextError(
                    SecurityViolation(
                        code="CTX-002",
                        severity=ViolationSeverity.ERROR,
                        message=(
                            f"context_variables.replace: name {name!r} does not "
                            "exist; 'replace' requires the name to be present "
                            "(RFC-6902 strict semantics)"
                        ),
                        spec_citation="specs/03-universal-message-format.md §3 Reserved",
                        json_pointer=op.path,
                        reason_code=ReasonCode.MALFORMED_INPUT,
                    )
                )
            working[name] = op.value

        elif op.op == DeltaOp.REMOVE:
            if name not in working:
                raise SessionContextError(
                    SecurityViolation(
                        code="CTX-002",
                        severity=ViolationSeverity.ERROR,
                        message=(f"context_variables.remove: name {name!r} does not exist"),
                        spec_citation="specs/03-universal-message-format.md §3 Reserved",
                        json_pointer=op.path,
                        reason_code=ReasonCode.MALFORMED_INPUT,
                    )
                )
            del working[name]

    return working


# ---------------------------------------------------------------------------
# participants compartment
# ---------------------------------------------------------------------------


def _apply_participants(
    current: tuple[ParticipantEntry, ...],
    body: SessionParticipantsUpdateBody,
) -> tuple[ParticipantEntry, ...]:
    """Apply RFC-6902-style operations to the participants compartment.

    Path semantics:
      - ``/participants/-``: RFC-6902 append.
      - ``/participants/<n>``: 0-based index into the current tuple.

    Atomic: validates all operations against a working list, then returns
    the final tuple.
    """
    working: list[ParticipantEntry] = list(current)

    for op in body.operations:
        idx = _parse_index_or_append(op.path, _PREFIX_PARTICIPANTS, len(working))

        if op.op in (DeltaOp.ADD, DeltaOp.SET, DeltaOp.REPLACE):
            entry = ParticipantEntry.model_validate(op.value)
            if idx is None:
                working.append(entry)
            else:
                if op.op == DeltaOp.REPLACE and idx >= len(working):
                    raise SessionContextError(
                        SecurityViolation(
                            code="CTX-002",
                            severity=ViolationSeverity.ERROR,
                            message=(
                                f"participants.replace: index {idx} is out of range "
                                f"for tuple of length {len(working)}"
                            ),
                            spec_citation="specs/03-universal-message-format.md §3 Reserved",
                            json_pointer=op.path,
                            reason_code=ReasonCode.MALFORMED_INPUT,
                        )
                    )
                if idx >= len(working):
                    # add/set at or past the end — append
                    working.append(entry)
                elif op.op == DeltaOp.ADD:
                    # RFC-6902 add at index inserts before the existing element
                    working.insert(idx, entry)
                else:
                    # set / replace — overwrite in place
                    working[idx] = entry

        elif op.op == DeltaOp.REMOVE:
            if idx is None or idx >= len(working):
                raise SessionContextError(
                    SecurityViolation(
                        code="CTX-002",
                        severity=ViolationSeverity.ERROR,
                        message=(
                            f"participants.remove: index {idx!r} is out of range "
                            f"for tuple of length {len(working)}"
                        ),
                        spec_citation="specs/03-universal-message-format.md §3 Reserved",
                        json_pointer=op.path,
                        reason_code=ReasonCode.MALFORMED_INPUT,
                    )
                )
            working.pop(idx)

    return tuple(working)


# ---------------------------------------------------------------------------
# budgets_and_constraints compartment
# ---------------------------------------------------------------------------

# Known nullable fields on BudgetsAndConstraints — allow set-to-None.
_NULLABLE_BUDGET_FIELDS: frozenset[str] = frozenset(
    {"token_quota", "rate_limit_per_min", "idle_timeout_ms", "hard_timeout_ms"}
)
# Non-nullable fields — remove is rejected.
_NON_NULLABLE_BUDGET_FIELDS: frozenset[str] = frozenset({"tokens_spent", "policy_bindings"})


def _apply_budgets(
    current: BudgetsAndConstraints,
    body: SessionBudgetsUpdateBody,
) -> BudgetsAndConstraints:
    """Apply RFC-6902-style operations to the budgets_and_constraints compartment.

    Path: ``/budgets_and_constraints/<field>``.

    ``add`` / ``set`` / ``replace`` update the named field via
    ``model_copy(update={field: value})``. ``remove`` sets nullable fields
    to ``None`` and rejects non-nullable fields.

    Atomic: all operations applied in order to a growing update dict, then
    a single ``model_copy`` produces the new ``BudgetsAndConstraints``.
    """
    updates: dict[str, Any] = {}

    for op in body.operations:
        field = _parse_variable_path(op.path, _PREFIX_BUDGETS)

        # Verify the field exists on BudgetsAndConstraints.
        if field not in BudgetsAndConstraints.model_fields:
            raise SessionContextError(
                SecurityViolation(
                    code="CTX-002",
                    severity=ViolationSeverity.ERROR,
                    message=(
                        f"budgets_and_constraints: unknown field {field!r}; "
                        f"known fields: {sorted(BudgetsAndConstraints.model_fields)!r}"
                    ),
                    spec_citation="specs/03-universal-message-format.md §3 Reserved",
                    json_pointer=op.path,
                    reason_code=ReasonCode.MALFORMED_INPUT,
                )
            )

        if op.op == DeltaOp.REMOVE:
            if field in _NON_NULLABLE_BUDGET_FIELDS:
                raise SessionContextError(
                    SecurityViolation(
                        code="CTX-002",
                        severity=ViolationSeverity.ERROR,
                        message=(
                            f"budgets_and_constraints.remove: field {field!r} "
                            "is not nullable and cannot be removed"
                        ),
                        spec_citation="specs/03-universal-message-format.md §3 Reserved",
                        json_pointer=op.path,
                        reason_code=ReasonCode.MALFORMED_INPUT,
                    )
                )
            updates[field] = None

        else:
            # ADD / SET / REPLACE — all are set-semantics here
            updates[field] = op.value

    return current.model_copy(update=updates)


# ---------------------------------------------------------------------------
# memory_pointers compartment
# ---------------------------------------------------------------------------


def _validate_memory_pointer_entry(value: object, path: str) -> MemoryPointerEntry:
    """Coerce dict-shaped value into MemoryPointerEntry and validate access_mode.

    CTX-203: access_mode ``"delete"`` is rejected (Phase 6 deferral per A21).
    CTX-200: only ``"read-only"``, ``"scoped-read"``, ``"writeback"`` accepted.

    Raises:
      SessionContextError(CTX-203): when access_mode == "delete".
      SessionContextError(CTX-200): when access_mode is any other unknown value.
    """
    entry = MemoryPointerEntry.model_validate(value)

    if entry.access_mode == "delete":
        # CTX-203: "delete" access mode deferred to Phase 7 (plan A21).
        raise SessionContextError(
            SecurityViolation(
                code="CTX-203",
                severity=ViolationSeverity.ERROR,
                message=(
                    "memory_pointer access_mode='delete' is not supported in "
                    "Phase 6; deletion semantics are deferred to Phase 7 (CTX-203). "
                    "Use 'read-only', 'scoped-read', or 'writeback'."
                ),
                spec_citation="specs/04-session.md line 273; MASTER-PLAN scope",
                json_pointer=path,
                reason_code=ReasonCode.MALFORMED_INPUT,
            )
        )

    if entry.access_mode not in _SUPPORTED_ACCESS_MODES:
        raise SessionContextError(
            SecurityViolation(
                code="CTX-200",
                severity=ViolationSeverity.ERROR,
                message=(
                    f"memory_pointer access_mode={entry.access_mode!r} is not "
                    f"supported; permitted modes in Phase 6: "
                    f"{sorted(_SUPPORTED_ACCESS_MODES)!r} (CTX-200)"
                ),
                spec_citation="specs/04-session.md line 273",
                json_pointer=path,
                reason_code=ReasonCode.MALFORMED_INPUT,
            )
        )

    return entry


def _apply_memory_pointers(
    current: tuple[MemoryPointerEntry, ...],
    body: SessionMemoryPointersUpdateBody,
) -> tuple[MemoryPointerEntry, ...]:
    """Apply RFC-6902-style operations to the memory_pointers compartment.

    Path semantics mirror participants:
      - ``/memory_pointers/-``: RFC-6902 append.
      - ``/memory_pointers/<n>``: 0-based index.

    CTX-200 / CTX-203 access_mode validation applied on every add / set /
    replace operation.

    CTX-202 (cross-principal binding): enforced upstream (bootstrap + dispatcher
    have the resource resolver and authenticated principal). This method accepts
    whatever pointers the caller provides.

    Atomic: validates all operations against a working list.
    """
    working: list[MemoryPointerEntry] = list(current)

    for op in body.operations:
        idx = _parse_index_or_append(op.path, _PREFIX_MEMORY_POINTERS, len(working))

        if op.op in (DeltaOp.ADD, DeltaOp.SET, DeltaOp.REPLACE):
            entry = _validate_memory_pointer_entry(op.value, op.path)
            if idx is None:
                working.append(entry)
            else:
                if op.op == DeltaOp.REPLACE and idx >= len(working):
                    raise SessionContextError(
                        SecurityViolation(
                            code="CTX-002",
                            severity=ViolationSeverity.ERROR,
                            message=(
                                f"memory_pointers.replace: index {idx} is out of range "
                                f"for tuple of length {len(working)}"
                            ),
                            spec_citation="specs/03-universal-message-format.md §3 Reserved",
                            json_pointer=op.path,
                            reason_code=ReasonCode.MALFORMED_INPUT,
                        )
                    )
                if idx >= len(working):
                    working.append(entry)
                else:
                    working[idx] = entry

        elif op.op == DeltaOp.REMOVE:
            if idx is None or idx >= len(working):
                raise SessionContextError(
                    SecurityViolation(
                        code="CTX-002",
                        severity=ViolationSeverity.ERROR,
                        message=(
                            f"memory_pointers.remove: index {idx!r} is out of range "
                            f"for tuple of length {len(working)}"
                        ),
                        spec_citation="specs/03-universal-message-format.md §3 Reserved",
                        json_pointer=op.path,
                        reason_code=ReasonCode.MALFORMED_INPUT,
                    )
                )
            working.pop(idx)

    return tuple(working)


# ---------------------------------------------------------------------------
# child_sessions compartment (Phase 7 — CTX-300 deferral removed per A7)
# ---------------------------------------------------------------------------


def _apply_children_delta(
    current: tuple[ChildSessionEntry, ...],
    body: SessionChildrenUpdateBody,
) -> tuple[ChildSessionEntry, ...]:
    """Apply RFC-6902-style operations to the child_sessions compartment.

    Phase 7 deliverable per plan/phase-07-session-nesting.md A10 / §5.1.
    The Phase 6 CTX-300 rejection ("phase-7-pending") is removed.

    Path semantics: ``/child_sessions/<canonical_session_id>``

    Operation semantics:
      ``add``     — register a new ``ChildSessionEntry`` by id. The value
                    MUST be a JSON object parseable as ``ChildSessionEntry``.
                    Lenient: overwrites an existing entry with the same id
                    (CHL-002 duplicate-check is enforced upstream in the
                    dispatcher by sub-agent 7.2).
      ``replace`` — same as ``add``; strict callers may distinguish.
      ``remove``  — remove the entry whose ``canonical_session_id`` matches
                    the id segment of the path.

    Sub-agent 7.2 enforces CHL-001..005 in the dispatcher BEFORE calling
    ``with_applied_delta``. This helper trusts that upstream validation has
    already checked that:
      - the cited ``canonical_session_id`` exists in the store (CHL-001)
      - there is no duplicate in the same parent's list (CHL-002)
      - removal is only attempted on terminal child states (CHL-003)
      - the child owner matches the provided entry (CHL-004)
      - the parent is not terminal (CHL-005)

    Atomic: validates all operations against a working list, then returns
    the final tuple. The ``current`` tuple is never mutated.

    Spec: §4 *Nesting* (lines 295–311); §3 ``SessionChildrenUpdateBody``.
    Plan: plan/phase-07-session-nesting.md A10, A11, §5.1.
    """
    working: list[ChildSessionEntry] = list(current)

    for op in body.operations:
        # Path is /child_sessions/<id> — extract the id segment.
        if not op.path.startswith(_PREFIX_CHILD_SESSIONS):
            raise SessionContextError(
                SecurityViolation(
                    code="CTX-001",
                    severity=ViolationSeverity.ERROR,
                    message=(
                        f"child_sessions operation path {op.path!r} does not start "
                        f"with expected prefix {_PREFIX_CHILD_SESSIONS!r} (CTX-001)"
                    ),
                    spec_citation="specs/03-universal-message-format.md §3 Reserved",
                    json_pointer=op.path,
                    reason_code=ReasonCode.MALFORMED_INPUT,
                )
            )
        child_id = op.path[len(_PREFIX_CHILD_SESSIONS) :]
        if not child_id:
            raise SessionContextError(
                SecurityViolation(
                    code="CTX-002",
                    severity=ViolationSeverity.ERROR,
                    message=(
                        f"child_sessions operation path {op.path!r} is missing the "
                        "child canonical_session_id segment after the prefix"
                    ),
                    spec_citation="specs/03-universal-message-format.md §3 Reserved",
                    json_pointer=op.path,
                    reason_code=ReasonCode.MALFORMED_INPUT,
                )
            )

        if op.op in (DeltaOp.ADD, DeltaOp.SET, DeltaOp.REPLACE):
            entry = ChildSessionEntry.model_validate(op.value)
            # Enforce that the path id matches the entry's canonical_session_id.
            if entry.canonical_session_id != child_id:
                raise SessionContextError(
                    SecurityViolation(
                        code="CTX-002",
                        severity=ViolationSeverity.ERROR,
                        message=(
                            f"child_sessions add/replace: path id {child_id!r} does not "
                            f"match entry.canonical_session_id {entry.canonical_session_id!r}"
                        ),
                        spec_citation="specs/04-session.md lines 295–311",
                        json_pointer=op.path,
                        reason_code=ReasonCode.MALFORMED_INPUT,
                    )
                )
            # Replace existing entry if id matches; else append.
            idx_found: int | None = None
            for i, existing in enumerate(working):
                if existing.canonical_session_id == child_id:
                    idx_found = i
                    break
            if idx_found is not None:
                working[idx_found] = entry
            else:
                working.append(entry)

        elif op.op == DeltaOp.REMOVE:
            idx_found = None
            for i, existing in enumerate(working):
                if existing.canonical_session_id == child_id:
                    idx_found = i
                    break
            if idx_found is None:
                raise SessionContextError(
                    SecurityViolation(
                        code="CTX-002",
                        severity=ViolationSeverity.ERROR,
                        message=(
                            f"child_sessions.remove: entry with "
                            f"canonical_session_id={child_id!r} not found "
                            f"in the current child_sessions list"
                        ),
                        spec_citation="specs/04-session.md lines 295–311",
                        json_pointer=op.path,
                        reason_code=ReasonCode.MALFORMED_INPUT,
                    )
                )
            working.pop(idx_found)

    return tuple(working)
