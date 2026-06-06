"""UMF session.* body schemas — the eight reserved session message types.

Spec: specs/03-universal-message-format.md §3 "Reserved Session Message Types"
      and "Rules for passed_variables".

Design decisions (plan/phase-01-umf.md §3):
  A1: Pydantic v2 is the single source of truth.
  A2: Discriminated union SessionBody keyed by message_type literal.
  A3: Controlled vocabularies are Enum; compartment prefixes are module-level
      constants used only by validators.
  A6: Phase 1 validates SHAPE, not runtime STATE.
  A7: extra="forbid", populate_by_name=True, use_enum_values=False.

Shape-level invariants enforced here (plan §5.2):
  1. Non-empty operations; every path starts with the body's compartment prefix.
  2. REMOVE op omits value; ADD/SET/REPLACE include value (may be None/null).
  3. Cross-compartment batches forbidden: enforced by the per-body prefix validator.
  4. PassedByReferenceEntry.access in canonical shapes ["read"], ["read","write"],
     ["read","write","delete"] (READ must be present when WRITE or DELETE present).
  5. SessionCreateBody: parent_session_id <-> spawn_reason co-presence;
     root session rejects child-only fields.
  6. SessionCreateBody.requested_mode != STATELESS.
  7. SessionLifecycleTransitionBody: (from_, to) in permitted transition set.
  8. expected_epoch >= 0.
  9. JSON-pointer path syntactic validity (starts with /, no bare ~).

Explicitly NOT enforced (deferred):
  - session_id in body matches canonical_session_id on envelope (Phase 6).
  - Epoch monotonicity across sequential owner-authored messages (Phase 6).
  - Sender-is-owner authorship check (Phase 6).
"""

from __future__ import annotations

import re
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from p3394.umf.metadata import SecurityContextLevel, ServicePrincipal, SessionMode

__all__ = [
    # Enums
    "AccessMode",
    "BudgetInheritanceMode",
    "CascadeOnParentClosed",
    "DeltaOp",
    "ExpiryTrigger",
    "SpawnReason",
    # Sub-models
    "CascadeRules",
    "ChildSessionEntry",
    "DeltaOperation",
    "MemoryPointerEntry",
    "ParticipantEntry",
    "PassedByReferenceEntry",
    "PassedByValueEntry",
    "PassedVariables",
    "PolicyPreferences",
    "SessionContextDelta",
    "SubBudget",
    # Body models (original eight)
    "SessionBudgetsUpdateBody",
    "SessionChildrenUpdateBody",
    "SessionContextFetchBody",
    "SessionContextVariablesUpdateBody",
    "SessionCreateBody",
    "SessionLifecycleTransitionBody",
    "SessionMemoryPointersUpdateBody",
    "SessionParticipantsUpdateBody",
    # Response body models (Phase 6 — A22 / A23)
    "SessionCreateResponseBody",
    "SessionContextFetchResponseBody",
    # Elevation body models (Phase 7 — A21 / A22)
    "SessionElevationRequestBody",
    "SessionElevationGrantBody",
    # Discriminated union
    "SessionBody",
]

# ---------------------------------------------------------------------------
# Model config shared by all models in this module
# ---------------------------------------------------------------------------

_MODEL_CONFIG = ConfigDict(
    extra="forbid",
    populate_by_name=True,
    use_enum_values=False,
)

# ---------------------------------------------------------------------------
# Compartment path prefixes (validators; not exported)
# ---------------------------------------------------------------------------

_PREFIX_CONTEXT_VARIABLES = "/context_variables/"
_PREFIX_PARTICIPANTS = "/participants/"
_PREFIX_BUDGETS = "/budgets_and_constraints/"
_PREFIX_MEMORY_POINTERS = "/memory_pointers/"
_PREFIX_CHILD_SESSIONS = "/child_sessions/"

# Minimal JSON-pointer path syntax validator:
#   - MUST start with /
#   - Tilde MUST be followed by 0 or 1 (RFC 6901 escape sequences ~0 ~1)
_JSON_POINTER_RE = re.compile(r"^/(?:[^~]|~[01])*$")

# Permitted (from_, to) lifecycle transitions per §4 monotonic lifecycle.
_PERMITTED_TRANSITIONS: frozenset[tuple[str, str]] = frozenset(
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
# Enumerations
# ---------------------------------------------------------------------------


class DeltaOp(StrEnum):
    """Session Context Delta operation types.

    Spec: §3 "Session Context Delta" — op: "add" | "set" | "remove" | "replace".
    """

    ADD = "add"
    SET = "set"
    REMOVE = "remove"
    REPLACE = "replace"


class AccessMode(StrEnum):
    """Access modes for pass-by-reference variable grants.

    Spec: §3 "passed_variables" — access: ["read"] | ["read","write"] |
    ["read","write","delete"]. Values are lowercase.
    """

    READ = "read"
    WRITE = "write"
    DELETE = "delete"


class SpawnReason(StrEnum):
    """Reason a child session was spawned.

    Spec: §3 session.create body — spawn_reason. Values are snake_case.
    """

    SUB_AGENT_WORK = "sub_agent_work"
    TOOL_INVOCATION = "tool_invocation"
    TASK_AGENT_EXPANSION = "task_agent_expansion"
    PARALLEL_BRANCH = "parallel_branch"
    OTHER = "other"


class BudgetInheritanceMode(StrEnum):
    """How a child session inherits the parent's budget.

    Spec: §3 session.create body — budget_inheritance.
    """

    SHARE = "share"
    CAPPED = "capped"
    INDEPENDENT = "independent"


class CascadeOnParentClosed(StrEnum):
    """Action to take on the child session when the parent session closes.

    Spec: §3 session.create → cascade_rules.on_parent_closed.

    Note: the Python name NONE_ avoids shadowing the built-in None; the wire
    value is "none" (Decision A3 — enum, not Literal, because the spec lists a
    finite set).
    """

    CLOSING = "closing"
    ABORTED = "aborted"
    NONE_ = "none"


class ExpiryTrigger(StrEnum):
    """Named expiry trigger values for pass-by-reference grants.

    The spec allows either the sentinel string "on-child-close" or a free ISO
    8601 datetime string.  This enum captures only the named sentinel; the
    PassedByReferenceEntry.expiry field is typed as
    ``Literal["on-child-close"] | datetime | None`` so that both forms are
    accepted without losing type safety.

    Spec: §3 passed_variables.by_reference[*].expiry.
    """

    ON_CHILD_CLOSE = "on-child-close"


# ---------------------------------------------------------------------------
# Helper: JSON-pointer path validator
# ---------------------------------------------------------------------------


def _validate_json_pointer(path: str, field_label: str = "path") -> str:
    """Enforce minimal JSON-pointer syntax (plan §5.2 invariant 9).

    Rules checked:
      - MUST start with /.
      - Tilde characters MUST be followed by 0 or 1 (RFC 6901 escaping).
      A full JSON-pointer grammar is NOT in scope; this is the minimal check
      that catches obviously malformed paths.
    """
    if not _JSON_POINTER_RE.match(path):
        raise ValueError(
            f"{field_label} {path!r} is not a valid JSON-pointer: "
            "must start with '/' and any '~' must be followed by '0' or '1'"
        )
    return path


def _validate_compartment_prefix(path: str, expected_prefix: str) -> str:
    """Validate the compartment prefix on a Session Context Delta path.

    Applies _validate_json_pointer first, then checks the expected prefix.
    """
    _validate_json_pointer(path, "path")
    if not path.startswith(expected_prefix):
        raise ValueError(f"path {path!r} must start with {expected_prefix!r} for this message type")
    return path


# ---------------------------------------------------------------------------
# Sub-models
# ---------------------------------------------------------------------------


_MISSING: object = object()
"""Sentinel used to distinguish an absent ``value`` field from ``value=None``."""


class DeltaOperation(BaseModel):
    """A single add/set/remove/replace operation in a Session Context Delta.

    Spec: §3 "Session Context Delta".

    Invariants (plan §5.2 #2):
      - op == REMOVE: value MUST be absent (None in Python); supplying any
        non-None value is rejected.
      - op in {ADD, SET, REPLACE}: value MUST be present (None/null is a valid
        explicitly supplied value; a truly absent field is rejected).

    Implementation note: we use a ``_MISSING`` sentinel as the default for
    ``value`` so that Pydantic's ``model_fields_set`` lets us distinguish
    "caller explicitly supplied value=None" from "caller omitted value
    entirely".  The sentinel is excluded from serialisation.
    """

    model_config = _MODEL_CONFIG

    op: DeltaOp
    path: str
    # Use _MISSING sentinel to detect truly-absent value.
    # exclude=True keeps the sentinel from leaking into model_dump() output.
    value: Any = Field(default=_MISSING)

    @model_validator(mode="after")
    def validate_value_presence(self) -> DeltaOperation:
        """Enforce op/value co-presence rules (plan §5.2 invariant #2).

        - REMOVE: value MUST be absent or None; supplying a non-None value
          is rejected.
        - ADD, SET, REPLACE: value MUST be explicitly supplied.
          A truly absent field (not in model_fields_set) is rejected;
          None/null is accepted as a valid supplied value.
        """
        value_supplied = "value" in self.model_fields_set
        if self.op == DeltaOp.REMOVE:
            # For REMOVE, supplying a non-None value is invalid.
            if value_supplied and self.value is not None:
                raise ValueError(
                    "DeltaOperation: op='remove' must not include a non-None "
                    f"'value' (got value={self.value!r})"
                )
        else:
            # ADD / SET / REPLACE require an explicitly supplied value field.
            if not value_supplied:
                raise ValueError(
                    f"DeltaOperation: op={self.op.value!r} requires 'value' "
                    "to be present in the input (null/None is acceptable as "
                    "an explicit value)"
                )
        return self

    @field_validator("path")
    @classmethod
    def validate_path_syntax(cls, v: str) -> str:
        """Enforce minimal JSON-pointer syntax on the delta path."""
        return _validate_json_pointer(v)

    def model_post_init(self, __context: object) -> None:
        """Replace the _MISSING sentinel with None for clean serialisation.

        After validate_value_presence has run and accepted the model, the
        sentinel value is no longer meaningful.  Replace it with None so that
        model_dump() and model_dump_json() emit null rather than the object
        repr.  For REMOVE ops this matches the spec "value omitted = null";
        for ADD/SET/REPLACE the sentinel would only be present if the
        validator erroneously did not reject it.
        """
        if self.value is _MISSING:
            object.__setattr__(self, "value", None)


class SessionContextDelta(BaseModel):
    """Shared delta body for all session.*.update messages.

    Spec: §3 "Session Context Delta" — session_id, expected_epoch, operations.

    Invariants:
      - operations MUST be non-empty (plan §5.2 #1).
      - expected_epoch MUST be >= 0 (plan §5.2 #8).
      - Path prefix enforcement is delegated to the concrete body subclasses.
    """

    model_config = _MODEL_CONFIG

    session_id: str
    expected_epoch: int
    operations: list[DeltaOperation] = Field(min_length=1)

    @field_validator("expected_epoch")
    @classmethod
    def epoch_non_negative(cls, v: int) -> int:
        """expected_epoch MUST be >= 0 (plan §5.2 invariant #8)."""
        if v < 0:
            raise ValueError(f"expected_epoch must be >= 0; got {v}")
        return v

    @field_validator("operations")
    @classmethod
    def operations_non_empty(cls, v: list[DeltaOperation]) -> list[DeltaOperation]:
        """operations MUST be non-empty (plan §5.2 invariant #1)."""
        if not v:  # pragma: no cover — preempted by Field(min_length=1); kept as defence-in-depth
            raise ValueError("operations must contain at least one DeltaOperation")
        return v


class PassedByValueEntry(BaseModel):
    """A single pass-by-value variable in a passed_variables block.

    Spec: §3 "passed_variables.by_value" — name + literal value copied into
    the child's context_variables at spawn.
    """

    model_config = _MODEL_CONFIG

    name: str
    value: Any


class PassedByReferenceEntry(BaseModel):
    """A single pass-by-reference grant in a passed_variables block.

    Spec: §3 "passed_variables.by_reference".

    Invariant (plan §5.2 #4): access MUST be one of the three canonical shapes:
      ["read"], ["read", "write"], ["read", "write", "delete"].
    READ must always be present; WRITE and DELETE require READ.
    """

    model_config = _MODEL_CONFIG

    name: str
    parent_variable: str
    access: list[AccessMode] = Field(min_length=1)
    # Expiry: either the named sentinel or an ISO 8601 datetime, or absent.
    expiry: Literal["on-child-close"] | datetime | None = None

    @field_validator("access")
    @classmethod
    def validate_access_shape(cls, v: list[AccessMode]) -> list[AccessMode]:
        """Enforce canonical access-mode shapes (plan §5.2 invariant #4).

        Permitted shapes (after deduplication and canonicalisation):
          ["read"]
          ["read", "write"]
          ["read", "write", "delete"]

        READ must always be present.  WRITE without READ, or DELETE without
        READ, are rejected.  The order in which the caller supplies the list is
        normalised (sorted) before the check so ["write", "read"] is accepted.
        """
        _order = [AccessMode.READ, AccessMode.WRITE, AccessMode.DELETE]
        normalised = sorted(set(v), key=lambda m: _order.index(m))
        valid_shapes: list[list[AccessMode]] = [
            [AccessMode.READ],
            [AccessMode.READ, AccessMode.WRITE],
            [AccessMode.READ, AccessMode.WRITE, AccessMode.DELETE],
        ]
        if normalised not in valid_shapes:
            raise ValueError(
                f"access {[m.value for m in v]!r} is not a canonical shape; "
                "permitted: ['read'], ['read','write'], ['read','write','delete']"
            )
        return normalised


class PassedVariables(BaseModel):
    """Variables passed from a parent to a child session at spawn time.

    Spec: §3 "passed_variables" block inside session.create.

    Invariant: if this block is present, at least one of by_value / by_reference
    must be non-empty.  An empty PassedVariables block is rejected (plan §5.2).
    """

    model_config = _MODEL_CONFIG

    by_value: list[PassedByValueEntry] = Field(default_factory=list)
    by_reference: list[PassedByReferenceEntry] = Field(default_factory=list)

    @model_validator(mode="after")
    def at_least_one_list_non_empty(self) -> PassedVariables:
        """Reject a PassedVariables with both lists empty (plan §5.2 invariant)."""
        if not self.by_value and not self.by_reference:
            raise ValueError(
                "PassedVariables: at least one of 'by_value' or 'by_reference' "
                "must be non-empty when the passed_variables block is present"
            )
        return self


class SubBudget(BaseModel):
    """Optional sub-budget allocated to a child session.

    Spec: §3 session.create — sub_budget block.
    """

    model_config = _MODEL_CONFIG

    token_quota: int | None = None
    rate_limit_per_min: int | None = None


class CascadeRules(BaseModel):
    """Rules governing what happens to a child session when the parent closes.

    Spec: §3 session.create — cascade_rules block.
    """

    model_config = _MODEL_CONFIG

    on_parent_closed: CascadeOnParentClosed | None = None


class PolicyPreferences(BaseModel):
    """Optional policy preferences requested by the session initiator.

    Spec: §3 session.create — policy_preferences block (owner may override).
    """

    model_config = _MODEL_CONFIG

    idle_timeout_ms: int | None = None
    token_quota: int | None = None
    rate_limit_per_min: int | None = None


class ParticipantEntry(BaseModel):
    """An entry in the participants compartment of Session Context.

    Spec: §3 session.participants.update — the value object in an add operation.
    """

    model_config = _MODEL_CONFIG

    principal_id: str
    capabilities: list[str]
    roles: list[str]
    joined_at: datetime


class ChildSessionEntry(BaseModel):
    """An entry in the child_sessions compartment of Session Context.

    Spec: §3 session.children.update — the value object in an add operation.
    """

    model_config = _MODEL_CONFIG

    canonical_session_id: str
    owner_principal: str
    spawn_reason: SpawnReason
    cascade_rules: CascadeRules | None = None
    budget_inheritance: BudgetInheritanceMode
    sub_budget: SubBudget | None = None
    created_at: datetime


class MemoryPointerEntry(BaseModel):
    """An entry in the memory_pointers compartment of Session Context.

    Spec: §3 session.memory_pointers.update — the value object in an add
    operation.

    access_mode is a free-form string per §4; known values (informative):
      "scoped-read", "read-only", "writeback", "delete".
    The spec does not lock the vocabulary, so this is kept as str.
    """

    model_config = _MODEL_CONFIG

    target_ref: str
    # Known vocab (informative, not exhaustive): "scoped-read", "read-only",
    # "writeback", "delete".  §4 does not enumerate a closed set.
    access_mode: str
    # Expiry: either the named sentinel or an ISO 8601 datetime, or absent.
    expiry: Literal["on-session-close"] | datetime | None = None


# ---------------------------------------------------------------------------
# Body models
# ---------------------------------------------------------------------------


class SessionCreateBody(BaseModel):
    """Body for session.create — establish a new session.

    Spec: §3 "session.create" body.

    Invariants (plan §5.2):
      #5: parent_session_id present → spawn_reason MUST also be present.
          parent_session_id absent → spawn_reason, cascade_rules,
          budget_inheritance MUST also be absent (root session).
      #6: requested_mode MUST NOT be STATELESS.
    """

    model_config = _MODEL_CONFIG

    message_type: Literal["session.create"] = "session.create"
    requested_mode: SessionMode
    initiator_principal: ServicePrincipal
    declared_channel: str
    nonce: str
    # Nesting fields (optional; only for child sessions)
    parent_session_id: str | None = None
    spawn_reason: SpawnReason | None = None
    cascade_rules: CascadeRules | None = None
    budget_inheritance: BudgetInheritanceMode | None = None
    sub_budget: SubBudget | None = None
    passed_variables: PassedVariables | None = None
    policy_preferences: PolicyPreferences | None = None

    @field_validator("requested_mode")
    @classmethod
    def mode_not_stateless(cls, v: SessionMode) -> SessionMode:
        """requested_mode MUST NOT be STATELESS (plan §5.2 invariant #6).

        Stateless agents cannot request a session — there is no stateful
        counterpart to accept ownership.
        """
        if v == SessionMode.STATELESS:
            raise ValueError(
                "requested_mode must not be 'stateless'; "
                "only 'session' or 'persistent' are valid for session.create "
                "(spec §3, plan §5.2 invariant #6)"
            )
        return v

    @model_validator(mode="after")
    def validate_parent_child_fields(self) -> SessionCreateBody:
        """Enforce parent↔child field co-presence (plan §5.2 invariant #5).

        Child session: parent_session_id MUST be accompanied by spawn_reason.
        Root session: spawn_reason, cascade_rules, and budget_inheritance MUST
        all be absent.
        """
        is_child = self.parent_session_id is not None

        if is_child:
            if self.spawn_reason is None:
                raise ValueError(
                    "session.create: spawn_reason MUST be present when "
                    "parent_session_id is set (spec §3, plan §5.2 invariant #5)"
                )
        else:
            # Root session — child-only fields must be absent.
            child_only_present = [
                f
                for f, v in [
                    ("spawn_reason", self.spawn_reason),
                    ("cascade_rules", self.cascade_rules),
                    ("budget_inheritance", self.budget_inheritance),
                ]
                if v is not None
            ]
            if child_only_present:
                raise ValueError(
                    f"session.create: the following fields are only valid for "
                    f"child sessions (parent_session_id must be set): "
                    f"{child_only_present} (plan §5.2 invariant #5)"
                )
        return self


class SessionContextVariablesUpdateBody(SessionContextDelta):
    """Body for session.context_variables.update.

    Spec: §3 — operations[*].path MUST begin with /context_variables/.
    """

    message_type: Literal["session.context_variables.update"] = "session.context_variables.update"

    @model_validator(mode="after")
    def validate_prefix(self) -> SessionContextVariablesUpdateBody:
        """All operation paths must use the /context_variables/ prefix."""
        for op in self.operations:
            _validate_compartment_prefix(op.path, _PREFIX_CONTEXT_VARIABLES)
        return self


class SessionParticipantsUpdateBody(SessionContextDelta):
    """Body for session.participants.update.

    Spec: §3 — operations[*].path MUST begin with /participants/.
    """

    message_type: Literal["session.participants.update"] = "session.participants.update"

    @model_validator(mode="after")
    def validate_prefix(self) -> SessionParticipantsUpdateBody:
        """All operation paths must use the /participants/ prefix."""
        for op in self.operations:
            _validate_compartment_prefix(op.path, _PREFIX_PARTICIPANTS)
        return self


class SessionBudgetsUpdateBody(SessionContextDelta):
    """Body for session.budgets.update.

    Spec: §3 — operations[*].path MUST begin with /budgets_and_constraints/.
    """

    message_type: Literal["session.budgets.update"] = "session.budgets.update"

    @model_validator(mode="after")
    def validate_prefix(self) -> SessionBudgetsUpdateBody:
        """All operation paths must use the /budgets_and_constraints/ prefix."""
        for op in self.operations:
            _validate_compartment_prefix(op.path, _PREFIX_BUDGETS)
        return self


class SessionMemoryPointersUpdateBody(SessionContextDelta):
    """Body for session.memory_pointers.update.

    Spec: §3 — operations[*].path MUST begin with /memory_pointers/.
    """

    message_type: Literal["session.memory_pointers.update"] = "session.memory_pointers.update"

    @model_validator(mode="after")
    def validate_prefix(self) -> SessionMemoryPointersUpdateBody:
        """All operation paths must use the /memory_pointers/ prefix."""
        for op in self.operations:
            _validate_compartment_prefix(op.path, _PREFIX_MEMORY_POINTERS)
        return self


class SessionChildrenUpdateBody(SessionContextDelta):
    """Body for session.children.update.

    Spec: §3 — operations[*].path MUST begin with /child_sessions/.
    """

    message_type: Literal["session.children.update"] = "session.children.update"

    @model_validator(mode="after")
    def validate_prefix(self) -> SessionChildrenUpdateBody:
        """All operation paths must use the /child_sessions/ prefix."""
        for op in self.operations:
            _validate_compartment_prefix(op.path, _PREFIX_CHILD_SESSIONS)
        return self


class SessionLifecycleTransitionBody(BaseModel):
    """Body for session.lifecycle.transition — owner-authored lifecycle signal.

    Spec: §3 "session.lifecycle.transition".

    The wire field name for the Python attribute ``from_`` is ``from`` (a
    Python reserved keyword).  ``Field(alias="from")`` handles the mapping;
    ``populate_by_name=True`` lets tests use the Python name directly.

    Invariants (plan §5.2):
      #7: (from_, to) pair MUST be in the permitted transition set.
      #8: expected_epoch >= 0.
    """

    model_config = _MODEL_CONFIG

    message_type: Literal["session.lifecycle.transition"] = "session.lifecycle.transition"
    session_id: str
    expected_epoch: int
    # The spec body template shows "open" | "suspended" | "closing", but the
    # permitted-transitions table (plan §5.2) also includes closed→archived,
    # failed→archived, aborted→archived.  We widen the from_ type to accept
    # all source states that appear in _PERMITTED_TRANSITIONS; the model
    # validator enforces only the permitted pairs.
    from_: Literal["open", "suspended", "closing", "closed", "failed", "aborted"] = Field(
        alias="from"
    )
    to: Literal["suspended", "open", "closing", "closed", "failed", "aborted", "archived"]
    reason: str

    @field_validator("expected_epoch")
    @classmethod
    def epoch_non_negative(cls, v: int) -> int:
        """expected_epoch MUST be >= 0 (plan §5.2 invariant #8)."""
        if v < 0:
            raise ValueError(f"expected_epoch must be >= 0; got {v}")
        return v

    @model_validator(mode="after")
    def validate_transition(self) -> SessionLifecycleTransitionBody:
        """Enforce the permitted (from_, to) transition set (plan §5.2 #7).

        Permitted transitions per §4 monotonic lifecycle:
          open → suspended, open → closing
          suspended → open, suspended → closing
          closing → closed, closing → failed, closing → aborted
          closed → archived, failed → archived, aborted → archived
        """
        pair = (self.from_, self.to)
        if pair not in _PERMITTED_TRANSITIONS:
            raise ValueError(
                f"session.lifecycle.transition: ({self.from_!r}, {self.to!r}) "
                "is not a permitted transition; see §4 monotonic lifecycle "
                f"(permitted: {sorted(_PERMITTED_TRANSITIONS)!r})"
            )
        return self


class SessionContextFetchBody(BaseModel):
    """Body for session.context.fetch — participant request for current snapshot.

    Spec: §3 "session.context.fetch".
    """

    model_config = _MODEL_CONFIG

    message_type: Literal["session.context.fetch"] = "session.context.fetch"
    session_id: str
    known_epoch: int | None = None
    compartments: (
        list[
            Literal[
                "context_variables",
                "participants",
                "budgets_and_constraints",
                "memory_pointers",
                "child_sessions",
            ]
        ]
        | None
    ) = None

    @field_validator("known_epoch")
    @classmethod
    def epoch_non_negative(cls, v: int | None) -> int | None:
        """known_epoch, when present, must be >= 0 (plan §5.2 invariant #8)."""
        if v is not None and v < 0:
            raise ValueError(f"known_epoch must be >= 0; got {v}")
        return v


# ---------------------------------------------------------------------------
# Response body models (Phase 6 — A22 / A23)
# ---------------------------------------------------------------------------


class SessionCreateResponseBody(BaseModel):
    """Response body for session.create — issued back to the bootstrap caller.

    Spec: §3 *Reserved Session Message Types* / §4 *Dumb-Agent Session
    Bootstrap*. Phase 6 closes the OQ-14 response-shape gap (plan A22).

    Fields:
      canonical_session_id: The server-issued, HMAC-derived session id
          (must use the ``p3394:s:`` prefix per A6).
      session_epoch: The initial epoch of the session context (always 0
          at bootstrap time per §3 line 231).
      session_context: A JSON-ready snapshot of the initial
          ``SessionContext`` (all five compartments). Typed as
          ``dict[str, Any]`` to keep the wire shape decoupled from the
          runtime ``SessionContext`` model — the dispatcher serializes
          ``record.context.snapshot()`` into this dict.

    Wire type only — never instantiated as runtime state. Lives in
    ``p3394.umf`` (alongside the other eight session body shapes) because
    it is a wire shape, not a runtime object (plan A1 / A22).
    """

    model_config = _MODEL_CONFIG

    message_type: Literal["session.create.response"] = "session.create.response"
    canonical_session_id: str
    session_epoch: int = Field(ge=0)
    session_context: dict[str, Any]  # JSON-ready snapshot

    @field_validator("canonical_session_id")
    @classmethod
    def id_is_p3394_prefix(cls, v: str) -> str:
        """canonical_session_id MUST use the ``p3394:s:`` prefix (plan A6)."""
        if not v.startswith("p3394:s:"):
            raise ValueError(f"canonical_session_id must use the p3394:s: prefix; got {v!r}")
        return v


class SessionContextFetchResponseBody(BaseModel):
    """Response body for session.context.fetch.

    Spec: §3 + §4 line 229 (read-only retrospective access permitted on
    closed sessions). Phase 6 closes the response-shape gap (plan A23).

    Fields:
      canonical_session_id: The session id this snapshot belongs to.
      session_epoch: The epoch at which the snapshot was taken.
      session_context: A JSON-ready snapshot of the ``SessionContext``
          (all five compartments, or the requested subset). Typed as
          ``dict[str, Any]`` for the same wire-vs-runtime decoupling
          rationale as ``SessionCreateResponseBody``.

    Wire type only — never instantiated as runtime state.
    """

    model_config = _MODEL_CONFIG

    message_type: Literal["session.context.fetch.response"] = "session.context.fetch.response"
    canonical_session_id: str
    session_epoch: int = Field(ge=0)
    session_context: dict[str, Any]  # JSON-ready snapshot

    @field_validator("canonical_session_id")
    @classmethod
    def id_is_p3394_prefix(cls, v: str) -> str:
        """canonical_session_id MUST use the ``p3394:s:`` prefix (plan A6)."""
        if not v.startswith("p3394:s:"):
            raise ValueError(f"canonical_session_id must use the p3394:s: prefix; got {v!r}")
        return v


# ---------------------------------------------------------------------------
# Elevation body models (Phase 7 — A21 / A22)
# ---------------------------------------------------------------------------


class SessionElevationRequestBody(BaseModel):
    """Body for session.elevation.request — participant requests elevated security context.

    Spec: specs/05-security.md *Security Context Elevation Protocol*.
    Plan: plan/phase-07-session-nesting.md A21 / §5.5.

    Invariants enforced downstream (ESC-001..004 in ElevationRuntime):
      - The manifest MUST declare elevation_constraints (ESC-001).
      - Per-session elevation count + 1 MUST NOT exceed max_elevation_per_session (ESC-002).
      - The request MUST NOT be within cooldown_after_failure_ms of the last denial (ESC-004).

    expected_epoch: the sender's current view of the session epoch; used by the
    runtime to detect stale requests against a session that has been mutated
    concurrently. Must be >= 0 per §3 epoch convention.
    """

    model_config = _MODEL_CONFIG

    message_type: Literal["session.elevation.request"] = "session.elevation.request"
    session_id: str
    requested_level: SecurityContextLevel
    reason: str
    expected_epoch: int = Field(ge=0)

    @field_serializer("requested_level")
    def _serialize_requested_level(self, v: SecurityContextLevel) -> str:
        """Emit SecurityContextLevel enum as its string value on serialization."""
        return v.value


class SessionElevationGrantBody(BaseModel):
    """Body for session.elevation.grant — owner issues or denies an elevation decision.

    Spec: specs/05-security.md *Security Context Elevation Protocol*.
    Plan: plan/phase-07-session-nesting.md A22 / §5.5.

    Invariants enforced downstream (ESC-003 / ESC-005 / ESC-006 in ElevationRuntime):
      - expires_at - now MUST NOT exceed elevation_timeout_ms (ESC-003).
      - granted_level MUST NOT exceed the relationship ceiling AND (for child
        sessions) MUST NOT exceed nesting_link.parent_security_ceiling (ESC-005 /
        NST-006 re-affirmed).
      - When decision == "denied", the failure counter advances and the cooldown
        clock starts (ESC-006 audit invariant).

    expected_epoch: like SessionElevationRequestBody, the owner's view of the
    current session epoch. Must be >= 0.
    """

    model_config = _MODEL_CONFIG

    message_type: Literal["session.elevation.grant"] = "session.elevation.grant"
    session_id: str
    granted_level: SecurityContextLevel
    expires_at: datetime
    decision: Literal["accepted", "denied"]
    reason: str
    expected_epoch: int = Field(ge=0)

    @field_serializer("granted_level")
    def _serialize_granted_level(self, v: SecurityContextLevel) -> str:
        """Emit SecurityContextLevel enum as its string value on serialization."""
        return v.value

    @field_serializer("expires_at")
    def _serialize_expires_at(self, v: datetime) -> str:
        """Emit expires_at as ISO 8601 string on serialization."""
        return v.isoformat()


# ---------------------------------------------------------------------------
# Discriminated union
# ---------------------------------------------------------------------------

SessionBody = Annotated[
    SessionCreateBody
    | SessionContextVariablesUpdateBody
    | SessionParticipantsUpdateBody
    | SessionBudgetsUpdateBody
    | SessionMemoryPointersUpdateBody
    | SessionChildrenUpdateBody
    | SessionLifecycleTransitionBody
    | SessionContextFetchBody
    | SessionCreateResponseBody
    | SessionContextFetchResponseBody
    | SessionElevationRequestBody
    | SessionElevationGrantBody,
    Field(discriminator="message_type"),
]
"""Discriminated union of all session.* body models (twelve total in Phase 7).

Use ``TypeAdapter(SessionBody).validate_python(data)`` or
``model_validate`` on a wrapper model that carries this type as a field to
parse an arbitrary session.* body.

Design decision A2: discriminated on the ``message_type`` literal field so
Pydantic routes to the correct concrete model deterministically.

Phase 6 additions (plan A22 / A23):
  - ``SessionCreateResponseBody`` (``session.create.response``)
  - ``SessionContextFetchResponseBody`` (``session.context.fetch.response``)

Phase 7 additions (plan A21 / A22):
  - ``SessionElevationRequestBody`` (``session.elevation.request``)
  - ``SessionElevationGrantBody`` (``session.elevation.grant``)
"""
