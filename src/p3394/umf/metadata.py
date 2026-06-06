"""UMF resolved-adapter metadata sub-models and shared enumerations.

Spec: specs/03-universal-message-format.md §3 "Optional Elements" → metadata.*

These types are imported by envelope.py, session_bodies.py, errors.py, and
semantic_blocks.py (read-only).  The module has no runtime deps beyond the
stdlib and pydantic.

Design decisions (from plan/phase-01-umf.md §3):
  A1: Pydantic v2 is the single source of truth.
  A3: Finite controlled vocabularies are Enum; short ad-hoc sets use Literal.
  A5: No imports from other p3394 sub-packages.
  A6: Phase 1 validates SHAPE, not runtime STATE.
  A7: extra="forbid", populate_by_name=True, use_enum_values=False.
  A8: EnvelopeMetadata carries typed spec fields + extensions dict.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

# ---------------------------------------------------------------------------
# Enumerations
# Values are lowercase strings matching the spec wire representation.
# Python names follow UPPER_SNAKE_CASE convention per A3.
# ---------------------------------------------------------------------------


class SpeechAct(StrEnum):
    """Speech-act classifications carried as a sub-type in message_type.

    Spec: §3 "message_type … valid speech act classifications are:
    request, command, query, configure, delegate, negotiate."
    """

    REQUEST = "request"
    COMMAND = "command"
    QUERY = "query"
    CONFIGURE = "configure"
    DELEGATE = "delegate"
    NEGOTIATE = "negotiate"


class Relationship(StrEnum):
    """Active relationship between sender and receiving agent.

    Spec: §3 metadata.relationship — one of: owner, administrator, peer,
    client, anonymous.
    """

    OWNER = "owner"
    ADMINISTRATOR = "administrator"
    PEER = "peer"
    CLIENT = "client"
    ANONYMOUS = "anonymous"


class SecurityContextLevel(StrEnum):
    """Security context level for session-aware processing.

    Spec: §3 metadata.security_context_level — one of: standard, elevated,
    privileged.
    """

    STANDARD = "standard"
    ELEVATED = "elevated"
    PRIVILEGED = "privileged"


class LifecycleState(StrEnum):
    """Session lifecycle state.

    Spec: §3 metadata.session_lifecycle — one of: provisioning, open,
    suspended, closing, closed, failed, aborted, archived.
    """

    PROVISIONING = "provisioning"
    OPEN = "open"
    SUSPENDED = "suspended"
    CLOSING = "closing"
    CLOSED = "closed"
    FAILED = "failed"
    ABORTED = "aborted"
    ARCHIVED = "archived"


class SemanticBlockPolicyMode(StrEnum):
    """Named relationship-level semantic block policy.

    Spec: §3 metadata.semantic_block_policy — one of: permissive, standard,
    strict, minimal.
    """

    PERMISSIVE = "permissive"
    STANDARD = "standard"
    STRICT = "strict"
    MINIMAL = "minimal"


class SessionMode(StrEnum):
    """Session mode requested or active for this exchange.

    Spec: §3 session.create body — requested_mode: "session" | "persistent".
    "stateless" is included in the enum for completeness (e.g., envelope-level
    tagging) but session.create MUST NOT request STATELESS (enforced by
    session_bodies.py sub-agent).
    """

    STATELESS = "stateless"
    SESSION = "session"
    PERSISTENT = "persistent"


# ---------------------------------------------------------------------------
# Sub-models
# ---------------------------------------------------------------------------

_MODEL_CONFIG = ConfigDict(
    extra="forbid",
    populate_by_name=True,
    use_enum_values=False,
)


class ServicePrincipal(BaseModel):
    """Resolved identity of a sender as a (person, org, role) tuple.

    Spec: §3 metadata.service_principal.
    """

    model_config = _MODEL_CONFIG

    person: str
    org: str
    role: str


class DelegationHop(BaseModel):
    """A single delegator → delegate hop within a delegation chain.

    Spec: §3 metadata.delegation_context.delegation_chain[*].
    """

    model_config = _MODEL_CONFIG

    delegator: ServicePrincipal
    delegate: ServicePrincipal
    scope: str
    timestamp: datetime


class DelegationContext(BaseModel):
    """Delegation chain carried when a message is part of a delegation.

    Spec: §3 metadata.delegation_context.

    Invariant (Phase 1): delegation_chain MUST be non-empty when this object
    is present on the envelope (plan §5.1 invariant 6).
    """

    model_config = _MODEL_CONFIG

    original_principal: ServicePrincipal
    original_relationship: Relationship
    delegation_chain: list[DelegationHop] = Field(min_length=1)

    @field_validator("delegation_chain")
    @classmethod
    def chain_non_empty(cls, v: list[DelegationHop]) -> list[DelegationHop]:
        """Enforce that delegation_chain is non-empty.

        NOTE: Delegation scope attenuation (each hop narrows or preserves the
        scope) is NOT enforced in Phase 1.  The scope field is a free-form
        string and the comparison semantics are under-specified in v0.9.0.
        This is flagged for Phase 3 (plan §5.1 "Explicitly NOT enforced").
        """
        if not v:  # pragma: no cover — preempted by Field(min_length=1); kept as defence-in-depth
            raise ValueError("delegation_chain must contain at least one hop")
        return v


class SemanticBlockContractMetadata(BaseModel):
    """Effective semantic-block contract recorded in UMF metadata.

    Spec: §3 metadata.semantic_block_contract — the intersection of the
    invoked capability's semantic_block_spec and the binding's
    semantic_block_policy.  All fields are optional; presence indicates the
    constraint was resolved by the adapter.
    """

    model_config = _MODEL_CONFIG

    max_embedding_depth: int | None = None
    allowed_formats: list[str] | None = None
    allowed_languages: list[str] | None = None
    allowed_dsls: list[str] | None = None
    allow_executable_blocks: bool | None = None
    max_semantic_blocks_per_message: int | None = None


class SessionContextRef(BaseModel):
    """Reference to the authoritative Session Context for epoch-gap recovery.

    Spec: §3 metadata.session_context_ref — optional URI or handle that
    participants can use to re-read the full context.

    Extensions: implementation-specific scheme fields may land in `extensions`.
    """

    model_config = _MODEL_CONFIG

    uri: str | None = None
    extensions: dict[str, Any] = Field(default_factory=dict)
