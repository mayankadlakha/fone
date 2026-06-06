"""UMF envelope model and envelope-level metadata container.

Spec: specs/03-universal-message-format.md §3 "Required Elements",
      "Optional Elements", "Rules and Invariants".

Design decisions (plan/phase-01-umf.md §3):
  A1: Pydantic v2 is the single source of truth.
  A6: Phase 1 validates SHAPE, not runtime STATE.
  A7: extra="forbid", populate_by_name=True, use_enum_values=False.
  A8: EnvelopeMetadata has typed spec fields + extensions free-form bag.
  A10: No protocol-version field; models target P3394 v0.9.0 exactly.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from p3394.umf.metadata import (
    DelegationContext,
    LifecycleState,
    Relationship,
    SecurityContextLevel,
    SemanticBlockContractMetadata,
    SemanticBlockPolicyMode,
    ServicePrincipal,
    SessionContextRef,
    SpeechAct,
)

__all__ = [
    "Attachment",
    "EnvelopeMetadata",
    "UmfEnvelope",
]

_logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Regex constants
# ---------------------------------------------------------------------------

# message_type: at least two dot-separated tokens; each token = [a-z][a-z0-9_]*
_MSG_TYPE_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")

# speech-act sub-type suffix on agent.handle_message.*
_HANDLE_MESSAGE_PREFIX = "agent.handle_message."

# Set of valid speech-act values (str) for the validator
_VALID_SPEECH_ACTS: frozenset[str] = frozenset(sa.value for sa in SpeechAct)

_MODEL_CONFIG = ConfigDict(
    extra="forbid",
    populate_by_name=True,
    use_enum_values=False,
)


# ---------------------------------------------------------------------------
# Attachment
# ---------------------------------------------------------------------------


class Attachment(BaseModel):
    """Typed reference to additional content bundled with a UMF message.

    Spec: §3 "attachments" — each attachment has a content_type and either
    inline_data (base64) or a URI reference.

    Invariant (Phase 1, plan §5.1 #7): exactly one of `uri` / `inline_data`
    MUST be set.
    """

    model_config = _MODEL_CONFIG

    content_type: str
    uri: str | None = None
    inline_data: str | None = None  # base64-encoded
    description: str | None = None

    @model_validator(mode="after")
    def exactly_one_of_uri_or_inline(self) -> Attachment:
        """Reject attachments that set both or neither of uri / inline_data."""
        has_uri = self.uri is not None
        has_inline = self.inline_data is not None
        if has_uri == has_inline:  # both set or neither set
            raise ValueError(
                "Attachment: exactly one of 'uri' or 'inline_data' must be set"
                f" (uri={'<set>' if has_uri else None},"
                f" inline_data={'<set>' if has_inline else None})"
            )
        return self


# ---------------------------------------------------------------------------
# EnvelopeMetadata
# ---------------------------------------------------------------------------


class EnvelopeMetadata(BaseModel):
    """Adapter-populated metadata object carried inside a UMF envelope.

    Spec: §3 "metadata" — structured extension point carrying both
    implementation-specific key-value pairs (→ extensions) and the following
    spec-defined fields populated by the adapter.

    Design decision A8: typed fields for every spec-defined name;
    implementation-specific data lands in `extensions` so that
    extra="forbid" can still apply to the outer model.
    """

    model_config = _MODEL_CONFIG

    service_principal: ServicePrincipal | None = None
    relationship: Relationship | None = None
    security_context_level: SecurityContextLevel | None = None
    delegation_context: DelegationContext | None = None
    invoked_capability: str | None = None
    semantic_block_policy: SemanticBlockPolicyMode | None = None
    semantic_block_contract: SemanticBlockContractMetadata | None = None
    session_lifecycle: LifecycleState | None = None
    session_owner: ServicePrincipal | None = None
    session_epoch: int | None = None
    session_context_ref: SessionContextRef | None = None
    # Free-form bag for implementation-specific key-value pairs (spec §3 A8).
    extensions: dict[str, Any] = Field(default_factory=dict)

    @field_validator("session_epoch")
    @classmethod
    def epoch_non_negative(cls, v: int | None) -> int | None:
        """Enforce session_epoch >= 0 (plan §5.1 invariant 5)."""
        if v is not None and v < 0:
            raise ValueError(f"session_epoch must be >= 0; got {v}")
        return v


# ---------------------------------------------------------------------------
# UmfEnvelope
# ---------------------------------------------------------------------------


class UmfEnvelope(BaseModel):
    """The canonical P3394 v0.9.0 UMF envelope.

    Spec: §3 "Required Elements" and "Optional Elements".

    Shape-level validators implemented here (plan §5.1):
      1. message_type format: at least two dot-separated [a-z][a-z0-9_]* tokens.
         When the prefix is "agent.handle_message." the trailing token MUST be
         a valid SpeechAct value.
      2. When canonical_session_id is present, warn if the three companion
         session metadata fields are absent (soft invariant; hard enforcement
         deferred to Phase 3/6 for stateful receivers).
      3. parent_session_id MAY be present only when canonical_session_id is
         ALSO present OR message_type == "session.create".  Otherwise reject.
      4. When message_type == "session.create", canonical_session_id MUST be
         absent (bootstrap case §3 "(b)").
      8. When both correlation_id and canonical_session_id are present and
         differ, record a mismatch hint in metadata.extensions.  This is an
         implementation hint, not spec-mandated; it may be removed by callers
         that prefer simplicity.

    Invariants explicitly NOT enforced in Phase 1:
      - Speech-act vs relationship compatibility (needs manifest, Phase 3).
      - Owner-only authorship of session.*.update (needs session state, Phase 6).
      - Session terminal-state rejection (needs session state, Phase 6).
      - Epoch monotonicity across messages (needs session state, Phase 6).
      - Delegation scope attenuation (scope is a free-form string; under-
        specified in v0.9.0; deferred to Phase 3).
    """

    model_config = _MODEL_CONFIG

    # Required fields
    message_id: str
    sender: str
    recipient: str
    message_type: str
    content_type: str
    body: str | dict[str, Any] | BaseModel

    # Optional fields
    correlation_id: str | None = None
    canonical_session_id: str | None = None
    parent_session_id: str | None = None
    timestamp: datetime | None = None
    return_channel: str | None = None
    attachments: list[Attachment] | None = None
    metadata: EnvelopeMetadata = Field(default_factory=EnvelopeMetadata)

    # ------------------------------------------------------------------
    # Serializers
    # ------------------------------------------------------------------

    @field_serializer("body")
    def serialize_body(self, value: str | dict[str, Any] | BaseModel) -> str | dict[str, Any]:
        """Serialize the body field so that BaseModel subclasses are not lost.

        Pydantic v2's default union serializer for ``str | dict | BaseModel``
        dispatches to the base ``BaseModel`` serializer when the runtime type
        is a concrete subclass (e.g. ``SessionCreateBody``). The base serializer
        returns ``{}`` because it only sees the zero-field ``BaseModel`` interface.

        This serializer calls ``model.model_dump(mode='json')`` when the value
        is a ``BaseModel`` instance, preserving all declared subclass fields.
        """
        if isinstance(value, BaseModel):
            return value.model_dump(mode="json")
        return value

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------

    @field_validator("message_type")
    @classmethod
    def validate_message_type(cls, v: str) -> str:
        """Enforce namespace.action dot notation and speech-act sub-type.

        Invariant 1 (plan §5.1):
          - At least two dot-separated tokens; each token = [a-z][a-z0-9_]*.
          - When the prefix is "agent.handle_message.", the trailing token
            MUST be a valid SpeechAct value.
        """
        if not _MSG_TYPE_RE.match(v):
            raise ValueError(
                f"message_type must use namespace.action dot notation "
                f"([a-z][a-z0-9_]* tokens, at least two); got {v!r}"
            )
        if v.startswith(_HANDLE_MESSAGE_PREFIX):
            suffix = v[len(_HANDLE_MESSAGE_PREFIX) :]
            if suffix not in _VALID_SPEECH_ACTS:
                raise ValueError(
                    f"message_type '{v}': the speech-act suffix {suffix!r} is"
                    f" not a valid SpeechAct value. "
                    f"Valid values: {sorted(_VALID_SPEECH_ACTS)}"
                )
        return v

    @model_validator(mode="after")
    def validate_session_id_rules(self) -> UmfEnvelope:
        """Enforce session-identity shape invariants (plan §5.1 #2, #3, #4, #8)."""
        mt = self.message_type
        csi = self.canonical_session_id
        psi = self.parent_session_id

        # Invariant 4: session.create MUST NOT carry canonical_session_id.
        if mt == "session.create" and csi is not None:
            raise ValueError(
                "canonical_session_id MUST be absent on a session.create "
                "bootstrap message (spec §3 case (b))"
            )

        # Invariant 3: parent_session_id requires canonical_session_id OR
        # message_type == "session.create".
        if psi is not None and csi is None and mt != "session.create":
            raise ValueError(
                "parent_session_id may only be present when canonical_session_id "
                "is also present, or when message_type is 'session.create'"
            )

        # Invariant 2 (soft): when canonical_session_id is present, the three
        # companion session metadata fields SHOULD be present.  Phase 1 logs a
        # warning; Phase 3/6 promotes to hard rejection for stateful receivers.
        # Use strict=True on the metadata to flip to hard rejection when needed.
        if csi is not None:
            m = self.metadata
            missing = [
                f
                for f, v in [
                    ("session_lifecycle", m.session_lifecycle),
                    ("session_owner", m.session_owner),
                    ("session_epoch", m.session_epoch),
                ]
                if v is None
            ]
            if missing:
                _logger.warning(
                    "UmfEnvelope: canonical_session_id is present but the "
                    "companion session metadata fields are absent: %s. "
                    "Phase 3/6 receivers may reject this message.",
                    missing,
                )

        # Invariant 8: record mismatch hint when correlation_id != canonical_session_id.
        if self.correlation_id is not None and csi is not None and self.correlation_id != csi:
            self.metadata.extensions.setdefault(
                "_p3394_id_mismatch",
                {
                    "correlation_id": self.correlation_id,
                    "canonical_session_id": csi,
                    "note": (
                        "correlation_id and canonical_session_id differ; "
                        "adapter MUST trust canonical_session_id per §3"
                    ),
                },
            )

        return self
