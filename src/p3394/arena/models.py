"""Typed data models for the informative Arena runtime layer.

Arena records reference canonical session ids owned by ``p3394.session``;
they do not duplicate session records or session context.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from p3394.umf import ServicePrincipal

__all__ = [
    "AdmissionMode",
    "ArenaApplicationState",
    "ArenaCommand",
    "ArenaCommandPolicy",
    "ArenaCommandScope",
    "ArenaCommandReceipt",
    "ArenaCommandReceiptStatus",
    "ArenaInboxClaim",
    "ArenaInboxItem",
    "ArenaInboxStatus",
    "ArenaDelivery",
    "ArenaDeliveryStatus",
    "ArenaEvent",
    "ArenaEventDraft",
    "ArenaEventReplayPage",
    "ArenaEventReplayRequest",
    "ArenaEventVisibility",
    "ArenaInspectionRedaction",
    "ArenaInspection",
    "ArenaPrivatePayloadAuditRecord",
    "ArenaPrivatePayloadCaller",
    "ArenaPrivatePayloadRecord",
    "ArenaInboxCompletion",
    "ArenaPrivateCommand",
    "ArenaPrivateCommandAuditRecord",
    "ArenaPrivateCommandPayload",
    "ArenaPrivateCommandPolicyConfig",
    "ArenaPrivateCommandRetentionPolicy",
    "ArenaPrivateCommandStatus",
    "ArenaPrivateCommandTombstone",
    "ArenaRecord",
    "ArenaRecipientSelector",
    "ArenaRole",
    "ArenaServerPolicyContext",
    "ArenaStateCAS",
    "ArenaStatus",
    "ArenaValidatedCommand",
    "HostedSession",
    "HostedSessionStatus",
    "JoinRequest",
    "JoinRequestStatus",
    "ParticipantLease",
    "ParticipantLeaseStatus",
    "PolicyEnvelope",
]

_MODEL_CONFIG = ConfigDict(extra="forbid", frozen=True)
_APPLICATION_STATE_MODEL_CONFIG = ConfigDict(
    extra="forbid",
    frozen=True,
    ser_json_bytes="base64",
    val_json_bytes="base64",
)
ARENA_EVENT_REPLAY_DEFAULT_LIMIT = 100
ARENA_EVENT_REPLAY_MAX_LIMIT = 1000


class ArenaStatus(StrEnum):
    """Lifecycle state of an arena room."""

    OPEN = "open"
    CLOSING = "closing"
    CLOSED = "closed"


class HostedSessionStatus(StrEnum):
    """Arena-local state for a canonical session hosted by the room."""

    PENDING = "pending"
    ACTIVE = "active"
    CLOSING = "closing"
    CLOSED = "closed"
    ABORTED = "aborted"


class ParticipantLeaseStatus(StrEnum):
    """Arena-local participant membership state."""

    ACTIVE = "active"
    LEFT = "left"
    REVOKED = "revoked"
    STALE = "stale"


class JoinRequestStatus(StrEnum):
    """Admission state for a participant join request."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class ArenaCommandReceiptStatus(StrEnum):
    """Idempotent command execution state."""

    RESERVED = "reserved"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    ACCEPTED = "accepted"
    COMPLETED = "completed"
    REJECTED = "rejected"
    EXPIRED = "expired"
    PURGED = "purged"


class ArenaCommandScope(StrEnum):
    """Storage discriminator for public event commands and private inbox commands."""

    PUBLIC = "public"
    PRIVATE = "private"


class ArenaPrivateCommandStatus(StrEnum):
    """Lifecycle state for Arena-owned private command records."""

    PENDING = "pending"
    CLAIMED = "claimed"
    CONSUMED = "consumed"
    REJECTED = "rejected"
    FAILED = "failed"
    EXPIRED = "expired"
    CANCELLED = "cancelled"
    PURGED = "purged"


class ArenaInboxStatus(StrEnum):
    """Lifecycle state for a private command inbox item."""

    PENDING = "pending"
    CLAIMED = "claimed"
    CONSUMED = "consumed"
    SKIPPED = "skipped"
    FAILED = "failed"
    EXPIRED = "expired"
    PURGED = "purged"


class ArenaDeliveryStatus(StrEnum):
    """Per-recipient Arena event transport state."""

    PENDING = "pending"
    DELIVERED = "delivered"
    FAILED = "failed"
    SKIPPED = "skipped"


class ArenaEventVisibility(StrEnum):
    """Visibility class for arena event stream entries."""

    PUBLIC = "public"
    PRIVATE = "private"


class ArenaInspectionRedaction(StrEnum):
    """Operator-facing redaction modes for Arena inspection/export."""

    PUBLIC = "public"
    OPERATOR = "operator"
    BREAK_GLASS = "break-glass"


class ArenaRole(StrEnum):
    """Generic Arena role primitives understood by policy evaluation."""

    OWNER = "owner"
    REFEREE = "referee"
    PLAYER = "player"
    OBSERVER = "observer"
    ACTOR = "actor"
    JUDGE = "judge"


class AdmissionMode(StrEnum):
    """Supported arena admission modes."""

    REQUIRE_APPROVAL = "require_approval"
    TRUSTED_PEERS_AUTO_JOIN = "trusted_peers_auto_join"
    OPEN = "open"


class PolicyEnvelope(BaseModel):
    """Deployment-local arena policy.

    The policy is intentionally not part of the public manifest schema. It is
    stored with the arena so later manager slices can make deterministic
    admission, routing, and recovery decisions without reparsing external YAML.
    """

    model_config = _MODEL_CONFIG

    admission_mode: AdmissionMode = AdmissionMode.REQUIRE_APPROVAL
    max_participants: int = Field(default=12, ge=1)
    default_budget: dict[str, Any] = Field(default_factory=dict)
    routing: dict[str, Any] = Field(default_factory=dict)
    failover: dict[str, Any] = Field(default_factory=dict)
    participant_defaults: dict[str, Any] = Field(default_factory=dict)
    raw: dict[str, Any] = Field(default_factory=dict)


class ArenaRecord(BaseModel):
    """Top-level arena room record."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    status: ArenaStatus = ArenaStatus.OPEN
    policy: PolicyEnvelope = Field(default_factory=PolicyEnvelope)
    created_by: ServicePrincipal
    created_at: datetime
    updated_at: datetime
    closed_at: datetime | None = None
    close_reason: str | None = None

    @model_validator(mode="after")
    def closed_fields_match_status(self) -> ArenaRecord:
        if self.status is ArenaStatus.CLOSED and self.closed_at is None:
            raise ValueError("closed_at is required when arena status is closed")
        if self.closed_at is not None and self.status is ArenaStatus.OPEN:
            raise ValueError("closed_at cannot be set while arena status is open")
        return self


class HostedSession(BaseModel):
    """Arena-local reference to a canonical session record."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    canonical_session_id: str = Field(min_length=1)
    role: str = Field(default="root", min_length=1)
    owner: ServicePrincipal | None = None
    status: HostedSessionStatus = HostedSessionStatus.ACTIVE
    hosted_at: datetime
    updated_at: datetime
    closed_at: datetime | None = None

    @model_validator(mode="after")
    def closed_fields_match_status(self) -> HostedSession:
        if (
            self.status in {HostedSessionStatus.CLOSED, HostedSessionStatus.ABORTED}
            and self.closed_at is None
        ):
            raise ValueError("closed_at is required for terminal hosted sessions")
        if self.closed_at is not None and self.status in {
            HostedSessionStatus.PENDING,
            HostedSessionStatus.ACTIVE,
        }:
            raise ValueError("closed_at cannot be set while hosted session is active")
        return self


class ParticipantLease(BaseModel):
    """Arena membership lease for a joined participant."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    lease_id: str = Field(min_length=1)
    principal: ServicePrincipal
    capabilities: list[str] = Field(default_factory=list)
    roles: list[str] = Field(default_factory=list)
    peer_ref: str | None = None
    status: ParticipantLeaseStatus = ParticipantLeaseStatus.ACTIVE
    joined_at: datetime
    updated_at: datetime
    expires_at: datetime | None = None
    left_at: datetime | None = None

    @field_validator("capabilities", "roles")
    @classmethod
    def unique_non_empty_strings(cls, value: list[str]) -> list[str]:
        seen: set[str] = set()
        for item in value:
            if not item:
                raise ValueError("list items must be non-empty strings")
            if item in seen:
                raise ValueError(f"duplicate list item: {item!r}")
            seen.add(item)
        return value

    @model_validator(mode="after")
    def inactive_fields_match_status(self) -> ParticipantLease:
        if (
            self.status in {ParticipantLeaseStatus.LEFT, ParticipantLeaseStatus.REVOKED}
            and self.left_at is None
        ):
            raise ValueError("left_at is required for left or revoked participants")
        if self.left_at is not None and self.status is ParticipantLeaseStatus.ACTIVE:
            raise ValueError("left_at cannot be set while participant is active")
        return self


class JoinRequest(BaseModel):
    """Admission request for a participant that has not yet joined."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    request_id: str = Field(min_length=1)
    principal: ServicePrincipal
    capabilities: list[str] = Field(default_factory=list)
    requested_roles: list[str] = Field(default_factory=list)
    peer_ref: str | None = None
    status: JoinRequestStatus = JoinRequestStatus.PENDING
    requested_at: datetime
    updated_at: datetime
    decided_at: datetime | None = None
    decided_by: ServicePrincipal | None = None
    decision_reason: str | None = None

    @field_validator("capabilities", "requested_roles")
    @classmethod
    def unique_non_empty_strings(cls, value: list[str]) -> list[str]:
        seen: set[str] = set()
        for item in value:
            if not item:
                raise ValueError("list items must be non-empty strings")
            if item in seen:
                raise ValueError(f"duplicate list item: {item!r}")
            seen.add(item)
        return value

    @model_validator(mode="after")
    def decision_fields_match_status(self) -> JoinRequest:
        if self.status is JoinRequestStatus.PENDING:
            if self.decided_at is not None or self.decided_by is not None:
                raise ValueError("pending join requests cannot include decision fields")
        elif self.decided_at is None or self.decided_by is None:
            raise ValueError("decided_at and decided_by are required once decided")
        return self


class ArenaRecipientSelector(BaseModel):
    """Generic participant recipient selector.

    Selectors are resolved against active participant leases and application
    state using Arena's deterministic order: lease id, peer ref, role, team.
    """

    model_config = _MODEL_CONFIG

    lease_id: str | None = Field(default=None, min_length=1)
    peer_ref: str | None = Field(default=None, min_length=1)
    role: str | None = Field(default=None, min_length=1)
    team: str | None = Field(default=None, min_length=1)
    ref: str | None = Field(default=None, min_length=1)
    require_exactly_one: bool = True

    @field_validator("lease_id", "peer_ref", "role", "team", "ref")
    @classmethod
    def selector_value_is_not_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            raise ValueError("selector values must not be blank")
        return stripped


class ArenaCommandPolicy(BaseModel):
    """Generic command authorization metadata declared by callers.

    The policy model deliberately contains Arena-level predicates only. Game
    packages provide the command kinds and state transitions; Arena evaluates
    role, capability, team, actor, judge, lease, deadline, and version facts.
    """

    model_config = _MODEL_CONFIG

    required_roles: list[str] = Field(default_factory=list)
    required_capabilities: list[str] = Field(default_factory=list)
    required_teams: list[str] = Field(default_factory=list)
    required_lease_ids: list[str] = Field(default_factory=list)
    current_actor: bool = False
    current_judge: bool = False
    application_id: str | None = Field(default=None, min_length=1)
    recipient: ArenaRecipientSelector | None = None

    @model_validator(mode="before")
    @classmethod
    def accept_singular_requirement_aliases(cls, data: object) -> object:
        if not isinstance(data, dict):
            return data
        updated = dict(data)
        aliases = {
            "required_role": "required_roles",
            "required_capability": "required_capabilities",
            "required_team": "required_teams",
            "required_lease_id": "required_lease_ids",
        }
        for singular, plural in aliases.items():
            if singular not in updated:
                continue
            if plural in updated:
                raise ValueError(f"{singular} and {plural} cannot both be set")
            value = updated.pop(singular)
            if value is None:
                updated[plural] = []
            elif isinstance(value, list):
                updated[plural] = value
            else:
                updated[plural] = [value]
        return updated

    @field_validator(
        "required_roles",
        "required_capabilities",
        "required_teams",
        "required_lease_ids",
    )
    @classmethod
    def unique_policy_strings(cls, value: list[str]) -> list[str]:
        seen: set[str] = set()
        normalized: list[str] = []
        for item in value:
            stripped = str(item).strip()
            if not stripped:
                raise ValueError("policy requirement items must be non-empty strings")
            if stripped in seen:
                raise ValueError(f"duplicate policy requirement: {stripped!r}")
            seen.add(stripped)
            normalized.append(stripped)
        return normalized


class ArenaPrivateCommandPolicyConfig(BaseModel):
    """Server/application-owned policy for one private command kind."""

    model_config = _MODEL_CONFIG

    application_id: str = Field(min_length=1)
    kind: str = Field(min_length=1)
    body_schema: str = Field(min_length=1)
    submitter_policy: ArenaCommandPolicy = Field(default_factory=ArenaCommandPolicy)
    recipient_selector: ArenaRecipientSelector
    emit_audit_event: bool = False
    retention_policy_id: str | None = Field(default=None, min_length=1)
    retention_seconds: int | None = Field(default=None, ge=0)
    purge_on_completion: bool = False
    metadata_json: dict[str, Any] = Field(default_factory=dict)


class ArenaPrivateCommandRetentionPolicy(BaseModel):
    """Resolved retention schedule for private command payloads."""

    model_config = _MODEL_CONFIG

    retention_policy_id: str = Field(min_length=1)
    purge_after_seconds: int | None = Field(default=None, ge=0)
    close_grace_seconds: int | None = Field(default=None, ge=0)
    purge_on_completion: bool = False


class ArenaServerPolicyContext(BaseModel):
    """Trusted policy context created by server/application integrations."""

    model_config = _MODEL_CONFIG

    application_id: str | None = Field(default=None, min_length=1)
    command_policy: ArenaCommandPolicy | None = None
    private_command_policies: dict[str, ArenaPrivateCommandPolicyConfig] = Field(
        default_factory=dict
    )
    private_command_retention_policies: dict[str, ArenaPrivateCommandRetentionPolicy] = (
        Field(default_factory=dict)
    )

    @model_validator(mode="after")
    def private_policy_keys_match_kind(self) -> ArenaServerPolicyContext:
        for key, config in self.private_command_policies.items():
            if key != config.kind:
                raise ValueError("private command policy map key must match config kind")
            if self.application_id is not None and config.application_id != self.application_id:
                raise ValueError(
                    "private command policy application_id must match policy context"
                )
            if (
                config.retention_policy_id is not None
                and config.retention_policy_id not in self.private_command_retention_policies
            ):
                raise ValueError("private command retention policy is not configured")
        for key, policy in self.private_command_retention_policies.items():
            if key != policy.retention_policy_id:
                raise ValueError("private command retention policy map key must match id")
        return self


class ArenaCommand(BaseModel):
    """Generic Arena command submitted by an active participant lease."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    command_id: str = Field(min_length=1)
    lease_id: str = Field(min_length=1)
    sender: ServicePrincipal
    kind: str = Field(min_length=1)
    body: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = Field(min_length=1)
    observed_sequence: int | None = Field(default=None, ge=0)
    expected_state_version: int | None = Field(default=None, ge=0)
    deadline_at: datetime | None = None
    received_at: datetime
    policy: ArenaCommandPolicy | None = None

    @field_validator("arena_id", "command_id", "lease_id", "kind", "idempotency_key")
    @classmethod
    def non_blank_without_whitespace(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("value must not be blank")
        if any(character.isspace() for character in stripped):
            raise ValueError("value must not contain whitespace")
        return stripped


class ArenaCommandReceipt(BaseModel):
    """Arena-scoped idempotency receipt for command ingestion."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1)
    command_id: str = Field(min_length=1)
    command_scope: ArenaCommandScope = ArenaCommandScope.PUBLIC
    lease_id: str | None = None
    kind: str | None = None
    sender: ServicePrincipal | None = None
    observed_sequence: int | None = None
    expected_state_version: int | None = None
    deadline_at: datetime | None = None
    status: ArenaCommandReceiptStatus = ArenaCommandReceiptStatus.RESERVED
    private_command_id: str | None = Field(default=None, min_length=1)
    inbox_item_ids: list[str] = Field(default_factory=list)
    application_id: str | None = Field(default=None, min_length=1)
    body_schema: str | None = Field(default=None, min_length=1)
    body_digest_hmac: str | None = Field(default=None, min_length=1)
    sanitized_policy_json: dict[str, Any] | None = None
    result_json: Any | None = None
    error_json: Any | None = None
    created_at: datetime
    updated_at: datetime

    @model_validator(mode="after")
    def private_scope_requires_private_command_context(self) -> ArenaCommandReceipt:
        if self.command_scope is ArenaCommandScope.PRIVATE:
            if self.private_command_id is None:
                raise ValueError("private command receipts require private_command_id")
            if self.application_id is None:
                raise ValueError("private command receipts require application_id")
            if self.body_schema is None:
                raise ValueError("private command receipts require body_schema")
        return self


class ArenaValidatedCommand(BaseModel):
    """Result of command validation before any event append or receipt write."""

    model_config = _MODEL_CONFIG

    command: ArenaCommand
    lease: ParticipantLease | None = None
    active_leases: list[ParticipantLease] = Field(default_factory=list)
    duplicate_receipt: ArenaCommandReceipt | None = None
    error_receipt: ArenaCommandReceipt | None = None
    recipients: list[str] = Field(default_factory=list)
    policy_audit: dict[str, Any] = Field(default_factory=dict)
    recipient_audit: dict[str, Any] | None = None
    latest_sequence: int = Field(ge=0)
    application_id: str | None = Field(default=None, min_length=1)

    @property
    def accepted(self) -> bool:
        """Return whether the command may proceed to the append/write phase."""

        return (
            self.lease is not None
            and self.duplicate_receipt is None
            and self.error_receipt is None
        )


class ArenaPrivateCommand(BaseModel):
    """Arena-owned private command metadata, excluding the raw command body."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    private_command_id: str = Field(min_length=1)
    command_id: str = Field(min_length=1)
    receipt_id: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1)
    sender_lease_id: str = Field(min_length=1)
    sender_principal: ServicePrincipal
    kind: str = Field(min_length=1)
    body_schema: str = Field(min_length=1)
    body_digest_hmac: str = Field(min_length=1)
    private_payload_id: str = Field(min_length=1)
    private_payload_key_ref: str = Field(min_length=1)
    recipient_selector_json: dict[str, Any] = Field(default_factory=dict)
    application_id: str = Field(min_length=1)
    observed_sequence: int | None = Field(default=None, ge=0)
    expected_state_version: int | None = Field(default=None, ge=0)
    deadline_at: datetime | None = None
    retention_policy_id: str | None = Field(default=None, min_length=1)
    purge_after: datetime | None = None
    purged_at: datetime | None = None
    tombstone_reason: str | None = None
    received_at: datetime
    status: ArenaPrivateCommandStatus = ArenaPrivateCommandStatus.PENDING
    correlation_id: str | None = Field(default=None, min_length=1)
    metadata_json: dict[str, Any] = Field(default_factory=dict)


class ArenaPrivateCommandPayload(BaseModel):
    """Encrypted payload record for a private command body."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    private_payload_id: str = Field(min_length=1)
    private_command_id: str = Field(min_length=1)
    ciphertext: str = ""
    nonce: str = ""
    key_ref: str = Field(min_length=1)
    aad_json: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    purged_at: datetime | None = None
    tombstone_json: dict[str, Any] | None = None

    @model_validator(mode="after")
    def ciphertext_is_present_until_purge(self) -> ArenaPrivateCommandPayload:
        if self.purged_at is None and (not self.ciphertext or not self.nonce):
            raise ValueError("private command payload requires ciphertext and nonce")
        return self


class ArenaInboxItem(BaseModel):
    """Recipient-facing inbox row for a private command."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    inbox_item_id: str = Field(min_length=1)
    private_command_id: str = Field(min_length=1)
    recipient_selector_json: dict[str, Any] = Field(default_factory=dict)
    application_id: str = Field(min_length=1)
    status: ArenaInboxStatus = ArenaInboxStatus.PENDING
    claim_token_hmac: str | None = Field(default=None, min_length=1)
    claimed_by_lease_id: str | None = Field(default=None, min_length=1)
    claimed_at: datetime | None = None
    completed_at: datetime | None = None
    fail_count: int = Field(default=0, ge=0)
    last_error_code: str | None = Field(default=None, min_length=1)
    last_error_sanitized: str | None = None
    updated_at: datetime


class ArenaInboxClaim(BaseModel):
    """Opaque token returned once when a caller claims an inbox item."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    inbox_item_id: str = Field(min_length=1)
    private_command_id: str = Field(min_length=1)
    claimed_by_lease_id: str = Field(min_length=1)
    status: ArenaInboxStatus = ArenaInboxStatus.CLAIMED
    claim_token: str = Field(min_length=1)
    claimed_at: datetime


class ArenaPrivateCommandTombstone(BaseModel):
    """Sanitized evidence retained after private command payload purge."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    private_command_id: str = Field(min_length=1)
    private_payload_id: str | None = Field(default=None, min_length=1)
    receipt_id: str | None = Field(default=None, min_length=1)
    reason: str = Field(min_length=1)
    body_digest_hmac: str | None = Field(default=None, min_length=1)
    status: ArenaPrivateCommandStatus
    created_at: datetime
    purged_at: datetime
    metadata_json: dict[str, Any] = Field(default_factory=dict)


class ArenaPrivateCommandAuditRecord(BaseModel):
    """Append-only audit record for private command lifecycle operations."""

    model_config = _MODEL_CONFIG

    audit_id: int | None = Field(default=None, ge=1)
    arena_id: str = Field(min_length=1)
    private_command_id: str | None = Field(default=None, min_length=1)
    inbox_item_id: str | None = Field(default=None, min_length=1)
    operation: str = Field(min_length=1)
    lease_id: str | None = Field(default=None, min_length=1)
    principal: ServicePrincipal | None = None
    decision: str = Field(pattern="^(allowed|denied|recorded)$")
    reason: str | None = None
    policy_json: dict[str, Any] = Field(default_factory=dict)
    result_json: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class ArenaEvent(BaseModel):
    """Append-only event stream record for one arena room."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    event_id: str = Field(min_length=1)
    sequence: int = Field(ge=1)
    kind: str = Field(min_length=1)
    visibility: ArenaEventVisibility = ArenaEventVisibility.PUBLIC
    recipients: list[str] = Field(default_factory=list)
    sender: Any | None = None
    body: Any = Field(default_factory=dict)
    private_payload_ref: str | None = None
    private_payload_key_ref: str | None = None
    idempotency_key: str | None = None
    correlation_id: str | None = None
    canonical_session_id: str | None = None
    created_at: datetime

    @field_validator("recipients")
    @classmethod
    def unique_recipient_refs(cls, value: list[str]) -> list[str]:
        seen: set[str] = set()
        normalized: list[str] = []
        for item in value:
            stripped = str(item).strip()
            if not stripped:
                raise ValueError("recipients must be non-empty strings")
            if any(character.isspace() for character in stripped):
                raise ValueError("recipients must not contain whitespace")
            if stripped in seen:
                raise ValueError(f"duplicate recipient: {stripped!r}")
            seen.add(stripped)
            normalized.append(stripped)
        return normalized


class ArenaDelivery(BaseModel):
    """Per-recipient delivery record for one Arena event."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    event_id: str = Field(min_length=1)
    lease_id: str = Field(min_length=1)
    status: ArenaDeliveryStatus = ArenaDeliveryStatus.PENDING
    attempts: int = Field(default=0, ge=0)
    last_error: str | None = None
    updated_at: datetime

    @field_validator("arena_id", "event_id", "lease_id")
    @classmethod
    def delivery_ids_are_not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("delivery identifiers must not be blank")
        if any(character.isspace() for character in stripped):
            raise ValueError("delivery identifiers must not contain whitespace")
        return stripped


class ArenaEventReplayRequest(BaseModel):
    """Validated public event replay request.

    Cursors are the decimal string form of the last observed event sequence.
    ``after_sequence`` remains available for simple clients and CLI usage.
    """

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    after_sequence: int = Field(default=0, ge=0)
    cursor: str | None = None
    limit: int = Field(
        default=ARENA_EVENT_REPLAY_DEFAULT_LIMIT,
        ge=1,
        le=ARENA_EVENT_REPLAY_MAX_LIMIT,
    )
    lease_id: str | None = Field(default=None, min_length=1)

    @field_validator("cursor", mode="before")
    @classmethod
    def validate_cursor(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("cursor must be a string")
        stripped = value.strip()
        if not stripped:
            raise ValueError("cursor must not be blank")
        if not stripped.isdecimal():
            raise ValueError("cursor must be a non-negative integer sequence")
        return str(int(stripped))

    @model_validator(mode="after")
    def cursor_and_after_sequence_are_unambiguous(self) -> ArenaEventReplayRequest:
        if self.cursor is not None and self.after_sequence != 0:
            raise ValueError("cursor and after_sequence cannot both be set")
        return self

    @property
    def normalized_after_sequence(self) -> int:
        """Return the exclusive sequence offset represented by the request."""

        return int(self.cursor) if self.cursor is not None else self.after_sequence


class ArenaEventReplayPage(BaseModel):
    """Page of visible replay events plus the cursor for the next read."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    after_sequence: int = Field(ge=0)
    limit: int = Field(ge=1, le=ARENA_EVENT_REPLAY_MAX_LIMIT)
    events: list[ArenaEvent] = Field(default_factory=list)
    next_cursor: str | None = None


class ArenaPrivatePayloadRecord(BaseModel):
    """Encrypted private payload side record for a private arena event."""

    model_config = _MODEL_CONFIG

    payload_ref: str = Field(min_length=1)
    arena_id: str = Field(min_length=1)
    event_id: str = Field(min_length=1)
    ciphertext: str = Field(min_length=1)
    nonce: str = Field(min_length=1)
    aad_json: dict[str, Any] = Field(default_factory=dict)
    key_ref: str = Field(min_length=1)
    created_at: datetime


class ArenaPrivatePayloadCaller(BaseModel):
    """Authenticated caller for explicit private payload reads."""

    model_config = _MODEL_CONFIG

    lease_id: str | None = Field(default=None, min_length=1)
    principal: ServicePrincipal
    break_glass: bool = False


class ArenaPrivatePayloadAuditRecord(BaseModel):
    """Append-only audit evidence for a private payload read attempt."""

    model_config = _MODEL_CONFIG

    audit_id: int | None = Field(default=None, ge=1)
    payload_ref: str = Field(min_length=1)
    arena_id: str = Field(min_length=1)
    event_id: str | None = Field(default=None, min_length=1)
    lease_id: str | None = Field(default=None, min_length=1)
    principal: ServicePrincipal
    decision: str = Field(pattern="^(allowed|denied)$")
    reason: str | None = None
    policy: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class ArenaApplicationState(BaseModel):
    """Versioned application-owned state stored under an Arena room."""

    model_config = _APPLICATION_STATE_MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    application_id: str = Field(min_length=1)
    application_version: str = Field(default="1", min_length=1)
    state_version: int = Field(ge=0)
    state_ref: str | None = None
    state_json: Any = Field(default_factory=dict)
    state_blob: bytes | None = None
    state_summary_json: Any | None = None
    updated_at: datetime

    @model_validator(mode="before")
    @classmethod
    def accept_state_summary_alias(cls, data: object) -> object:
        if not isinstance(data, dict) or "state_summary" not in data:
            return data
        if "state_summary_json" in data:
            raise ValueError("state_summary and state_summary_json cannot both be set")
        updated = dict(data)
        updated["state_summary_json"] = updated.pop("state_summary")
        return updated

    @property
    def state_summary(self) -> object | None:
        """Return the compact operator-facing state summary."""

        return self.state_summary_json


class ArenaStateCAS(BaseModel):
    """Application state update guarded by an expected current version."""

    model_config = _MODEL_CONFIG

    state: ArenaApplicationState
    expected_version: int | None = Field(default=None, ge=0)


class ArenaEventDraft(BaseModel):
    """Outcome event to append during transactional inbox completion."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    event_id: str = Field(min_length=1)
    kind: str = Field(min_length=1)
    visibility: ArenaEventVisibility = ArenaEventVisibility.PUBLIC
    recipients: list[str] = Field(default_factory=list)
    sender: Any | None = None
    body: Any = Field(default_factory=dict)
    private_payload: Any | None = None
    idempotency_key: str | None = None
    correlation_id: str | None = None
    canonical_session_id: str | None = None
    created_at: datetime | None = None

    @field_validator("recipients")
    @classmethod
    def unique_recipient_refs(cls, value: list[str]) -> list[str]:
        seen: set[str] = set()
        normalized: list[str] = []
        for item in value:
            stripped = str(item).strip()
            if not stripped:
                raise ValueError("recipients must be non-empty strings")
            if any(character.isspace() for character in stripped):
                raise ValueError("recipients must not contain whitespace")
            if stripped in seen:
                raise ValueError(f"duplicate recipient: {stripped!r}")
            seen.add(stripped)
            normalized.append(stripped)
        return normalized


class ArenaInboxCompletion(BaseModel):
    """Result of a transactional private-command inbox completion attempt."""

    model_config = _MODEL_CONFIG

    arena_id: str = Field(min_length=1)
    inbox_item_id: str = Field(min_length=1)
    private_command_id: str = Field(min_length=1)
    status: ArenaInboxStatus
    receipt: ArenaCommandReceipt
    outcome_events: list[ArenaEvent] = Field(default_factory=list)
    application_state: ArenaApplicationState | None = None
    retryable: bool = False
    completed_at: datetime


class ArenaInspection(BaseModel):
    """Materialized arena view for inspect/list-detail callers."""

    model_config = _MODEL_CONFIG

    arena: ArenaRecord
    redaction: ArenaInspectionRedaction = ArenaInspectionRedaction.OPERATOR
    hosted_sessions: list[HostedSession] = Field(default_factory=list)
    participants: list[ParticipantLease] = Field(default_factory=list)
    join_requests: list[JoinRequest] = Field(default_factory=list)
    deliveries: list[ArenaDelivery] = Field(default_factory=list)
    transcript: list[ArenaEvent] = Field(default_factory=list)
    delivery_summary: dict[str, Any] = Field(default_factory=dict)
    participant_summary: dict[str, Any] = Field(default_factory=dict)
    application_state_summaries: list[dict[str, Any]] = Field(default_factory=list)
    audit_trail: list[dict[str, Any]] = Field(default_factory=list)
    private_access_audit: list[dict[str, Any]] = Field(default_factory=list)
    private_command_audit: list[dict[str, Any]] = Field(default_factory=list)
    private_command_tombstones: list[dict[str, Any]] = Field(default_factory=list)
