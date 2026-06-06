"""Arena storage Protocol.

The store persists Arena runtime metadata separately from protocol session
records. Canonical session details remain owned by ``p3394.session`` stores.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from contextlib import AbstractAsyncContextManager, suppress
from datetime import datetime
from pathlib import Path
from typing import Protocol, runtime_checkable

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from p3394.arena.models import (
    ArenaApplicationState,
    ArenaCommandReceipt,
    ArenaDelivery,
    ArenaDeliveryStatus,
    ArenaEvent,
    ArenaEventReplayRequest,
    ArenaEventVisibility,
    ArenaInboxItem,
    ArenaInboxStatus,
    ArenaInspection,
    ArenaPrivateCommand,
    ArenaPrivateCommandAuditRecord,
    ArenaPrivateCommandPayload,
    ArenaPrivateCommandTombstone,
    ArenaPrivatePayloadAuditRecord,
    ArenaPrivatePayloadCaller,
    ArenaPrivatePayloadRecord,
    ArenaRecord,
    HostedSession,
    JoinRequest,
    JoinRequestStatus,
    ParticipantLease,
)

__all__ = [
    "ARENA_PRIVATE_COMMAND_SCHEMA_VERSION",
    "ARENA_SQLITE_SCHEMA_VERSION",
    "ArenaStore",
    "ArenaWriteTransaction",
    "decrypt_private_payload",
    "decrypt_private_command_payload",
    "encrypt_private_command_payload",
    "PRIVATE_EVENT_BODY",
    "private_command_body_digest_hmac",
    "private_command_claim_token_hmac",
    "private_command_payload_key_ref",
    "encrypt_private_payload",
    "load_or_create_private_payload_master_key",
    "private_payload_key_ref",
    "validate_event_replay_request",
]

ARENA_SQLITE_SCHEMA_VERSION = 2
ARENA_PRIVATE_COMMAND_SCHEMA_VERSION = 2
PRIVATE_EVENT_BODY: dict[str, bool] = {"redacted": True}
_PRIVATE_PAYLOAD_MASTER_KEY: bytes | None = None


@runtime_checkable
class ArenaWriteTransaction(Protocol):
    """Arena-scoped write transaction interface."""

    async def get_arena(self, arena_id: str) -> ArenaRecord | None:
        """Return one arena record inside the transaction."""
        ...

    async def list_active_participant_leases(self, arena_id: str) -> list[ParticipantLease]:
        """Return active participant leases for one arena."""
        ...

    async def put_participant_lease(self, lease: ParticipantLease) -> None:
        """Insert or replace one participant lease inside the transaction."""
        ...

    async def get_join_request(
        self,
        arena_id: str,
        request_id: str,
    ) -> JoinRequest | None:
        """Return one join request inside the transaction."""
        ...

    async def put_join_request(self, request: JoinRequest) -> None:
        """Insert or replace one join request inside the transaction."""
        ...

    async def reserve_idempotency_key(
        self,
        receipt: ArenaCommandReceipt,
    ) -> ArenaCommandReceipt | None:
        """Store a new command receipt or return the existing duplicate."""
        ...

    async def get_command_receipt(
        self,
        arena_id: str,
        idempotency_key: str,
    ) -> ArenaCommandReceipt | None:
        """Return one command receipt inside the transaction."""
        ...

    async def put_command_receipt(self, receipt: ArenaCommandReceipt) -> None:
        """Insert or replace one command receipt inside the transaction."""
        ...

    async def latest_event_sequence(self, arena_id: str) -> int:
        """Return the latest appended event sequence for one arena."""
        ...

    async def next_event_sequence(self, arena_id: str) -> int:
        """Reserve and return the next event sequence for one arena."""
        ...

    async def append_event(
        self,
        event: ArenaEvent,
        *,
        private_payload: object | None = None,
    ) -> ArenaEvent:
        """Append one event or return an existing duplicate idempotency append."""
        ...

    async def get_event_by_idempotency_key(
        self,
        arena_id: str,
        idempotency_key: str,
    ) -> ArenaEvent | None:
        """Return one event by Arena-scoped idempotency key inside the transaction."""
        ...

    async def enqueue_delivery(self, delivery: ArenaDelivery) -> ArenaDelivery:
        """Store one delivery record or return the existing idempotent record."""
        ...

    async def get_application_state(
        self,
        arena_id: str,
        application_id: str,
    ) -> ArenaApplicationState | None:
        """Return one application state record inside the transaction."""
        ...

    async def list_application_states(
        self,
        arena_id: str,
    ) -> list[ArenaApplicationState]:
        """Return application state records for one arena inside the transaction."""
        ...

    async def put_application_state(
        self,
        state: ArenaApplicationState,
        *,
        expected_version: int | None,
    ) -> None:
        """Store application state if the current version matches."""
        ...

    async def put_private_command_submission(
        self,
        *,
        receipt: ArenaCommandReceipt,
        private_command: ArenaPrivateCommand,
        private_payload: ArenaPrivateCommandPayload,
        inbox_items: list[ArenaInboxItem],
        audit_record: ArenaPrivateCommandAuditRecord | None = None,
    ) -> None:
        """Atomically store an accepted private command submission."""
        ...

    async def get_private_command(
        self,
        arena_id: str,
        private_command_id: str,
    ) -> ArenaPrivateCommand | None:
        """Return private command metadata inside the transaction."""
        ...

    async def put_private_command(self, private_command: ArenaPrivateCommand) -> None:
        """Insert or replace private command metadata inside the transaction."""
        ...

    async def get_private_command_payload(
        self,
        arena_id: str,
        private_payload_id: str,
    ) -> ArenaPrivateCommandPayload | None:
        """Return private command payload metadata inside the transaction."""
        ...

    async def put_private_command_payload(
        self,
        private_payload: ArenaPrivateCommandPayload,
    ) -> None:
        """Insert or replace private command payload metadata inside the transaction."""
        ...

    async def put_private_command_tombstone(
        self,
        tombstone: ArenaPrivateCommandTombstone,
    ) -> None:
        """Insert or replace sanitized private-command tombstone evidence."""
        ...

    async def get_private_command_tombstone(
        self,
        arena_id: str,
        private_command_id: str,
    ) -> ArenaPrivateCommandTombstone | None:
        """Return private command tombstone evidence inside the transaction."""
        ...

    async def get_inbox_item(
        self,
        arena_id: str,
        inbox_item_id: str,
    ) -> ArenaInboxItem | None:
        """Return one private-command inbox row inside the transaction."""
        ...

    async def put_inbox_item(self, inbox_item: ArenaInboxItem) -> None:
        """Insert or replace one private-command inbox row inside the transaction."""
        ...

    async def append_private_command_audit(
        self,
        audit_record: ArenaPrivateCommandAuditRecord,
    ) -> None:
        """Append one private-command audit record inside the transaction."""
        ...


@runtime_checkable
class ArenaStore(Protocol):
    """Pluggable persistence interface for Arena records."""

    def write_transaction(
        self,
        arena_id: str,
    ) -> AbstractAsyncContextManager[ArenaWriteTransaction]:
        """Open an Arena-scoped write transaction."""
        ...

    async def get_arena(self, arena_id: str) -> ArenaRecord | None:
        """Return one arena record, or ``None`` if absent."""
        ...

    async def put_arena(self, arena: ArenaRecord) -> None:
        """Insert or replace one arena record."""
        ...

    async def list_arenas(self) -> list[ArenaRecord]:
        """Return all arena records."""
        ...

    async def inspect_arena(self, arena_id: str) -> ArenaInspection | None:
        """Return an arena with its hosted sessions, participants, and requests."""
        ...

    async def put_hosted_session(self, hosted_session: HostedSession) -> None:
        """Insert or replace an arena-hosted canonical session reference."""
        ...

    async def delete_hosted_session(
        self,
        arena_id: str,
        canonical_session_id: str,
    ) -> None:
        """Remove an arena-hosted canonical session reference if present."""
        ...

    async def get_hosted_session(
        self,
        arena_id: str,
        canonical_session_id: str,
    ) -> HostedSession | None:
        """Return one hosted session reference."""
        ...

    async def list_hosted_sessions(self, arena_id: str) -> list[HostedSession]:
        """Return hosted session references for one arena."""
        ...

    async def put_participant_lease(self, lease: ParticipantLease) -> None:
        """Insert or replace one participant lease."""
        ...

    async def get_participant_lease(
        self,
        arena_id: str,
        lease_id: str,
    ) -> ParticipantLease | None:
        """Return one participant lease."""
        ...

    async def list_participant_leases(self, arena_id: str) -> list[ParticipantLease]:
        """Return participant leases for one arena."""
        ...

    async def put_join_request(self, request: JoinRequest) -> None:
        """Insert or replace one join request."""
        ...

    async def get_join_request(
        self,
        arena_id: str,
        request_id: str,
    ) -> JoinRequest | None:
        """Return one join request."""
        ...

    async def list_join_requests(
        self,
        arena_id: str,
        *,
        status: JoinRequestStatus | None = None,
    ) -> list[JoinRequest]:
        """Return join requests for one arena, optionally filtered by status."""
        ...

    async def read_events(
        self,
        arena_id: str,
        *,
        after_sequence: int = 0,
        cursor: str | None = None,
        limit: int = 100,
        lease_id: str | None = None,
    ) -> list[ArenaEvent]:
        """Read visible event stream entries after one sequence."""
        ...

    async def get_event(
        self,
        arena_id: str,
        event_id: str,
        *,
        lease_id: str | None = None,
    ) -> ArenaEvent | None:
        """Return one visible event stream entry by id."""
        ...

    async def list_event_records(self, arena_id: str) -> list[ArenaEvent]:
        """Return stored event metadata for privileged inspection paths."""
        ...

    async def read_private_payload(
        self,
        payload_ref: str,
        caller: ArenaPrivatePayloadCaller,
        *,
        reason: str | None = None,
    ) -> object:
        """Read and decrypt one private payload with policy and audit checks."""
        ...

    async def get_delivery(
        self,
        arena_id: str,
        event_id: str,
        lease_id: str,
    ) -> ArenaDelivery | None:
        """Return one event delivery record."""
        ...

    async def put_delivery(self, delivery: ArenaDelivery) -> None:
        """Insert or replace one event delivery record."""
        ...

    async def list_deliveries(
        self,
        arena_id: str,
        *,
        event_id: str | None = None,
        lease_id: str | None = None,
        status: ArenaDeliveryStatus | None = None,
    ) -> list[ArenaDelivery]:
        """Return event delivery records for one arena."""
        ...

    async def list_private_payload_audit(
        self,
        arena_id: str,
    ) -> list[ArenaPrivatePayloadAuditRecord]:
        """Return private payload read audit records for one arena."""
        ...

    async def get_command_receipt(
        self,
        arena_id: str,
        idempotency_key: str,
    ) -> ArenaCommandReceipt | None:
        """Return one command receipt by idempotency key."""
        ...

    async def list_command_receipts(
        self,
        arena_id: str,
    ) -> list[ArenaCommandReceipt]:
        """Return command receipts for one arena in audit order."""
        ...

    async def get_application_state(
        self,
        arena_id: str,
        application_id: str,
    ) -> ArenaApplicationState | None:
        """Return one application state record."""
        ...

    async def list_application_states(
        self,
        arena_id: str,
    ) -> list[ArenaApplicationState]:
        """Return application state records for one arena."""
        ...

    async def private_command_schema_version(self) -> int:
        """Return the private-command schema version enabled by this backend."""
        ...

    async def get_private_command(
        self,
        arena_id: str,
        private_command_id: str,
    ) -> ArenaPrivateCommand | None:
        """Return private command metadata without decrypting its body."""
        ...

    async def get_private_command_payload(
        self,
        arena_id: str,
        private_payload_id: str,
    ) -> ArenaPrivateCommandPayload | None:
        """Return encrypted private command payload storage metadata."""
        ...

    async def list_inbox_items(
        self,
        arena_id: str,
        *,
        application_id: str | None = None,
        status: ArenaInboxStatus | None = None,
    ) -> list[ArenaInboxItem]:
        """Return stored private-command inbox rows without payload bodies."""
        ...

    async def list_private_command_audit(
        self,
        arena_id: str,
    ) -> list[ArenaPrivateCommandAuditRecord]:
        """Return private command lifecycle audit records for one arena."""
        ...

    async def list_private_commands(
        self,
        arena_id: str,
    ) -> list[ArenaPrivateCommand]:
        """Return private command metadata rows for one arena."""
        ...

    async def get_private_command_tombstone(
        self,
        arena_id: str,
        private_command_id: str,
    ) -> ArenaPrivateCommandTombstone | None:
        """Return sanitized tombstone evidence for one private command."""
        ...

    async def list_private_command_tombstones(
        self,
        arena_id: str,
    ) -> list[ArenaPrivateCommandTombstone]:
        """Return sanitized tombstone evidence for one arena."""
        ...


def validate_event_replay_request(
    arena_id: str,
    *,
    after_sequence: int = 0,
    cursor: str | None = None,
    limit: int = 100,
    lease_id: str | None = None,
) -> ArenaEventReplayRequest:
    """Validate and normalize event replay cursor and limit arguments."""

    return ArenaEventReplayRequest(
        arena_id=arena_id,
        after_sequence=after_sequence,
        cursor=cursor,
        limit=limit,
        lease_id=lease_id,
    )


def encrypt_private_payload(
    *,
    arena_id: str,
    event_id: str,
    sequence: int,
    visibility: ArenaEventVisibility,
    recipients: list[str],
    payload: object,
    payload_ref: str,
    created_at: datetime,
    master_key: bytes | None = None,
) -> ArenaPrivatePayloadRecord:
    """Encrypt a private event payload with authenticated arena/event metadata."""

    aad_json = {
        "arena_id": arena_id,
        "event_id": event_id,
        "sequence": sequence,
        "visibility": visibility.value,
        "recipients": sorted(recipients),
    }
    aad = _canonical_json_bytes(aad_json)
    plaintext = _canonical_json_bytes(payload)
    key = _arena_private_payload_key(arena_id, master_key=master_key)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return ArenaPrivatePayloadRecord(
        payload_ref=payload_ref,
        arena_id=arena_id,
        event_id=event_id,
        ciphertext=base64.b64encode(ciphertext).decode("ascii"),
        nonce=base64.b64encode(nonce).decode("ascii"),
        aad_json=aad_json,
        key_ref=_arena_private_payload_key_ref(arena_id, master_key=master_key),
        created_at=created_at,
    )


def decrypt_private_payload(
    record: ArenaPrivatePayloadRecord,
    *,
    master_key: bytes | None = None,
) -> object:
    """Decrypt and JSON-decode one encrypted private payload record."""

    expected_key_ref = _arena_private_payload_key_ref(
        record.arena_id,
        master_key=master_key,
    )
    if record.key_ref != expected_key_ref:
        raise ValueError("private payload key reference is not available")
    key = _arena_private_payload_key(record.arena_id, master_key=master_key)
    aad = _canonical_json_bytes(record.aad_json)
    nonce = base64.b64decode(record.nonce.encode("ascii"))
    ciphertext = base64.b64decode(record.ciphertext.encode("ascii"))
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    return json.loads(plaintext.decode("utf-8"))


def decrypt_private_command_payload(
    record: ArenaPrivateCommandPayload,
    *,
    master_key: bytes | None = None,
) -> object:
    """Decrypt and JSON-decode one encrypted private command payload record."""

    expected_key_ref = _arena_private_command_payload_key_ref(
        record.arena_id,
        master_key=master_key,
    )
    if record.key_ref != expected_key_ref:
        raise ValueError("private command payload key reference is not available")
    key = _arena_private_command_payload_key(record.arena_id, master_key=master_key)
    aad = _canonical_json_bytes(record.aad_json)
    nonce = base64.b64decode(record.nonce.encode("ascii"))
    ciphertext = base64.b64decode(record.ciphertext.encode("ascii"))
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    return json.loads(plaintext.decode("utf-8"))


def private_command_body_digest_hmac(
    *,
    arena_id: str,
    body: object,
    master_key: bytes | None = None,
) -> str:
    """Return a keyed digest of a private command body over canonical JSON."""

    key = _arena_private_command_digest_key(arena_id, master_key=master_key)
    digest = hmac.new(key, _canonical_json_bytes(body), hashlib.sha256).hexdigest()
    key_ref = _arena_private_command_digest_key_ref(arena_id, master_key=master_key)
    return f"hmac-sha256:{key_ref}:{digest}"


def private_command_claim_token_hmac(
    *,
    arena_id: str,
    claim_token: str,
    master_key: bytes | None = None,
) -> str:
    """Return the keyed digest stored for an opaque private inbox claim token."""

    key = _arena_private_command_claim_token_key(arena_id, master_key=master_key)
    digest = hmac.new(key, claim_token.encode("utf-8"), hashlib.sha256).hexdigest()
    key_ref = _arena_private_command_claim_token_key_ref(
        arena_id,
        master_key=master_key,
    )
    return f"hmac-sha256:{key_ref}:{digest}"


def encrypt_private_command_payload(
    *,
    private_command: ArenaPrivateCommand,
    payload: object,
    payload_id: str,
    created_at: datetime,
    master_key: bytes | None = None,
) -> ArenaPrivateCommandPayload:
    """Encrypt a private command body with authenticated command metadata."""

    aad_json = {
        "arena_id": private_command.arena_id,
        "private_command_id": private_command.private_command_id,
        "command_id": private_command.command_id,
        "kind": private_command.kind,
        "recipient_selector_json": private_command.recipient_selector_json,
        "application_id": private_command.application_id,
        "body_digest_hmac": private_command.body_digest_hmac,
    }
    aad = _canonical_json_bytes(aad_json)
    plaintext = _canonical_json_bytes(payload)
    key = _arena_private_command_payload_key(
        private_command.arena_id,
        master_key=master_key,
    )
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return ArenaPrivateCommandPayload(
        arena_id=private_command.arena_id,
        private_payload_id=payload_id,
        private_command_id=private_command.private_command_id,
        ciphertext=base64.b64encode(ciphertext).decode("ascii"),
        nonce=base64.b64encode(nonce).decode("ascii"),
        key_ref=_arena_private_command_payload_key_ref(
            private_command.arena_id,
            master_key=master_key,
        ),
        aad_json=aad_json,
        created_at=created_at,
    )


def private_command_payload_key_ref(
    arena_id: str,
    *,
    master_key: bytes | None = None,
) -> str:
    """Return the non-secret key reference for private command payloads."""

    return _arena_private_command_payload_key_ref(arena_id, master_key=master_key)


def load_or_create_private_payload_master_key(path: str | Path) -> bytes:
    """Load a local 256-bit private-payload master key, creating it if absent."""

    key_path = Path(path)
    if key_path.exists():
        encoded = key_path.read_text(encoding="ascii").strip()
        return _decode_master_key(encoded)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    key_path.write_text(base64.b64encode(key).decode("ascii"), encoding="ascii")
    with suppress(OSError):
        key_path.chmod(0o600)
    return key


def _arena_private_payload_key(
    arena_id: str,
    *,
    master_key: bytes | None = None,
) -> bytes:
    key = master_key if master_key is not None else _default_private_payload_master_key()
    return hashlib.sha256(key + arena_id.encode("utf-8")).digest()


def _arena_private_payload_key_ref(
    arena_id: str,
    *,
    master_key: bytes | None = None,
) -> str:
    key = master_key if master_key is not None else _default_private_payload_master_key()
    digest = hashlib.sha256(key + arena_id.encode("utf-8")).hexdigest()[:16]
    return f"arena-private-key:{digest}:v1"


def _arena_private_command_payload_key(
    arena_id: str,
    *,
    master_key: bytes | None = None,
) -> bytes:
    key = master_key if master_key is not None else _default_private_payload_master_key()
    return hashlib.sha256(
        key + b":private-command-payload:" + arena_id.encode("utf-8")
    ).digest()


def _arena_private_command_payload_key_ref(
    arena_id: str,
    *,
    master_key: bytes | None = None,
) -> str:
    key = master_key if master_key is not None else _default_private_payload_master_key()
    digest = hashlib.sha256(
        key + b":private-command-payload:" + arena_id.encode("utf-8")
    ).hexdigest()[:16]
    return f"arena-private-command-key:{digest}:v1"


def _arena_private_command_digest_key(
    arena_id: str,
    *,
    master_key: bytes | None = None,
) -> bytes:
    key = master_key if master_key is not None else _default_private_payload_master_key()
    return hashlib.sha256(
        key + b":private-command-digest:" + arena_id.encode("utf-8")
    ).digest()


def _arena_private_command_digest_key_ref(
    arena_id: str,
    *,
    master_key: bytes | None = None,
) -> str:
    key = master_key if master_key is not None else _default_private_payload_master_key()
    digest = hashlib.sha256(
        key + b":private-command-digest:" + arena_id.encode("utf-8")
    ).hexdigest()[:16]
    return f"arena-private-command-digest:{digest}:v1"


def _arena_private_command_claim_token_key(
    arena_id: str,
    *,
    master_key: bytes | None = None,
) -> bytes:
    key = master_key if master_key is not None else _default_private_payload_master_key()
    return hashlib.sha256(
        key + b":private-command-claim-token:" + arena_id.encode("utf-8")
    ).digest()


def _arena_private_command_claim_token_key_ref(
    arena_id: str,
    *,
    master_key: bytes | None = None,
) -> str:
    key = master_key if master_key is not None else _default_private_payload_master_key()
    digest = hashlib.sha256(
        key + b":private-command-claim-token:" + arena_id.encode("utf-8")
    ).hexdigest()[:16]
    return f"arena-private-command-claim:{digest}:v1"


def private_payload_key_ref(arena_id: str, *, master_key: bytes | None = None) -> str:
    """Return the non-secret key reference used for one arena's private payloads."""

    return _arena_private_payload_key_ref(arena_id, master_key=master_key)


def _canonical_json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _default_private_payload_master_key() -> bytes:
    global _PRIVATE_PAYLOAD_MASTER_KEY
    if _PRIVATE_PAYLOAD_MASTER_KEY is None:
        encoded = os.environ.get("P3394_ARENA_PRIVATE_PAYLOAD_MASTER_KEY")
        _PRIVATE_PAYLOAD_MASTER_KEY = _decode_master_key(encoded) if encoded else os.urandom(32)
    return _PRIVATE_PAYLOAD_MASTER_KEY


def _decode_master_key(encoded: str) -> bytes:
    hex_key: bytes | None = None
    with suppress(ValueError):
        hex_key = bytes.fromhex(encoded)
    try:
        key = base64.b64decode(encoded.encode("ascii"), validate=True)
    except Exception:
        if hex_key is None:
            raise ValueError("private payload master key must be base64 or hex") from None
        key = hex_key
    if len(key) != 32 and hex_key is not None and len(hex_key) == 32:
        key = hex_key
    if len(key) != 32:
        raise ValueError("private payload master key must decode to 32 bytes")
    return key
