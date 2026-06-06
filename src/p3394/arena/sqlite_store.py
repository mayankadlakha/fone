"""SQLite-backed ``ArenaStore`` implementation."""

from __future__ import annotations

import asyncio
import json
import secrets
import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import TypeVar

from p3394.arena.errors import ArenaConflictError, ArenaPolicyError, ArenaStoreError
from p3394.arena.models import (
    ArenaApplicationState,
    ArenaCommandReceipt,
    ArenaDelivery,
    ArenaDeliveryStatus,
    ArenaEvent,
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
    ParticipantLeaseStatus,
)
from p3394.arena.redaction import redact_event_projection
from p3394.arena.store import (
    ARENA_PRIVATE_COMMAND_SCHEMA_VERSION,
    ARENA_SQLITE_SCHEMA_VERSION,
    PRIVATE_EVENT_BODY,
    ArenaWriteTransaction,
    decrypt_private_payload,
    encrypt_private_payload,
    load_or_create_private_payload_master_key,
    private_payload_key_ref,
    validate_event_replay_request,
)
from p3394.umf import ServicePrincipal

__all__ = ["SqliteArenaStore"]

T = TypeVar("T")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS arena_schema_version (
    singleton      INTEGER PRIMARY KEY CHECK (singleton = 1),
    version        INTEGER NOT NULL,
    updated_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS arenas (
    arena_id       TEXT PRIMARY KEY,
    status         TEXT NOT NULL,
    name           TEXT NOT NULL,
    record_json    TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS arenas_status_idx
    ON arenas(status);

CREATE TABLE IF NOT EXISTS arena_hosted_sessions (
    arena_id                TEXT NOT NULL,
    canonical_session_id    TEXT NOT NULL,
    status                  TEXT NOT NULL,
    record_json             TEXT NOT NULL,
    hosted_at               TEXT NOT NULL,
    updated_at              TEXT NOT NULL,
    PRIMARY KEY (arena_id, canonical_session_id)
);
CREATE INDEX IF NOT EXISTS arena_hosted_sessions_arena_idx
    ON arena_hosted_sessions(arena_id);

CREATE TABLE IF NOT EXISTS arena_participant_leases (
    arena_id       TEXT NOT NULL,
    lease_id       TEXT NOT NULL,
    status         TEXT NOT NULL,
    principal_json TEXT NOT NULL,
    record_json    TEXT NOT NULL,
    joined_at      TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (arena_id, lease_id)
);
CREATE INDEX IF NOT EXISTS arena_participant_leases_arena_idx
    ON arena_participant_leases(arena_id);

CREATE TABLE IF NOT EXISTS arena_join_requests (
    arena_id       TEXT NOT NULL,
    request_id     TEXT NOT NULL,
    status         TEXT NOT NULL,
    principal_json TEXT NOT NULL,
    record_json    TEXT NOT NULL,
    requested_at   TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (arena_id, request_id)
);
CREATE INDEX IF NOT EXISTS arena_join_requests_arena_status_idx
    ON arena_join_requests(arena_id, status);

CREATE TABLE IF NOT EXISTS arena_command_receipts (
    arena_id         TEXT NOT NULL,
    idempotency_key  TEXT NOT NULL,
    command_id       TEXT NOT NULL,
    command_scope    TEXT NOT NULL DEFAULT 'public',
    lease_id         TEXT,
    kind             TEXT,
    sender_json      TEXT,
    observed_sequence INTEGER,
    expected_state_version INTEGER,
    deadline_at      TEXT,
    status           TEXT NOT NULL,
    private_command_id TEXT,
    inbox_item_ids_json TEXT,
    application_id   TEXT,
    body_schema      TEXT,
    body_digest_hmac TEXT,
    sanitized_policy_json TEXT,
    result_json      TEXT,
    error_json       TEXT,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    record_json      TEXT NOT NULL,
    PRIMARY KEY (arena_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS arena_command_receipts_command_idx
    ON arena_command_receipts(arena_id, command_id);
CREATE INDEX IF NOT EXISTS arena_command_receipts_scope_idx
    ON arena_command_receipts(arena_id, command_scope, status);

CREATE TABLE IF NOT EXISTS arena_application_states (
    arena_id             TEXT NOT NULL,
    application_id       TEXT NOT NULL,
    application_version  TEXT NOT NULL,
    state_version        INTEGER NOT NULL,
    state_ref            TEXT,
    state_json           TEXT NOT NULL,
    state_blob           BLOB,
    state_summary_json   TEXT,
    updated_at           TEXT NOT NULL,
    record_json          TEXT NOT NULL,
    PRIMARY KEY (arena_id, application_id)
);

CREATE TABLE IF NOT EXISTS arena_event_sequences (
    arena_id       TEXT PRIMARY KEY,
    next_sequence  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS arena_events (
    arena_id                 TEXT NOT NULL,
    sequence                 INTEGER NOT NULL,
    event_id                 TEXT NOT NULL UNIQUE,
    visibility               TEXT NOT NULL,
    kind                     TEXT NOT NULL,
    sender_json              TEXT,
    recipients_json          TEXT NOT NULL,
    body_json                TEXT NOT NULL,
    private_payload_ref      TEXT,
    private_payload_key_ref  TEXT,
    idempotency_key          TEXT,
    correlation_id           TEXT,
    canonical_session_id     TEXT,
    created_at               TEXT NOT NULL,
    record_json              TEXT NOT NULL,
    PRIMARY KEY (arena_id, sequence)
);
CREATE INDEX IF NOT EXISTS arena_events_arena_visibility_idx
    ON arena_events(arena_id, visibility, sequence);
CREATE UNIQUE INDEX IF NOT EXISTS arena_events_idempotency_idx
    ON arena_events(arena_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS arena_deliveries (
    arena_id     TEXT NOT NULL,
    event_id     TEXT NOT NULL,
    lease_id     TEXT NOT NULL,
    status       TEXT NOT NULL,
    attempts     INTEGER NOT NULL,
    last_error   TEXT,
    updated_at   TEXT NOT NULL,
    record_json  TEXT NOT NULL,
    PRIMARY KEY (arena_id, event_id, lease_id)
);
CREATE INDEX IF NOT EXISTS arena_deliveries_arena_status_idx
    ON arena_deliveries(arena_id, status, updated_at);
CREATE INDEX IF NOT EXISTS arena_deliveries_lease_idx
    ON arena_deliveries(arena_id, lease_id, status);

CREATE TABLE IF NOT EXISTS arena_private_payloads (
    payload_ref  TEXT PRIMARY KEY,
    arena_id     TEXT NOT NULL,
    event_id     TEXT NOT NULL,
    ciphertext   TEXT NOT NULL,
    nonce        TEXT NOT NULL,
    aad_json     TEXT NOT NULL,
    key_ref      TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    record_json  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS arena_private_payloads_arena_event_idx
    ON arena_private_payloads(arena_id, event_id);

CREATE TABLE IF NOT EXISTS arena_private_payload_audit (
    audit_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    payload_ref  TEXT NOT NULL,
    arena_id     TEXT NOT NULL,
    event_id     TEXT,
    lease_id     TEXT,
    principal_json TEXT,
    decision     TEXT NOT NULL,
    reason       TEXT,
    policy_json  TEXT,
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS arena_private_commands (
    arena_id                 TEXT NOT NULL,
    private_command_id       TEXT NOT NULL,
    command_id               TEXT NOT NULL,
    receipt_id               TEXT NOT NULL,
    idempotency_key          TEXT NOT NULL,
    sender_lease_id          TEXT NOT NULL,
    sender_principal_json    TEXT NOT NULL,
    kind                     TEXT NOT NULL,
    body_schema              TEXT NOT NULL,
    body_digest_hmac         TEXT NOT NULL,
    private_payload_id       TEXT NOT NULL,
    private_payload_key_ref  TEXT NOT NULL,
    recipient_selector_json  TEXT NOT NULL,
    application_id           TEXT NOT NULL,
    observed_sequence        INTEGER,
    expected_state_version   INTEGER,
    deadline_at              TEXT,
    retention_policy_id      TEXT,
    purge_after              TEXT,
    purged_at                TEXT,
    tombstone_reason         TEXT,
    received_at              TEXT NOT NULL,
    status                   TEXT NOT NULL,
    correlation_id           TEXT,
    metadata_json            TEXT NOT NULL,
    record_json              TEXT NOT NULL,
    PRIMARY KEY (arena_id, private_command_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS arena_private_commands_idempotency_idx
    ON arena_private_commands(arena_id, idempotency_key);
CREATE INDEX IF NOT EXISTS arena_private_commands_app_status_idx
    ON arena_private_commands(arena_id, application_id, status);
CREATE INDEX IF NOT EXISTS arena_private_commands_status_idx
    ON arena_private_commands(arena_id, status);

CREATE TABLE IF NOT EXISTS arena_private_command_payloads (
    arena_id            TEXT NOT NULL,
    private_payload_id  TEXT NOT NULL,
    private_command_id  TEXT NOT NULL,
    ciphertext          TEXT NOT NULL,
    nonce               TEXT NOT NULL,
    key_ref             TEXT NOT NULL,
    aad_json            TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    purged_at           TEXT,
    tombstone_json      TEXT,
    record_json         TEXT NOT NULL,
    PRIMARY KEY (arena_id, private_payload_id)
);
CREATE INDEX IF NOT EXISTS arena_private_command_payloads_command_idx
    ON arena_private_command_payloads(arena_id, private_command_id);

CREATE TABLE IF NOT EXISTS arena_inbox_items (
    arena_id                 TEXT NOT NULL,
    inbox_item_id            TEXT NOT NULL,
    private_command_id       TEXT NOT NULL,
    recipient_selector_json  TEXT NOT NULL,
    application_id           TEXT NOT NULL,
    status                   TEXT NOT NULL,
    claim_token_hmac         TEXT,
    claimed_by_lease_id      TEXT,
    claimed_at               TEXT,
    completed_at             TEXT,
    fail_count               INTEGER NOT NULL DEFAULT 0,
    last_error_code          TEXT,
    last_error_sanitized     TEXT,
    updated_at               TEXT NOT NULL,
    record_json              TEXT NOT NULL,
    PRIMARY KEY (arena_id, inbox_item_id)
);
CREATE INDEX IF NOT EXISTS arena_inbox_items_app_status_idx
    ON arena_inbox_items(arena_id, application_id, status);
CREATE INDEX IF NOT EXISTS arena_inbox_items_status_idx
    ON arena_inbox_items(arena_id, status);
CREATE INDEX IF NOT EXISTS arena_inbox_items_command_idx
    ON arena_inbox_items(arena_id, private_command_id);

CREATE TABLE IF NOT EXISTS arena_private_command_tombstones (
    arena_id            TEXT NOT NULL,
    private_command_id  TEXT NOT NULL,
    private_payload_id  TEXT,
    receipt_id          TEXT,
    reason              TEXT NOT NULL,
    body_digest_hmac    TEXT,
    status              TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    purged_at           TEXT NOT NULL,
    metadata_json       TEXT NOT NULL,
    record_json         TEXT NOT NULL,
    PRIMARY KEY (arena_id, private_command_id)
);

CREATE TABLE IF NOT EXISTS arena_private_command_audit (
    audit_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    arena_id            TEXT NOT NULL,
    private_command_id  TEXT,
    inbox_item_id       TEXT,
    operation           TEXT NOT NULL,
    lease_id            TEXT,
    principal_json      TEXT,
    decision            TEXT NOT NULL,
    reason              TEXT,
    policy_json         TEXT NOT NULL,
    result_json         TEXT NOT NULL,
    created_at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS arena_private_command_audit_command_idx
    ON arena_private_command_audit(arena_id, private_command_id, audit_id);
CREATE INDEX IF NOT EXISTS arena_private_command_audit_inbox_idx
    ON arena_private_command_audit(arena_id, inbox_item_id, audit_id);
"""


class SqliteArenaStore:
    """SQLite-backed arena store using JSON round-trips for typed records."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        private_payload_master_key: bytes | None = None,
        private_payload_key_path: str | Path | None = None,
    ) -> None:
        self._db_path = Path(db_path)
        self._private_payload_master_key = private_payload_master_key or (
            load_or_create_private_payload_master_key(
                private_payload_key_path or self._default_private_payload_key_path()
            )
            if str(db_path) != ":memory:"
            else None
        )
        self._conn: sqlite3.Connection = sqlite3.connect(
            str(self._db_path),
            check_same_thread=False,
        )
        self._write_lock = asyncio.Lock()
        self._conn.executescript(_SCHEMA)
        _ensure_schema_compat(self._conn)
        self._conn.commit()

    async def _exec(self, fn: Callable[[], T]) -> T:
        return await asyncio.to_thread(fn)

    def write_transaction(self, arena_id: str) -> _SqliteArenaWriteContext:
        return _SqliteArenaWriteContext(self, arena_id)

    async def get_arena(self, arena_id: str) -> ArenaRecord | None:
        def _get() -> ArenaRecord | None:
            cursor = self._conn.execute(
                "SELECT record_json FROM arenas WHERE arena_id = ?",
                (arena_id,),
            )
            row = cursor.fetchone()
            if row is None:
                return None
            try:
                return ArenaRecord.model_validate_json(row[0])
            except Exception as exc:  # pragma: no cover - corrupt rows are not test fixtures
                raise ArenaStoreError(
                    f"Failed to deserialise ArenaRecord for id {arena_id!r}: {exc}"
                ) from exc

        async with self._write_lock:
            return await self._exec(_get)

    async def put_arena(self, arena: ArenaRecord) -> None:
        def _put() -> None:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO arenas
                    (arena_id, status, name, record_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    arena.arena_id,
                    arena.status.value,
                    arena.name,
                    arena.model_dump_json(exclude_none=True),
                    arena.created_at.isoformat(),
                    arena.updated_at.isoformat(),
                ),
            )
            self._conn.commit()

        async with self._write_lock:
            await self._exec(_put)

    async def list_arenas(self) -> list[ArenaRecord]:
        def _list() -> list[ArenaRecord]:
            cursor = self._conn.execute(
                "SELECT record_json FROM arenas ORDER BY created_at ASC, arena_id ASC"
            )
            return [ArenaRecord.model_validate_json(row[0]) for row in cursor.fetchall()]

        async with self._write_lock:
            return await self._exec(_list)

    async def inspect_arena(self, arena_id: str) -> ArenaInspection | None:
        arena = await self.get_arena(arena_id)
        if arena is None:
            return None
        return ArenaInspection(
            arena=arena,
            hosted_sessions=await self.list_hosted_sessions(arena_id),
            participants=await self.list_participant_leases(arena_id),
            join_requests=await self.list_join_requests(arena_id),
            deliveries=await self.list_deliveries(arena_id),
        )

    async def put_hosted_session(self, hosted_session: HostedSession) -> None:
        def _put() -> None:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO arena_hosted_sessions
                    (arena_id, canonical_session_id, status, record_json,
                     hosted_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    hosted_session.arena_id,
                    hosted_session.canonical_session_id,
                    hosted_session.status.value,
                    hosted_session.model_dump_json(exclude_none=True),
                    hosted_session.hosted_at.isoformat(),
                    hosted_session.updated_at.isoformat(),
                ),
            )
            self._conn.commit()

        async with self._write_lock:
            await self._exec(_put)

    async def delete_hosted_session(
        self,
        arena_id: str,
        canonical_session_id: str,
    ) -> None:
        def _delete() -> None:
            self._conn.execute(
                """
                DELETE FROM arena_hosted_sessions
                WHERE arena_id = ? AND canonical_session_id = ?
                """,
                (arena_id, canonical_session_id),
            )
            self._conn.commit()

        async with self._write_lock:
            await self._exec(_delete)

    async def get_hosted_session(
        self,
        arena_id: str,
        canonical_session_id: str,
    ) -> HostedSession | None:
        def _get() -> HostedSession | None:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_hosted_sessions
                WHERE arena_id = ? AND canonical_session_id = ?
                """,
                (arena_id, canonical_session_id),
            )
            row = cursor.fetchone()
            return None if row is None else HostedSession.model_validate_json(row[0])

        async with self._write_lock:
            return await self._exec(_get)

    async def list_hosted_sessions(self, arena_id: str) -> list[HostedSession]:
        def _list() -> list[HostedSession]:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_hosted_sessions
                WHERE arena_id = ?
                ORDER BY hosted_at ASC, canonical_session_id ASC
                """,
                (arena_id,),
            )
            return [HostedSession.model_validate_json(row[0]) for row in cursor.fetchall()]

        async with self._write_lock:
            return await self._exec(_list)

    async def put_participant_lease(self, lease: ParticipantLease) -> None:
        def _put() -> None:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO arena_participant_leases
                    (arena_id, lease_id, status, principal_json, record_json,
                     joined_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    lease.arena_id,
                    lease.lease_id,
                    lease.status.value,
                    lease.principal.model_dump_json(),
                    lease.model_dump_json(exclude_none=True),
                    lease.joined_at.isoformat(),
                    lease.updated_at.isoformat(),
                ),
            )
            self._conn.commit()

        async with self._write_lock:
            await self._exec(_put)

    async def get_participant_lease(
        self,
        arena_id: str,
        lease_id: str,
    ) -> ParticipantLease | None:
        def _get() -> ParticipantLease | None:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_participant_leases
                WHERE arena_id = ? AND lease_id = ?
                """,
                (arena_id, lease_id),
            )
            row = cursor.fetchone()
            return None if row is None else ParticipantLease.model_validate_json(row[0])

        async with self._write_lock:
            return await self._exec(_get)

    async def list_participant_leases(self, arena_id: str) -> list[ParticipantLease]:
        def _list() -> list[ParticipantLease]:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_participant_leases
                WHERE arena_id = ?
                ORDER BY joined_at ASC, lease_id ASC
                """,
                (arena_id,),
            )
            return [ParticipantLease.model_validate_json(row[0]) for row in cursor.fetchall()]

        async with self._write_lock:
            return await self._exec(_list)

    async def put_join_request(self, request: JoinRequest) -> None:
        def _put() -> None:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO arena_join_requests
                    (arena_id, request_id, status, principal_json, record_json,
                     requested_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request.arena_id,
                    request.request_id,
                    request.status.value,
                    request.principal.model_dump_json(),
                    request.model_dump_json(exclude_none=True),
                    request.requested_at.isoformat(),
                    request.updated_at.isoformat(),
                ),
            )
            self._conn.commit()

        async with self._write_lock:
            await self._exec(_put)

    async def get_join_request(
        self,
        arena_id: str,
        request_id: str,
    ) -> JoinRequest | None:
        def _get() -> JoinRequest | None:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_join_requests
                WHERE arena_id = ? AND request_id = ?
                """,
                (arena_id, request_id),
            )
            row = cursor.fetchone()
            return None if row is None else JoinRequest.model_validate_json(row[0])

        async with self._write_lock:
            return await self._exec(_get)

    async def list_join_requests(
        self,
        arena_id: str,
        *,
        status: JoinRequestStatus | None = None,
    ) -> list[JoinRequest]:
        def _list() -> list[JoinRequest]:
            if status is None:
                cursor = self._conn.execute(
                    """
                    SELECT record_json FROM arena_join_requests
                    WHERE arena_id = ?
                    ORDER BY requested_at ASC, request_id ASC
                    """,
                    (arena_id,),
                )
            else:
                cursor = self._conn.execute(
                    """
                    SELECT record_json FROM arena_join_requests
                    WHERE arena_id = ? AND status = ?
                    ORDER BY requested_at ASC, request_id ASC
                    """,
                    (arena_id, status.value),
                )
            return [JoinRequest.model_validate_json(row[0]) for row in cursor.fetchall()]

        async with self._write_lock:
            return await self._exec(_list)

    async def read_events(
        self,
        arena_id: str,
        *,
        after_sequence: int = 0,
        cursor: str | None = None,
        limit: int = 100,
        lease_id: str | None = None,
    ) -> list[ArenaEvent]:
        request = validate_event_replay_request(
            arena_id,
            after_sequence=after_sequence,
            cursor=cursor,
            limit=limit,
            lease_id=lease_id,
        )

        def _list() -> list[ArenaEvent]:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_events
                WHERE arena_id = ? AND sequence > ?
                ORDER BY sequence ASC
                """,
                (arena_id, request.normalized_after_sequence),
            )
            events = [ArenaEvent.model_validate_json(row[0]) for row in cursor.fetchall()]
            return [
                redact_event_projection(event)
                for event in events
                if _event_is_visible_to(event, request.lease_id)
            ][: request.limit]

        async with self._write_lock:
            return await self._exec(_list)

    async def get_event(
        self,
        arena_id: str,
        event_id: str,
        *,
        lease_id: str | None = None,
    ) -> ArenaEvent | None:
        def _get() -> ArenaEvent | None:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_events
                WHERE arena_id = ? AND event_id = ?
                """,
                (arena_id, event_id),
            )
            row = cursor.fetchone()
            if row is None:
                return None
            event = ArenaEvent.model_validate_json(row[0])
            if not _event_is_visible_to(event, lease_id):
                return None
            return redact_event_projection(event)

        async with self._write_lock:
            return await self._exec(_get)

    async def list_event_records(self, arena_id: str) -> list[ArenaEvent]:
        def _list() -> list[ArenaEvent]:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_events
                WHERE arena_id = ?
                ORDER BY sequence ASC
                """,
                (arena_id,),
            )
            return [ArenaEvent.model_validate_json(row[0]) for row in cursor.fetchall()]

        async with self._write_lock:
            return await self._exec(_list)

    async def read_private_payload(
        self,
        payload_ref: str,
        caller: ArenaPrivatePayloadCaller,
        *,
        reason: str | None = None,
    ) -> object:
        def _read() -> object:
            record_row = self._conn.execute(
                """
                SELECT record_json FROM arena_private_payloads
                WHERE payload_ref = ?
                """,
                (payload_ref,),
            ).fetchone()
            if record_row is None:
                raise ArenaPolicyError("private payload is not available")
            record = ArenaPrivatePayloadRecord.model_validate_json(record_row[0])
            event_row = self._conn.execute(
                """
                SELECT record_json FROM arena_events
                WHERE arena_id = ? AND event_id = ?
                """,
                (record.arena_id, record.event_id),
            ).fetchone()
            event = None if event_row is None else ArenaEvent.model_validate_json(event_row[0])
            allowed, policy = _private_payload_read_policy_sync(
                self,
                record,
                event,
                caller,
                reason=reason,
            )
            _append_private_payload_audit_sync(
                self,
                record,
                caller,
                decision="allowed" if allowed else "denied",
                reason=reason,
                policy=policy,
            )
            self._conn.commit()
            if not allowed:
                raise ArenaPolicyError("private payload read denied")
            try:
                return decrypt_private_payload(
                    record,
                    master_key=self._private_payload_master_key,
                )
            except Exception as exc:
                raise ArenaStoreError("private payload could not be decrypted") from exc

        async with self._write_lock:
            return await self._exec(_read)

    async def get_delivery(
        self,
        arena_id: str,
        event_id: str,
        lease_id: str,
    ) -> ArenaDelivery | None:
        def _get() -> ArenaDelivery | None:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_deliveries
                WHERE arena_id = ? AND event_id = ? AND lease_id = ?
                """,
                (arena_id, event_id, lease_id),
            )
            row = cursor.fetchone()
            return None if row is None else ArenaDelivery.model_validate_json(row[0])

        async with self._write_lock:
            return await self._exec(_get)

    async def put_delivery(self, delivery: ArenaDelivery) -> None:
        def _put() -> None:
            _put_delivery_sync(self._conn, delivery, replace=True)
            self._conn.commit()

        async with self._write_lock:
            await self._exec(_put)

    async def list_deliveries(
        self,
        arena_id: str,
        *,
        event_id: str | None = None,
        lease_id: str | None = None,
        status: ArenaDeliveryStatus | None = None,
    ) -> list[ArenaDelivery]:
        def _list() -> list[ArenaDelivery]:
            clauses = ["d.arena_id = ?"]
            params: list[object] = [arena_id]
            if event_id is not None:
                clauses.append("d.event_id = ?")
                params.append(event_id)
            if lease_id is not None:
                clauses.append("d.lease_id = ?")
                params.append(lease_id)
            if status is not None:
                clauses.append("d.status = ?")
                params.append(status.value)
            cursor = self._conn.execute(
                f"""
                SELECT d.record_json
                FROM arena_deliveries d
                LEFT JOIN arena_events e
                    ON e.arena_id = d.arena_id AND e.event_id = d.event_id
                WHERE {" AND ".join(clauses)}
                ORDER BY COALESCE(e.sequence, 0) ASC, d.lease_id ASC, d.event_id ASC
                """,
                tuple(params),
            )
            return [ArenaDelivery.model_validate_json(row[0]) for row in cursor.fetchall()]

        async with self._write_lock:
            return await self._exec(_list)

    async def list_private_payload_audit(
        self,
        arena_id: str,
    ) -> list[ArenaPrivatePayloadAuditRecord]:
        def _list() -> list[ArenaPrivatePayloadAuditRecord]:
            cursor = self._conn.execute(
                """
                SELECT audit_id, payload_ref, arena_id, event_id, lease_id,
                       principal_json, decision, reason, policy_json, created_at
                FROM arena_private_payload_audit
                WHERE arena_id = ?
                ORDER BY audit_id ASC
                """,
                (arena_id,),
            )
            records: list[ArenaPrivatePayloadAuditRecord] = []
            for row in cursor.fetchall():
                principal_json = row[5]
                if principal_json is None:
                    continue
                records.append(
                    ArenaPrivatePayloadAuditRecord(
                        audit_id=int(row[0]),
                        payload_ref=row[1],
                        arena_id=row[2],
                        event_id=row[3],
                        lease_id=row[4],
                        principal=ServicePrincipal.model_validate(json.loads(principal_json)),
                        decision=row[6],
                        reason=row[7],
                        policy=json.loads(row[8]) if row[8] is not None else {},
                        created_at=datetime.fromisoformat(row[9]),
                    )
                )
            return records

        async with self._write_lock:
            return await self._exec(_list)

    async def get_command_receipt(
        self,
        arena_id: str,
        idempotency_key: str,
    ) -> ArenaCommandReceipt | None:
        def _get() -> ArenaCommandReceipt | None:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_command_receipts
                WHERE arena_id = ? AND idempotency_key = ?
                """,
                (arena_id, idempotency_key),
            )
            row = cursor.fetchone()
            return None if row is None else ArenaCommandReceipt.model_validate_json(row[0])

        async with self._write_lock:
            return await self._exec(_get)

    async def list_command_receipts(
        self,
        arena_id: str,
    ) -> list[ArenaCommandReceipt]:
        def _list() -> list[ArenaCommandReceipt]:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_command_receipts
                WHERE arena_id = ?
                ORDER BY created_at ASC, command_id ASC
                """,
                (arena_id,),
            )
            return [ArenaCommandReceipt.model_validate_json(row[0]) for row in cursor.fetchall()]

        async with self._write_lock:
            return await self._exec(_list)

    async def get_application_state(
        self,
        arena_id: str,
        application_id: str,
    ) -> ArenaApplicationState | None:
        def _get() -> ArenaApplicationState | None:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_application_states
                WHERE arena_id = ? AND application_id = ?
                """,
                (arena_id, application_id),
            )
            row = cursor.fetchone()
            return None if row is None else ArenaApplicationState.model_validate_json(row[0])

        async with self._write_lock:
            return await self._exec(_get)

    async def list_application_states(
        self,
        arena_id: str,
    ) -> list[ArenaApplicationState]:
        def _list() -> list[ArenaApplicationState]:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_application_states
                WHERE arena_id = ?
                ORDER BY application_id ASC
                """,
                (arena_id,),
            )
            return [ArenaApplicationState.model_validate_json(row[0]) for row in cursor.fetchall()]

        async with self._write_lock:
            return await self._exec(_list)

    async def private_command_schema_version(self) -> int:
        def _version() -> int:
            return _current_schema_version(self._conn)

        async with self._write_lock:
            return await self._exec(_version)

    async def get_private_command(
        self,
        arena_id: str,
        private_command_id: str,
    ) -> ArenaPrivateCommand | None:
        def _get() -> ArenaPrivateCommand | None:
            row = self._conn.execute(
                """
                SELECT record_json FROM arena_private_commands
                WHERE arena_id = ? AND private_command_id = ?
                """,
                (arena_id, private_command_id),
            ).fetchone()
            return None if row is None else ArenaPrivateCommand.model_validate_json(row[0])

        async with self._write_lock:
            return await self._exec(_get)

    async def get_private_command_payload(
        self,
        arena_id: str,
        private_payload_id: str,
    ) -> ArenaPrivateCommandPayload | None:
        def _get() -> ArenaPrivateCommandPayload | None:
            row = self._conn.execute(
                """
                SELECT record_json FROM arena_private_command_payloads
                WHERE arena_id = ? AND private_payload_id = ?
                """,
                (arena_id, private_payload_id),
            ).fetchone()
            return None if row is None else ArenaPrivateCommandPayload.model_validate_json(row[0])

        async with self._write_lock:
            return await self._exec(_get)

    async def list_inbox_items(
        self,
        arena_id: str,
        *,
        application_id: str | None = None,
        status: ArenaInboxStatus | None = None,
    ) -> list[ArenaInboxItem]:
        def _list() -> list[ArenaInboxItem]:
            clauses = ["arena_id = ?"]
            params: list[object] = [arena_id]
            if application_id is not None:
                clauses.append("application_id = ?")
                params.append(application_id)
            if status is not None:
                clauses.append("status = ?")
                params.append(status.value)
            cursor = self._conn.execute(
                f"""
                SELECT record_json FROM arena_inbox_items
                WHERE {" AND ".join(clauses)}
                ORDER BY updated_at ASC, inbox_item_id ASC
                """,
                tuple(params),
            )
            return [ArenaInboxItem.model_validate_json(row[0]) for row in cursor.fetchall()]

        async with self._write_lock:
            return await self._exec(_list)

    async def list_private_command_audit(
        self,
        arena_id: str,
    ) -> list[ArenaPrivateCommandAuditRecord]:
        def _list() -> list[ArenaPrivateCommandAuditRecord]:
            cursor = self._conn.execute(
                """
                SELECT audit_id, arena_id, private_command_id, inbox_item_id,
                       operation, lease_id, principal_json, decision, reason,
                       policy_json, result_json, created_at
                FROM arena_private_command_audit
                WHERE arena_id = ?
                ORDER BY audit_id ASC
                """,
                (arena_id,),
            )
            records: list[ArenaPrivateCommandAuditRecord] = []
            for row in cursor.fetchall():
                records.append(
                    ArenaPrivateCommandAuditRecord(
                        audit_id=int(row[0]),
                        arena_id=row[1],
                        private_command_id=row[2],
                        inbox_item_id=row[3],
                        operation=row[4],
                        lease_id=row[5],
                        principal=(
                            ServicePrincipal.model_validate(json.loads(row[6]))
                            if row[6] is not None
                            else None
                        ),
                        decision=row[7],
                        reason=row[8],
                        policy_json=json.loads(row[9]),
                        result_json=json.loads(row[10]),
                        created_at=datetime.fromisoformat(row[11]),
                    )
                )
            return records

        async with self._write_lock:
            return await self._exec(_list)

    async def list_private_commands(
        self,
        arena_id: str,
    ) -> list[ArenaPrivateCommand]:
        def _list() -> list[ArenaPrivateCommand]:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_private_commands
                WHERE arena_id = ?
                ORDER BY received_at ASC, private_command_id ASC
                """,
                (arena_id,),
            )
            return [ArenaPrivateCommand.model_validate_json(row[0]) for row in cursor.fetchall()]

        async with self._write_lock:
            return await self._exec(_list)

    async def get_private_command_tombstone(
        self,
        arena_id: str,
        private_command_id: str,
    ) -> ArenaPrivateCommandTombstone | None:
        def _get() -> ArenaPrivateCommandTombstone | None:
            row = self._conn.execute(
                """
                SELECT record_json FROM arena_private_command_tombstones
                WHERE arena_id = ? AND private_command_id = ?
                """,
                (arena_id, private_command_id),
            ).fetchone()
            return None if row is None else ArenaPrivateCommandTombstone.model_validate_json(row[0])

        async with self._write_lock:
            return await self._exec(_get)

    async def list_private_command_tombstones(
        self,
        arena_id: str,
    ) -> list[ArenaPrivateCommandTombstone]:
        def _list() -> list[ArenaPrivateCommandTombstone]:
            cursor = self._conn.execute(
                """
                SELECT record_json FROM arena_private_command_tombstones
                WHERE arena_id = ?
                ORDER BY purged_at ASC, private_command_id ASC
                """,
                (arena_id,),
            )
            return [
                ArenaPrivateCommandTombstone.model_validate_json(row[0])
                for row in cursor.fetchall()
            ]

        async with self._write_lock:
            return await self._exec(_list)

    def close(self) -> None:  # pragma: no cover - process shutdown helper
        self._conn.close()

    def _default_private_payload_key_path(self) -> Path:
        return self._db_path.with_name(f"{self._db_path.name}.private-payload-key")


class _SqliteArenaWriteContext:
    def __init__(self, store: SqliteArenaStore, arena_id: str) -> None:
        self._store = store
        self._arena_id = arena_id
        self._entered = False

    async def __aenter__(self) -> ArenaWriteTransaction:
        await self._store._write_lock.acquire()
        try:
            await self._store._exec(lambda: self._store._conn.execute("BEGIN IMMEDIATE"))
        except BaseException:
            self._store._write_lock.release()
            raise
        self._entered = True
        return _SqliteArenaWriteTransaction(self._store)

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        del exc, traceback
        try:
            if self._entered:
                if exc_type is None:
                    await self._store._exec(self._store._conn.commit)
                else:
                    await self._store._exec(self._store._conn.rollback)
        finally:
            if self._entered:
                self._entered = False
                self._store._write_lock.release()


class _SqliteArenaWriteTransaction:
    def __init__(self, store: SqliteArenaStore) -> None:
        self._store = store

    async def get_arena(self, arena_id: str) -> ArenaRecord | None:
        def _get() -> ArenaRecord | None:
            cursor = self._store._conn.execute(
                "SELECT record_json FROM arenas WHERE arena_id = ?",
                (arena_id,),
            )
            row = cursor.fetchone()
            return None if row is None else ArenaRecord.model_validate_json(row[0])

        return await self._store._exec(_get)

    async def list_active_participant_leases(self, arena_id: str) -> list[ParticipantLease]:
        def _list() -> list[ParticipantLease]:
            cursor = self._store._conn.execute(
                """
                SELECT record_json FROM arena_participant_leases
                WHERE arena_id = ? AND status = ?
                ORDER BY joined_at ASC, lease_id ASC
                """,
                (arena_id, ParticipantLeaseStatus.ACTIVE.value),
            )
            return [ParticipantLease.model_validate_json(row[0]) for row in cursor.fetchall()]

        return await self._store._exec(_list)

    async def put_participant_lease(self, lease: ParticipantLease) -> None:
        def _put() -> None:
            self._store._conn.execute(
                """
                INSERT OR REPLACE INTO arena_participant_leases
                    (arena_id, lease_id, status, principal_json, record_json,
                     joined_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    lease.arena_id,
                    lease.lease_id,
                    lease.status.value,
                    lease.principal.model_dump_json(),
                    lease.model_dump_json(exclude_none=True),
                    lease.joined_at.isoformat(),
                    lease.updated_at.isoformat(),
                ),
            )

        await self._store._exec(_put)

    async def get_join_request(
        self,
        arena_id: str,
        request_id: str,
    ) -> JoinRequest | None:
        def _get() -> JoinRequest | None:
            cursor = self._store._conn.execute(
                """
                SELECT record_json FROM arena_join_requests
                WHERE arena_id = ? AND request_id = ?
                """,
                (arena_id, request_id),
            )
            row = cursor.fetchone()
            return None if row is None else JoinRequest.model_validate_json(row[0])

        return await self._store._exec(_get)

    async def put_join_request(self, request: JoinRequest) -> None:
        def _put() -> None:
            self._store._conn.execute(
                """
                INSERT OR REPLACE INTO arena_join_requests
                    (arena_id, request_id, status, principal_json, record_json,
                     requested_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request.arena_id,
                    request.request_id,
                    request.status.value,
                    request.principal.model_dump_json(),
                    request.model_dump_json(exclude_none=True),
                    request.requested_at.isoformat(),
                    request.updated_at.isoformat(),
                ),
            )

        await self._store._exec(_put)

    async def reserve_idempotency_key(
        self,
        receipt: ArenaCommandReceipt,
    ) -> ArenaCommandReceipt | None:
        def _reserve() -> ArenaCommandReceipt | None:
            cursor = self._store._conn.execute(
                """
                SELECT record_json FROM arena_command_receipts
                WHERE arena_id = ? AND idempotency_key = ?
                """,
                (receipt.arena_id, receipt.idempotency_key),
            )
            row = cursor.fetchone()
            if row is not None:
                return ArenaCommandReceipt.model_validate_json(row[0])

            self._store._conn.execute(
                """
                INSERT INTO arena_command_receipts
                    (arena_id, idempotency_key, command_id, command_scope, lease_id, kind,
                     sender_json, observed_sequence, expected_state_version,
                     deadline_at, status, private_command_id, inbox_item_ids_json,
                     application_id, body_schema, body_digest_hmac,
                     sanitized_policy_json, result_json, error_json, created_at,
                     updated_at, record_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt.arena_id,
                    receipt.idempotency_key,
                    receipt.command_id,
                    receipt.command_scope.value,
                    receipt.lease_id,
                    receipt.kind,
                    receipt.sender.model_dump_json() if receipt.sender is not None else None,
                    receipt.observed_sequence,
                    receipt.expected_state_version,
                    receipt.deadline_at.isoformat() if receipt.deadline_at is not None else None,
                    receipt.status.value,
                    receipt.private_command_id,
                    json.dumps(receipt.inbox_item_ids, sort_keys=True),
                    receipt.application_id,
                    receipt.body_schema,
                    receipt.body_digest_hmac,
                    _json_or_none(receipt.sanitized_policy_json),
                    _json_or_none(receipt.result_json),
                    _json_or_none(receipt.error_json),
                    receipt.created_at.isoformat(),
                    receipt.updated_at.isoformat(),
                    receipt.model_dump_json(exclude_none=True),
                ),
            )
            return None

        return await self._store._exec(_reserve)

    async def get_command_receipt(
        self,
        arena_id: str,
        idempotency_key: str,
    ) -> ArenaCommandReceipt | None:
        def _get() -> ArenaCommandReceipt | None:
            cursor = self._store._conn.execute(
                """
                SELECT record_json FROM arena_command_receipts
                WHERE arena_id = ? AND idempotency_key = ?
                """,
                (arena_id, idempotency_key),
            )
            row = cursor.fetchone()
            return None if row is None else ArenaCommandReceipt.model_validate_json(row[0])

        return await self._store._exec(_get)

    async def put_command_receipt(self, receipt: ArenaCommandReceipt) -> None:
        def _put() -> None:
            _put_command_receipt_sync(self._store._conn, receipt, replace=True)

        await self._store._exec(_put)

    async def latest_event_sequence(self, arena_id: str) -> int:
        def _latest() -> int:
            cursor = self._store._conn.execute(
                """
                SELECT COALESCE(MAX(sequence), 0) FROM arena_events
                WHERE arena_id = ?
                """,
                (arena_id,),
            )
            return int(cursor.fetchone()[0])

        return await self._store._exec(_latest)

    async def next_event_sequence(self, arena_id: str) -> int:
        def _next() -> int:
            cursor = self._store._conn.execute(
                """
                SELECT next_sequence FROM arena_event_sequences
                WHERE arena_id = ?
                """,
                (arena_id,),
            )
            row = cursor.fetchone()
            if row is None:
                max_cursor = self._store._conn.execute(
                    """
                    SELECT COALESCE(MAX(sequence), 0) FROM arena_events
                    WHERE arena_id = ?
                    """,
                    (arena_id,),
                )
                sequence = int(max_cursor.fetchone()[0]) + 1
                self._store._conn.execute(
                    """
                    INSERT INTO arena_event_sequences (arena_id, next_sequence)
                    VALUES (?, ?)
                    """,
                    (arena_id, sequence + 1),
                )
                return sequence
            sequence = int(row[0])
            self._store._conn.execute(
                """
                UPDATE arena_event_sequences
                SET next_sequence = ?
                WHERE arena_id = ?
                """,
                (sequence + 1, arena_id),
            )
            return sequence

        return await self._store._exec(_next)

    async def append_event(
        self,
        event: ArenaEvent,
        *,
        private_payload: object | None = None,
    ) -> ArenaEvent:
        def _append() -> ArenaEvent:
            if event.idempotency_key is not None:
                cursor = self._store._conn.execute(
                    """
                    SELECT record_json FROM arena_events
                    WHERE arena_id = ? AND idempotency_key = ?
                    """,
                    (event.arena_id, event.idempotency_key),
                )
                row = cursor.fetchone()
                if row is not None:
                    return ArenaEvent.model_validate_json(row[0])

            cursor = self._store._conn.execute(
                """
                SELECT 1 FROM arena_events
                WHERE event_id = ?
                """,
                (event.event_id,),
            )
            if cursor.fetchone() is not None:
                raise ArenaConflictError(f"duplicate arena event id: {event.event_id}")

            stored_event = _event_for_storage(
                event,
                private_payload,
                master_key=self._store._private_payload_master_key,
            )
            private_record: ArenaPrivatePayloadRecord | None = None
            if stored_event.visibility is ArenaEventVisibility.PRIVATE:
                assert private_payload is not None
                assert stored_event.private_payload_ref is not None
                private_record = encrypt_private_payload(
                    arena_id=stored_event.arena_id,
                    event_id=stored_event.event_id,
                    sequence=stored_event.sequence,
                    visibility=stored_event.visibility,
                    recipients=stored_event.recipients,
                    payload=private_payload,
                    payload_ref=stored_event.private_payload_ref,
                    created_at=stored_event.created_at,
                    master_key=self._store._private_payload_master_key,
                )

            try:
                self._store._conn.execute(
                    """
                    INSERT INTO arena_events
                        (arena_id, sequence, event_id, visibility, kind, sender_json,
                         recipients_json, body_json, private_payload_ref,
                         private_payload_key_ref, idempotency_key, correlation_id,
                         canonical_session_id, created_at, record_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        stored_event.arena_id,
                        stored_event.sequence,
                        stored_event.event_id,
                        stored_event.visibility.value,
                        stored_event.kind,
                        _json_or_none(stored_event.sender),
                        json.dumps(stored_event.recipients, sort_keys=True),
                        json.dumps(stored_event.body, sort_keys=True, default=str),
                        stored_event.private_payload_ref,
                        stored_event.private_payload_key_ref,
                        stored_event.idempotency_key,
                        stored_event.correlation_id,
                        stored_event.canonical_session_id,
                        stored_event.created_at.isoformat(),
                        stored_event.model_dump_json(exclude_none=True),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ArenaConflictError(
                    f"duplicate arena event sequence: "
                    f"{stored_event.arena_id}/{stored_event.sequence}"
                ) from exc

            if private_record is not None:
                self._store._conn.execute(
                    """
                    INSERT INTO arena_private_payloads
                        (payload_ref, arena_id, event_id, ciphertext, nonce,
                         aad_json, key_ref, created_at, record_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        private_record.payload_ref,
                        private_record.arena_id,
                        private_record.event_id,
                        private_record.ciphertext,
                        private_record.nonce,
                        json.dumps(private_record.aad_json, sort_keys=True),
                        private_record.key_ref,
                        private_record.created_at.isoformat(),
                        private_record.model_dump_json(exclude_none=True),
                    ),
                )

            return stored_event

        return await self._store._exec(_append)

    async def get_event_by_idempotency_key(
        self,
        arena_id: str,
        idempotency_key: str,
    ) -> ArenaEvent | None:
        def _get() -> ArenaEvent | None:
            cursor = self._store._conn.execute(
                """
                SELECT record_json FROM arena_events
                WHERE arena_id = ? AND idempotency_key = ?
                """,
                (arena_id, idempotency_key),
            )
            row = cursor.fetchone()
            return None if row is None else ArenaEvent.model_validate_json(row[0])

        return await self._store._exec(_get)

    async def enqueue_delivery(self, delivery: ArenaDelivery) -> ArenaDelivery:
        def _enqueue() -> ArenaDelivery:
            cursor = self._store._conn.execute(
                """
                SELECT record_json FROM arena_deliveries
                WHERE arena_id = ? AND event_id = ? AND lease_id = ?
                """,
                (delivery.arena_id, delivery.event_id, delivery.lease_id),
            )
            row = cursor.fetchone()
            if row is not None:
                return ArenaDelivery.model_validate_json(row[0])
            _put_delivery_sync(self._store._conn, delivery, replace=False)
            return delivery

        return await self._store._exec(_enqueue)

    async def get_application_state(
        self,
        arena_id: str,
        application_id: str,
    ) -> ArenaApplicationState | None:
        def _get() -> ArenaApplicationState | None:
            cursor = self._store._conn.execute(
                """
                SELECT record_json FROM arena_application_states
                WHERE arena_id = ? AND application_id = ?
                """,
                (arena_id, application_id),
            )
            row = cursor.fetchone()
            return None if row is None else ArenaApplicationState.model_validate_json(row[0])

        return await self._store._exec(_get)

    async def list_application_states(
        self,
        arena_id: str,
    ) -> list[ArenaApplicationState]:
        def _list() -> list[ArenaApplicationState]:
            cursor = self._store._conn.execute(
                """
                SELECT record_json FROM arena_application_states
                WHERE arena_id = ?
                ORDER BY application_id ASC
                """,
                (arena_id,),
            )
            return [ArenaApplicationState.model_validate_json(row[0]) for row in cursor.fetchall()]

        return await self._store._exec(_list)

    async def put_application_state(
        self,
        state: ArenaApplicationState,
        *,
        expected_version: int | None,
    ) -> None:
        def _put() -> None:
            cursor = self._store._conn.execute(
                """
                SELECT state_version FROM arena_application_states
                WHERE arena_id = ? AND application_id = ?
                """,
                (state.arena_id, state.application_id),
            )
            row = cursor.fetchone()
            if row is None:
                if expected_version is not None:
                    raise ArenaConflictError(
                        f"application state does not exist: {state.arena_id}/{state.application_id}"
                    )
            elif expected_version != int(row[0]):
                raise ArenaConflictError(
                    "stale application state version: "
                    f"expected {expected_version}, found {int(row[0])}"
                )

            self._store._conn.execute(
                """
                INSERT OR REPLACE INTO arena_application_states
                    (arena_id, application_id, application_version, state_version,
                     state_ref, state_json, state_blob, state_summary_json,
                     updated_at, record_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    state.arena_id,
                    state.application_id,
                    state.application_version,
                    state.state_version,
                    state.state_ref,
                    json.dumps(state.state_json, sort_keys=True),
                    state.state_blob,
                    _json_or_none(state.state_summary_json),
                    state.updated_at.isoformat(),
                    state.model_dump_json(exclude_none=True),
                ),
            )

        await self._store._exec(_put)

    async def put_private_command_submission(
        self,
        *,
        receipt: ArenaCommandReceipt,
        private_command: ArenaPrivateCommand,
        private_payload: ArenaPrivateCommandPayload,
        inbox_items: list[ArenaInboxItem],
        audit_record: ArenaPrivateCommandAuditRecord | None = None,
    ) -> None:
        def _put() -> None:
            duplicate = _reserve_receipt_sync(self._store._conn, receipt)
            if duplicate is not None:
                return
            try:
                _put_private_command_sync(self._store._conn, private_command)
                _put_private_command_payload_sync(self._store._conn, private_payload)
                for item in inbox_items:
                    _put_inbox_item_sync(self._store._conn, item)
                if audit_record is not None:
                    _put_private_command_audit_sync(self._store._conn, audit_record)
            except sqlite3.IntegrityError as exc:
                raise ArenaConflictError("private command submission conflict") from exc

        await self._store._exec(_put)

    async def get_private_command(
        self,
        arena_id: str,
        private_command_id: str,
    ) -> ArenaPrivateCommand | None:
        def _get() -> ArenaPrivateCommand | None:
            row = self._store._conn.execute(
                """
                SELECT record_json FROM arena_private_commands
                WHERE arena_id = ? AND private_command_id = ?
                """,
                (arena_id, private_command_id),
            ).fetchone()
            return None if row is None else ArenaPrivateCommand.model_validate_json(row[0])

        return await self._store._exec(_get)

    async def put_private_command(self, private_command: ArenaPrivateCommand) -> None:
        def _put() -> None:
            self._store._conn.execute(
                """
                DELETE FROM arena_private_commands
                WHERE arena_id = ? AND private_command_id = ?
                """,
                (private_command.arena_id, private_command.private_command_id),
            )
            _put_private_command_sync(self._store._conn, private_command)

        await self._store._exec(_put)

    async def get_private_command_payload(
        self,
        arena_id: str,
        private_payload_id: str,
    ) -> ArenaPrivateCommandPayload | None:
        def _get() -> ArenaPrivateCommandPayload | None:
            row = self._store._conn.execute(
                """
                SELECT record_json FROM arena_private_command_payloads
                WHERE arena_id = ? AND private_payload_id = ?
                """,
                (arena_id, private_payload_id),
            ).fetchone()
            return None if row is None else ArenaPrivateCommandPayload.model_validate_json(row[0])

        return await self._store._exec(_get)

    async def put_private_command_payload(
        self,
        private_payload: ArenaPrivateCommandPayload,
    ) -> None:
        def _put() -> None:
            self._store._conn.execute(
                """
                DELETE FROM arena_private_command_payloads
                WHERE arena_id = ? AND private_payload_id = ?
                """,
                (private_payload.arena_id, private_payload.private_payload_id),
            )
            _put_private_command_payload_sync(self._store._conn, private_payload)

        await self._store._exec(_put)

    async def put_private_command_tombstone(
        self,
        tombstone: ArenaPrivateCommandTombstone,
    ) -> None:
        def _put() -> None:
            self._store._conn.execute(
                """
                DELETE FROM arena_private_command_tombstones
                WHERE arena_id = ? AND private_command_id = ?
                """,
                (tombstone.arena_id, tombstone.private_command_id),
            )
            _put_private_command_tombstone_sync(self._store._conn, tombstone)

        await self._store._exec(_put)

    async def get_private_command_tombstone(
        self,
        arena_id: str,
        private_command_id: str,
    ) -> ArenaPrivateCommandTombstone | None:
        def _get() -> ArenaPrivateCommandTombstone | None:
            row = self._store._conn.execute(
                """
                SELECT record_json FROM arena_private_command_tombstones
                WHERE arena_id = ? AND private_command_id = ?
                """,
                (arena_id, private_command_id),
            ).fetchone()
            return None if row is None else ArenaPrivateCommandTombstone.model_validate_json(row[0])

        return await self._store._exec(_get)

    async def get_inbox_item(
        self,
        arena_id: str,
        inbox_item_id: str,
    ) -> ArenaInboxItem | None:
        def _get() -> ArenaInboxItem | None:
            row = self._store._conn.execute(
                """
                SELECT record_json FROM arena_inbox_items
                WHERE arena_id = ? AND inbox_item_id = ?
                """,
                (arena_id, inbox_item_id),
            ).fetchone()
            return None if row is None else ArenaInboxItem.model_validate_json(row[0])

        return await self._store._exec(_get)

    async def put_inbox_item(self, inbox_item: ArenaInboxItem) -> None:
        def _put() -> None:
            self._store._conn.execute(
                """
                DELETE FROM arena_inbox_items
                WHERE arena_id = ? AND inbox_item_id = ?
                """,
                (inbox_item.arena_id, inbox_item.inbox_item_id),
            )
            _put_inbox_item_sync(self._store._conn, inbox_item)

        await self._store._exec(_put)

    async def append_private_command_audit(
        self,
        audit_record: ArenaPrivateCommandAuditRecord,
    ) -> None:
        def _append() -> None:
            _put_private_command_audit_sync(self._store._conn, audit_record)

        await self._store._exec(_append)


def _json_or_none(value: object | None) -> str | None:
    if value is None:
        return None
    return json.dumps(value, sort_keys=True, default=str)


def _reserve_receipt_sync(
    conn: sqlite3.Connection,
    receipt: ArenaCommandReceipt,
) -> ArenaCommandReceipt | None:
    cursor = conn.execute(
        """
        SELECT record_json FROM arena_command_receipts
        WHERE arena_id = ? AND idempotency_key = ?
        """,
        (receipt.arena_id, receipt.idempotency_key),
    )
    row = cursor.fetchone()
    if row is not None:
        return ArenaCommandReceipt.model_validate_json(row[0])

    conn.execute(
        """
        INSERT INTO arena_command_receipts
            (arena_id, idempotency_key, command_id, command_scope, lease_id, kind,
             sender_json, observed_sequence, expected_state_version,
             deadline_at, status, private_command_id, inbox_item_ids_json,
             application_id, body_schema, body_digest_hmac,
             sanitized_policy_json, result_json, error_json, created_at,
             updated_at, record_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            receipt.arena_id,
            receipt.idempotency_key,
            receipt.command_id,
            receipt.command_scope.value,
            receipt.lease_id,
            receipt.kind,
            receipt.sender.model_dump_json() if receipt.sender is not None else None,
            receipt.observed_sequence,
            receipt.expected_state_version,
            receipt.deadline_at.isoformat() if receipt.deadline_at is not None else None,
            receipt.status.value,
            receipt.private_command_id,
            json.dumps(receipt.inbox_item_ids, sort_keys=True),
            receipt.application_id,
            receipt.body_schema,
            receipt.body_digest_hmac,
            _json_or_none(receipt.sanitized_policy_json),
            _json_or_none(receipt.result_json),
            _json_or_none(receipt.error_json),
            receipt.created_at.isoformat(),
            receipt.updated_at.isoformat(),
            receipt.model_dump_json(exclude_none=True),
        ),
    )
    return None


def _put_command_receipt_sync(
    conn: sqlite3.Connection,
    receipt: ArenaCommandReceipt,
    *,
    replace: bool,
) -> None:
    verb = "INSERT OR REPLACE" if replace else "INSERT"
    conn.execute(
        f"""
        {verb} INTO arena_command_receipts
            (arena_id, idempotency_key, command_id, command_scope, lease_id, kind,
             sender_json, observed_sequence, expected_state_version,
             deadline_at, status, private_command_id, inbox_item_ids_json,
             application_id, body_schema, body_digest_hmac,
             sanitized_policy_json, result_json, error_json, created_at,
             updated_at, record_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            receipt.arena_id,
            receipt.idempotency_key,
            receipt.command_id,
            receipt.command_scope.value,
            receipt.lease_id,
            receipt.kind,
            receipt.sender.model_dump_json() if receipt.sender is not None else None,
            receipt.observed_sequence,
            receipt.expected_state_version,
            receipt.deadline_at.isoformat() if receipt.deadline_at is not None else None,
            receipt.status.value,
            receipt.private_command_id,
            json.dumps(receipt.inbox_item_ids, sort_keys=True),
            receipt.application_id,
            receipt.body_schema,
            receipt.body_digest_hmac,
            _json_or_none(receipt.sanitized_policy_json),
            _json_or_none(receipt.result_json),
            _json_or_none(receipt.error_json),
            receipt.created_at.isoformat(),
            receipt.updated_at.isoformat(),
            receipt.model_dump_json(exclude_none=True),
        ),
    )


def _put_private_command_sync(
    conn: sqlite3.Connection,
    private_command: ArenaPrivateCommand,
) -> None:
    conn.execute(
        """
        INSERT INTO arena_private_commands
            (arena_id, private_command_id, command_id, receipt_id, idempotency_key,
             sender_lease_id, sender_principal_json, kind, body_schema,
             body_digest_hmac, private_payload_id, private_payload_key_ref,
             recipient_selector_json, application_id, observed_sequence,
             expected_state_version, deadline_at, retention_policy_id, purge_after,
             purged_at, tombstone_reason, received_at, status, correlation_id,
             metadata_json, record_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            private_command.arena_id,
            private_command.private_command_id,
            private_command.command_id,
            private_command.receipt_id,
            private_command.idempotency_key,
            private_command.sender_lease_id,
            private_command.sender_principal.model_dump_json(exclude_none=True),
            private_command.kind,
            private_command.body_schema,
            private_command.body_digest_hmac,
            private_command.private_payload_id,
            private_command.private_payload_key_ref,
            json.dumps(private_command.recipient_selector_json, sort_keys=True),
            private_command.application_id,
            private_command.observed_sequence,
            private_command.expected_state_version,
            private_command.deadline_at.isoformat()
            if private_command.deadline_at is not None
            else None,
            private_command.retention_policy_id,
            private_command.purge_after.isoformat()
            if private_command.purge_after is not None
            else None,
            private_command.purged_at.isoformat()
            if private_command.purged_at is not None
            else None,
            private_command.tombstone_reason,
            private_command.received_at.isoformat(),
            private_command.status.value,
            private_command.correlation_id,
            json.dumps(private_command.metadata_json, sort_keys=True, default=str),
            private_command.model_dump_json(exclude_none=True),
        ),
    )


def _put_private_command_payload_sync(
    conn: sqlite3.Connection,
    private_payload: ArenaPrivateCommandPayload,
) -> None:
    conn.execute(
        """
        INSERT INTO arena_private_command_payloads
            (arena_id, private_payload_id, private_command_id, ciphertext, nonce,
             key_ref, aad_json, created_at, purged_at, tombstone_json, record_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            private_payload.arena_id,
            private_payload.private_payload_id,
            private_payload.private_command_id,
            private_payload.ciphertext,
            private_payload.nonce,
            private_payload.key_ref,
            json.dumps(private_payload.aad_json, sort_keys=True, default=str),
            private_payload.created_at.isoformat(),
            private_payload.purged_at.isoformat()
            if private_payload.purged_at is not None
            else None,
            _json_or_none(private_payload.tombstone_json),
            private_payload.model_dump_json(exclude_none=True),
        ),
    )


def _put_private_command_tombstone_sync(
    conn: sqlite3.Connection,
    tombstone: ArenaPrivateCommandTombstone,
) -> None:
    conn.execute(
        """
        INSERT INTO arena_private_command_tombstones
            (arena_id, private_command_id, private_payload_id, receipt_id, reason,
             body_digest_hmac, status, created_at, purged_at, metadata_json,
             record_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            tombstone.arena_id,
            tombstone.private_command_id,
            tombstone.private_payload_id,
            tombstone.receipt_id,
            tombstone.reason,
            tombstone.body_digest_hmac,
            tombstone.status.value,
            tombstone.created_at.isoformat(),
            tombstone.purged_at.isoformat(),
            json.dumps(tombstone.metadata_json, sort_keys=True, default=str),
            tombstone.model_dump_json(exclude_none=True),
        ),
    )


def _put_inbox_item_sync(
    conn: sqlite3.Connection,
    inbox_item: ArenaInboxItem,
) -> None:
    conn.execute(
        """
        INSERT INTO arena_inbox_items
            (arena_id, inbox_item_id, private_command_id, recipient_selector_json,
             application_id, status, claim_token_hmac, claimed_by_lease_id,
             claimed_at, completed_at, fail_count, last_error_code,
             last_error_sanitized, updated_at, record_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            inbox_item.arena_id,
            inbox_item.inbox_item_id,
            inbox_item.private_command_id,
            json.dumps(inbox_item.recipient_selector_json, sort_keys=True),
            inbox_item.application_id,
            inbox_item.status.value,
            inbox_item.claim_token_hmac,
            inbox_item.claimed_by_lease_id,
            inbox_item.claimed_at.isoformat() if inbox_item.claimed_at is not None else None,
            inbox_item.completed_at.isoformat() if inbox_item.completed_at is not None else None,
            inbox_item.fail_count,
            inbox_item.last_error_code,
            inbox_item.last_error_sanitized,
            inbox_item.updated_at.isoformat(),
            inbox_item.model_dump_json(exclude_none=True),
        ),
    )


def _put_private_command_audit_sync(
    conn: sqlite3.Connection,
    audit_record: ArenaPrivateCommandAuditRecord,
) -> None:
    conn.execute(
        """
        INSERT INTO arena_private_command_audit
            (arena_id, private_command_id, inbox_item_id, operation, lease_id,
             principal_json, decision, reason, policy_json, result_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            audit_record.arena_id,
            audit_record.private_command_id,
            audit_record.inbox_item_id,
            audit_record.operation,
            audit_record.lease_id,
            audit_record.principal.model_dump_json(exclude_none=True)
            if audit_record.principal is not None
            else None,
            audit_record.decision,
            audit_record.reason,
            json.dumps(audit_record.policy_json, sort_keys=True, default=str),
            json.dumps(audit_record.result_json, sort_keys=True, default=str),
            audit_record.created_at.isoformat(),
        ),
    )


def _put_delivery_sync(
    conn: sqlite3.Connection,
    delivery: ArenaDelivery,
    *,
    replace: bool,
) -> None:
    verb = "INSERT OR REPLACE" if replace else "INSERT"
    conn.execute(
        f"""
        {verb} INTO arena_deliveries
            (arena_id, event_id, lease_id, status, attempts, last_error,
             updated_at, record_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            delivery.arena_id,
            delivery.event_id,
            delivery.lease_id,
            delivery.status.value,
            delivery.attempts,
            delivery.last_error,
            delivery.updated_at.isoformat(),
            delivery.model_dump_json(exclude_none=True),
        ),
    )


def _ensure_schema_compat(conn: sqlite3.Connection) -> None:
    version = _current_schema_version(conn)
    if version > ARENA_SQLITE_SCHEMA_VERSION:
        raise ArenaStoreError(
            "arena SQLite schema version is newer than this runtime supports: "
            f"{version} > {ARENA_SQLITE_SCHEMA_VERSION}"
        )
    state_columns = {
        str(row[1])
        for row in conn.execute("PRAGMA table_info(arena_application_states)").fetchall()
    }
    if "state_blob" not in state_columns:
        conn.execute("ALTER TABLE arena_application_states ADD COLUMN state_blob BLOB")
    receipt_columns = {
        str(row[1]) for row in conn.execute("PRAGMA table_info(arena_command_receipts)").fetchall()
    }
    receipt_additions = {
        "command_scope": "TEXT NOT NULL DEFAULT 'public'",
        "kind": "TEXT",
        "sender_json": "TEXT",
        "observed_sequence": "INTEGER",
        "expected_state_version": "INTEGER",
        "deadline_at": "TEXT",
        "private_command_id": "TEXT",
        "inbox_item_ids_json": "TEXT",
        "application_id": "TEXT",
        "body_schema": "TEXT",
        "body_digest_hmac": "TEXT",
        "sanitized_policy_json": "TEXT",
    }
    for name, declaration in receipt_additions.items():
        if name not in receipt_columns:
            conn.execute(f"ALTER TABLE arena_command_receipts ADD COLUMN {name} {declaration}")
    audit_columns = {
        str(row[1])
        for row in conn.execute("PRAGMA table_info(arena_private_payload_audit)").fetchall()
    }
    audit_additions = {
        "principal_json": "TEXT",
        "policy_json": "TEXT",
    }
    for name, declaration in audit_additions.items():
        if name not in audit_columns:
            conn.execute(f"ALTER TABLE arena_private_payload_audit ADD COLUMN {name} {declaration}")
    _set_schema_version(conn, ARENA_SQLITE_SCHEMA_VERSION)
    version = _current_schema_version(conn)
    if version < ARENA_PRIVATE_COMMAND_SCHEMA_VERSION:
        raise ArenaStoreError(
            "arena private command APIs require SQLite schema version "
            f"{ARENA_PRIVATE_COMMAND_SCHEMA_VERSION}; found {version}"
        )


def _current_schema_version(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        """
        SELECT version FROM arena_schema_version
        WHERE singleton = 1
        """
    ).fetchone()
    return 0 if row is None else int(row[0])


def _set_schema_version(conn: sqlite3.Connection, version: int) -> None:
    conn.execute(
        """
        INSERT INTO arena_schema_version (singleton, version, updated_at)
        VALUES (1, ?, ?)
        ON CONFLICT(singleton) DO UPDATE SET
            version = excluded.version,
            updated_at = excluded.updated_at
        """,
        (version, datetime.now(UTC).isoformat()),
    )


def _private_payload_read_policy_sync(
    store: SqliteArenaStore,
    record: ArenaPrivatePayloadRecord,
    event: ArenaEvent | None,
    caller: ArenaPrivatePayloadCaller,
    *,
    reason: str | None,
) -> tuple[bool, dict[str, object]]:
    if event is None or event.visibility is not ArenaEventVisibility.PRIVATE:
        return False, {"allowed": False, "predicate": "private_event_exists"}

    lease: ParticipantLease | None = None
    if caller.lease_id is not None:
        row = store._conn.execute(
            """
            SELECT record_json FROM arena_participant_leases
            WHERE arena_id = ? AND lease_id = ?
            """,
            (record.arena_id, caller.lease_id),
        ).fetchone()
        if row is not None:
            lease = ParticipantLease.model_validate_json(row[0])

    recipient_allowed = (
        lease is not None
        and lease.status is ParticipantLeaseStatus.ACTIVE
        and lease.principal == caller.principal
        and lease.lease_id in event.recipients
    )
    reason_text = reason.strip() if reason is not None else ""
    operator_allowed = (
        caller.break_glass
        and caller.principal.role in {"admin", "operator", "owner"}
        and bool(reason_text)
    )
    policy = {
        "allowed": recipient_allowed or operator_allowed,
        "recipient": {
            "allowed": recipient_allowed,
            "lease_id": caller.lease_id,
        },
        "break_glass": {
            "allowed": operator_allowed,
            "requested": caller.break_glass,
            "operator_role": caller.principal.role,
            "reason_required": True,
            "reason_present": bool(reason_text),
        },
    }
    return bool(policy["allowed"]), policy


def _append_private_payload_audit_sync(
    store: SqliteArenaStore,
    record: ArenaPrivatePayloadRecord,
    caller: ArenaPrivatePayloadCaller,
    *,
    decision: str,
    reason: str | None,
    policy: dict[str, object],
) -> None:
    created_at = datetime.now(UTC)
    store._conn.execute(
        """
        INSERT INTO arena_private_payload_audit
            (payload_ref, arena_id, event_id, lease_id, principal_json,
             decision, reason, policy_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record.payload_ref,
            record.arena_id,
            record.event_id,
            caller.lease_id,
            caller.principal.model_dump_json(exclude_none=True),
            decision,
            reason,
            json.dumps(policy, sort_keys=True, default=str),
            created_at.isoformat(),
        ),
    )


def _event_for_storage(
    event: ArenaEvent,
    private_payload: object | None,
    *,
    master_key: bytes | None,
) -> ArenaEvent:
    if event.visibility is ArenaEventVisibility.PUBLIC:
        if private_payload is not None:
            raise ArenaConflictError("public events cannot include private payloads")
        if event.private_payload_ref is not None or event.private_payload_key_ref is not None:
            raise ArenaConflictError("public events cannot reference private payloads")
        return event

    if not event.recipients:
        raise ArenaConflictError("private events require at least one recipient")
    if private_payload is None:
        raise ArenaConflictError("private events require a private payload")
    return event.model_copy(
        update={
            "body": dict(PRIVATE_EVENT_BODY),
            "private_payload_ref": (
                event.private_payload_ref or f"arena-private-payload:{secrets.token_urlsafe(24)}"
            ),
            "private_payload_key_ref": (
                event.private_payload_key_ref
                or private_payload_key_ref(event.arena_id, master_key=master_key)
            ),
        }
    )


def _event_is_visible_to(event: ArenaEvent, lease_id: str | None) -> bool:
    if event.visibility is ArenaEventVisibility.PUBLIC:
        return True
    return lease_id is not None and lease_id in event.recipients
