"""In-memory ``ArenaStore`` implementation for tests and local development."""

from __future__ import annotations

import asyncio
import secrets
from datetime import UTC, datetime
from types import TracebackType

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
    PRIVATE_EVENT_BODY,
    ArenaWriteTransaction,
    decrypt_private_payload,
    encrypt_private_payload,
    private_payload_key_ref,
    validate_event_replay_request,
)

__all__ = ["InMemoryArenaStore"]

_MISSING = object()


class InMemoryArenaStore:
    """Per-process arena store keyed by arena id and child record ids."""

    def __init__(self, *, private_payload_master_key: bytes | None = None) -> None:
        self._arenas: dict[str, ArenaRecord] = {}
        self._hosted_sessions: dict[tuple[str, str], HostedSession] = {}
        self._participant_leases: dict[tuple[str, str], ParticipantLease] = {}
        self._join_requests: dict[tuple[str, str], JoinRequest] = {}
        self._command_receipts: dict[tuple[str, str], ArenaCommandReceipt] = {}
        self._application_states: dict[tuple[str, str], ArenaApplicationState] = {}
        self._events: dict[tuple[str, int], ArenaEvent] = {}
        self._deliveries: dict[tuple[str, str, str], ArenaDelivery] = {}
        self._private_payloads: dict[str, ArenaPrivatePayloadRecord] = {}
        self._private_payload_audit: list[ArenaPrivatePayloadAuditRecord] = []
        self._private_commands: dict[tuple[str, str], ArenaPrivateCommand] = {}
        self._private_command_payloads: dict[
            tuple[str, str], ArenaPrivateCommandPayload
        ] = {}
        self._private_command_tombstones: dict[
            tuple[str, str], ArenaPrivateCommandTombstone
        ] = {}
        self._inbox_items: dict[tuple[str, str], ArenaInboxItem] = {}
        self._private_command_audit: list[ArenaPrivateCommandAuditRecord] = []
        self._event_sequences: dict[str, int] = {}
        self._arena_locks: dict[str, asyncio.Lock] = {}
        self._private_payload_master_key = private_payload_master_key

    def write_transaction(self, arena_id: str) -> _InMemoryArenaWriteContext:
        return _InMemoryArenaWriteContext(self, arena_id)

    async def get_arena(self, arena_id: str) -> ArenaRecord | None:
        return self._arenas.get(arena_id)

    async def put_arena(self, arena: ArenaRecord) -> None:
        self._arenas[arena.arena_id] = arena

    async def list_arenas(self) -> list[ArenaRecord]:
        return sorted(self._arenas.values(), key=lambda arena: arena.created_at)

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
        self._hosted_sessions[(hosted_session.arena_id, hosted_session.canonical_session_id)] = (
            hosted_session
        )

    async def delete_hosted_session(
        self,
        arena_id: str,
        canonical_session_id: str,
    ) -> None:
        self._hosted_sessions.pop((arena_id, canonical_session_id), None)

    async def get_hosted_session(
        self,
        arena_id: str,
        canonical_session_id: str,
    ) -> HostedSession | None:
        return self._hosted_sessions.get((arena_id, canonical_session_id))

    async def list_hosted_sessions(self, arena_id: str) -> list[HostedSession]:
        return sorted(
            (
                hosted
                for (stored_arena_id, _), hosted in self._hosted_sessions.items()
                if stored_arena_id == arena_id
            ),
            key=lambda hosted: hosted.hosted_at,
        )

    async def put_participant_lease(self, lease: ParticipantLease) -> None:
        self._participant_leases[(lease.arena_id, lease.lease_id)] = lease

    async def get_participant_lease(
        self,
        arena_id: str,
        lease_id: str,
    ) -> ParticipantLease | None:
        return self._participant_leases.get((arena_id, lease_id))

    async def list_participant_leases(self, arena_id: str) -> list[ParticipantLease]:
        return sorted(
            (
                lease
                for (stored_arena_id, _), lease in self._participant_leases.items()
                if stored_arena_id == arena_id
            ),
            key=lambda lease: lease.joined_at,
        )

    async def put_join_request(self, request: JoinRequest) -> None:
        self._join_requests[(request.arena_id, request.request_id)] = request

    async def get_join_request(
        self,
        arena_id: str,
        request_id: str,
    ) -> JoinRequest | None:
        return self._join_requests.get((arena_id, request_id))

    async def list_join_requests(
        self,
        arena_id: str,
        *,
        status: JoinRequestStatus | None = None,
    ) -> list[JoinRequest]:
        requests = (
            request
            for (stored_arena_id, _), request in self._join_requests.items()
            if stored_arena_id == arena_id
        )
        if status is not None:
            requests = (request for request in requests if request.status is status)
        return sorted(requests, key=lambda request: request.requested_at)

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
        visible = [
            event
            for (stored_arena_id, sequence), event in self._events.items()
            if stored_arena_id == arena_id
            and sequence > request.normalized_after_sequence
            and _event_is_visible_to(event, request.lease_id)
        ]
        return [
            redact_event_projection(event)
            for event in sorted(visible, key=lambda event: event.sequence)[: request.limit]
        ]

    async def get_event(
        self,
        arena_id: str,
        event_id: str,
        *,
        lease_id: str | None = None,
    ) -> ArenaEvent | None:
        for event in self._events.values():
            if event.arena_id != arena_id or event.event_id != event_id:
                continue
            if not _event_is_visible_to(event, lease_id):
                return None
            return redact_event_projection(event)
        return None

    async def list_event_records(self, arena_id: str) -> list[ArenaEvent]:
        return sorted(
            [
                event
                for (stored_arena_id, _), event in self._events.items()
                if stored_arena_id == arena_id
            ],
            key=lambda event: event.sequence,
        )

    async def read_private_payload(
        self,
        payload_ref: str,
        caller: ArenaPrivatePayloadCaller,
        *,
        reason: str | None = None,
    ) -> object:
        record = self._private_payloads.get(payload_ref)
        if record is None:
            raise ArenaPolicyError("private payload is not available")
        event = next(
            (
                stored
                for stored in self._events.values()
                if stored.arena_id == record.arena_id and stored.event_id == record.event_id
            ),
            None,
        )
        allowed, policy = await _private_payload_read_policy(
            self,
            record,
            event,
            caller,
            reason=reason,
        )
        await _append_private_payload_audit(
            self,
            record,
            caller,
            decision="allowed" if allowed else "denied",
            reason=reason,
            policy=policy,
        )
        if not allowed:
            raise ArenaPolicyError("private payload read denied")
        try:
            return decrypt_private_payload(
                record,
                master_key=self._private_payload_master_key,
            )
        except Exception as exc:
            raise ArenaStoreError("private payload could not be decrypted") from exc

    async def get_delivery(
        self,
        arena_id: str,
        event_id: str,
        lease_id: str,
    ) -> ArenaDelivery | None:
        return self._deliveries.get((arena_id, event_id, lease_id))

    async def put_delivery(self, delivery: ArenaDelivery) -> None:
        self._deliveries[(delivery.arena_id, delivery.event_id, delivery.lease_id)] = delivery

    async def list_deliveries(
        self,
        arena_id: str,
        *,
        event_id: str | None = None,
        lease_id: str | None = None,
        status: ArenaDeliveryStatus | None = None,
    ) -> list[ArenaDelivery]:
        deliveries = [
            delivery
            for (stored_arena_id, _, _), delivery in self._deliveries.items()
            if stored_arena_id == arena_id
            and (event_id is None or delivery.event_id == event_id)
            and (lease_id is None or delivery.lease_id == lease_id)
            and (status is None or delivery.status is status)
        ]
        return sorted(
            deliveries,
            key=lambda delivery: (
                _event_sequence_for_delivery(self._events, delivery),
                delivery.lease_id,
                delivery.event_id,
            ),
        )

    async def list_private_payload_audit(
        self,
        arena_id: str,
    ) -> list[ArenaPrivatePayloadAuditRecord]:
        return [audit for audit in self._private_payload_audit if audit.arena_id == arena_id]

    async def get_command_receipt(
        self,
        arena_id: str,
        idempotency_key: str,
    ) -> ArenaCommandReceipt | None:
        return self._command_receipts.get((arena_id, idempotency_key))

    async def list_command_receipts(
        self,
        arena_id: str,
    ) -> list[ArenaCommandReceipt]:
        return sorted(
            (
                receipt
                for (stored_arena_id, _), receipt in self._command_receipts.items()
                if stored_arena_id == arena_id
            ),
            key=lambda receipt: (receipt.created_at, receipt.command_id),
        )

    async def get_application_state(
        self,
        arena_id: str,
        application_id: str,
    ) -> ArenaApplicationState | None:
        return self._application_states.get((arena_id, application_id))

    async def list_application_states(
        self,
        arena_id: str,
    ) -> list[ArenaApplicationState]:
        return sorted(
            (
                state
                for (stored_arena_id, _), state in self._application_states.items()
                if stored_arena_id == arena_id
            ),
            key=lambda state: state.application_id,
        )

    async def private_command_schema_version(self) -> int:
        return ARENA_PRIVATE_COMMAND_SCHEMA_VERSION

    async def get_private_command(
        self,
        arena_id: str,
        private_command_id: str,
    ) -> ArenaPrivateCommand | None:
        return self._private_commands.get((arena_id, private_command_id))

    async def get_private_command_payload(
        self,
        arena_id: str,
        private_payload_id: str,
    ) -> ArenaPrivateCommandPayload | None:
        return self._private_command_payloads.get((arena_id, private_payload_id))

    async def list_inbox_items(
        self,
        arena_id: str,
        *,
        application_id: str | None = None,
        status: ArenaInboxStatus | None = None,
    ) -> list[ArenaInboxItem]:
        items = [
            item
            for (stored_arena_id, _), item in self._inbox_items.items()
            if stored_arena_id == arena_id
            and (application_id is None or item.application_id == application_id)
            and (status is None or item.status is status)
        ]
        return sorted(items, key=lambda item: (item.updated_at, item.inbox_item_id))

    async def list_private_command_audit(
        self,
        arena_id: str,
    ) -> list[ArenaPrivateCommandAuditRecord]:
        return [
            audit
            for audit in self._private_command_audit
            if audit.arena_id == arena_id
        ]

    async def list_private_commands(
        self,
        arena_id: str,
    ) -> list[ArenaPrivateCommand]:
        return sorted(
            (
                command
                for (stored_arena_id, _), command in self._private_commands.items()
                if stored_arena_id == arena_id
            ),
            key=lambda command: (command.received_at, command.private_command_id),
        )

    async def get_private_command_tombstone(
        self,
        arena_id: str,
        private_command_id: str,
    ) -> ArenaPrivateCommandTombstone | None:
        return self._private_command_tombstones.get((arena_id, private_command_id))

    async def list_private_command_tombstones(
        self,
        arena_id: str,
    ) -> list[ArenaPrivateCommandTombstone]:
        return sorted(
            (
                tombstone
                for (stored_arena_id, _), tombstone
                in self._private_command_tombstones.items()
                if stored_arena_id == arena_id
            ),
            key=lambda tombstone: (tombstone.purged_at, tombstone.private_command_id),
        )


class _InMemoryArenaWriteContext:
    def __init__(self, store: InMemoryArenaStore, arena_id: str) -> None:
        self._store = store
        self._arena_id = arena_id
        self._lock: asyncio.Lock | None = None
        self._arena_snapshot: ArenaRecord | object = _MISSING
        self._participant_snapshot: dict[tuple[str, str], ParticipantLease] = {}
        self._join_request_snapshot: dict[tuple[str, str], JoinRequest] = {}
        self._receipt_snapshot: dict[tuple[str, str], ArenaCommandReceipt] = {}
        self._state_snapshot: dict[tuple[str, str], ArenaApplicationState] = {}
        self._event_snapshot: dict[tuple[str, int], ArenaEvent] = {}
        self._delivery_snapshot: dict[tuple[str, str, str], ArenaDelivery] = {}
        self._payload_snapshot: dict[str, ArenaPrivatePayloadRecord] = {}
        self._private_command_snapshot: dict[tuple[str, str], ArenaPrivateCommand] = {}
        self._private_command_payload_snapshot: dict[
            tuple[str, str], ArenaPrivateCommandPayload
        ] = {}
        self._private_command_tombstone_snapshot: dict[
            tuple[str, str], ArenaPrivateCommandTombstone
        ] = {}
        self._inbox_snapshot: dict[tuple[str, str], ArenaInboxItem] = {}
        self._private_command_audit_snapshot: list[ArenaPrivateCommandAuditRecord] = []
        self._event_sequence_snapshot: int | object = _MISSING

    async def __aenter__(self) -> ArenaWriteTransaction:
        lock = self._store._arena_locks.setdefault(self._arena_id, asyncio.Lock())
        await lock.acquire()
        self._lock = lock
        self._take_snapshot()
        return _InMemoryArenaWriteTransaction(self._store)

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        del exc, traceback
        if exc_type is not None:
            self._restore_snapshot()
        if self._lock is not None:
            self._lock.release()
            self._lock = None

    def _take_snapshot(self) -> None:
        self._arena_snapshot = self._store._arenas.get(self._arena_id, _MISSING)
        self._participant_snapshot = _copy_arena_rows(
            self._store._participant_leases,
            self._arena_id,
        )
        self._join_request_snapshot = _copy_arena_rows(
            self._store._join_requests,
            self._arena_id,
        )
        self._receipt_snapshot = _copy_arena_rows(
            self._store._command_receipts,
            self._arena_id,
        )
        self._state_snapshot = _copy_arena_rows(
            self._store._application_states,
            self._arena_id,
        )
        self._event_snapshot = _copy_arena_event_rows(
            self._store._events,
            self._arena_id,
        )
        self._delivery_snapshot = _copy_delivery_rows(
            self._store._deliveries,
            self._arena_id,
        )
        self._payload_snapshot = {
            key: value
            for key, value in self._store._private_payloads.items()
            if value.arena_id == self._arena_id
        }
        self._private_command_snapshot = _copy_arena_rows(
            self._store._private_commands,
            self._arena_id,
        )
        self._private_command_payload_snapshot = _copy_arena_rows(
            self._store._private_command_payloads,
            self._arena_id,
        )
        self._private_command_tombstone_snapshot = _copy_arena_rows(
            self._store._private_command_tombstones,
            self._arena_id,
        )
        self._inbox_snapshot = _copy_arena_rows(
            self._store._inbox_items,
            self._arena_id,
        )
        self._private_command_audit_snapshot = list(self._store._private_command_audit)
        self._event_sequence_snapshot = self._store._event_sequences.get(
            self._arena_id,
            _MISSING,
        )

    def _restore_snapshot(self) -> None:
        if self._arena_snapshot is _MISSING:
            self._store._arenas.pop(self._arena_id, None)
        else:
            assert isinstance(self._arena_snapshot, ArenaRecord)
            self._store._arenas[self._arena_id] = self._arena_snapshot
        _restore_arena_rows(
            self._store._participant_leases,
            self._arena_id,
            self._participant_snapshot,
        )
        _restore_arena_rows(
            self._store._join_requests,
            self._arena_id,
            self._join_request_snapshot,
        )
        _restore_arena_rows(
            self._store._command_receipts,
            self._arena_id,
            self._receipt_snapshot,
        )
        _restore_arena_rows(
            self._store._application_states,
            self._arena_id,
            self._state_snapshot,
        )
        _restore_arena_event_rows(
            self._store._events,
            self._arena_id,
            self._event_snapshot,
        )
        _restore_delivery_rows(
            self._store._deliveries,
            self._arena_id,
            self._delivery_snapshot,
        )
        for key in [
            key
            for key, value in self._store._private_payloads.items()
            if value.arena_id == self._arena_id
        ]:
            del self._store._private_payloads[key]
        self._store._private_payloads.update(self._payload_snapshot)
        _restore_arena_rows(
            self._store._private_commands,
            self._arena_id,
            self._private_command_snapshot,
        )
        _restore_arena_rows(
            self._store._private_command_payloads,
            self._arena_id,
            self._private_command_payload_snapshot,
        )
        _restore_arena_rows(
            self._store._private_command_tombstones,
            self._arena_id,
            self._private_command_tombstone_snapshot,
        )
        _restore_arena_rows(
            self._store._inbox_items,
            self._arena_id,
            self._inbox_snapshot,
        )
        self._store._private_command_audit = self._private_command_audit_snapshot
        if self._event_sequence_snapshot is _MISSING:
            self._store._event_sequences.pop(self._arena_id, None)
        else:
            assert isinstance(self._event_sequence_snapshot, int)
            self._store._event_sequences[self._arena_id] = self._event_sequence_snapshot


class _InMemoryArenaWriteTransaction:
    def __init__(self, store: InMemoryArenaStore) -> None:
        self._store = store

    async def get_arena(self, arena_id: str) -> ArenaRecord | None:
        return await self._store.get_arena(arena_id)

    async def list_active_participant_leases(self, arena_id: str) -> list[ParticipantLease]:
        return [
            lease
            for lease in await self._store.list_participant_leases(arena_id)
            if lease.status is ParticipantLeaseStatus.ACTIVE
        ]

    async def put_participant_lease(self, lease: ParticipantLease) -> None:
        await self._store.put_participant_lease(lease)

    async def get_join_request(
        self,
        arena_id: str,
        request_id: str,
    ) -> JoinRequest | None:
        return await self._store.get_join_request(arena_id, request_id)

    async def put_join_request(self, request: JoinRequest) -> None:
        await self._store.put_join_request(request)

    async def reserve_idempotency_key(
        self,
        receipt: ArenaCommandReceipt,
    ) -> ArenaCommandReceipt | None:
        key = (receipt.arena_id, receipt.idempotency_key)
        existing = self._store._command_receipts.get(key)
        if existing is not None:
            return existing
        self._store._command_receipts[key] = receipt
        return None

    async def get_command_receipt(
        self,
        arena_id: str,
        idempotency_key: str,
    ) -> ArenaCommandReceipt | None:
        return self._store._command_receipts.get((arena_id, idempotency_key))

    async def put_command_receipt(self, receipt: ArenaCommandReceipt) -> None:
        self._store._command_receipts[(receipt.arena_id, receipt.idempotency_key)] = receipt

    async def latest_event_sequence(self, arena_id: str) -> int:
        return max(
            (
                sequence
                for (stored_arena_id, sequence) in self._store._events
                if stored_arena_id == arena_id
            ),
            default=0,
        )

    async def next_event_sequence(self, arena_id: str) -> int:
        sequence = self._store._event_sequences.get(arena_id, 1)
        self._store._event_sequences[arena_id] = sequence + 1
        return sequence

    async def append_event(
        self,
        event: ArenaEvent,
        *,
        private_payload: object | None = None,
    ) -> ArenaEvent:
        existing = _find_existing_idempotent_event(self._store._events, event)
        if existing is not None:
            return existing
        if any(stored.event_id == event.event_id for stored in self._store._events.values()):
            raise ArenaConflictError(f"duplicate arena event id: {event.event_id}")
        key = (event.arena_id, event.sequence)
        if key in self._store._events:
            raise ArenaConflictError(
                f"duplicate arena event sequence: {event.arena_id}/{event.sequence}"
            )
        stored_event = _event_for_storage(
            event,
            private_payload,
            master_key=self._store._private_payload_master_key,
        )
        self._store._events[key] = stored_event
        if stored_event.visibility is ArenaEventVisibility.PRIVATE:
            assert private_payload is not None
            assert stored_event.private_payload_ref is not None
            self._store._private_payloads[stored_event.private_payload_ref] = (
                encrypt_private_payload(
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
            )
        return stored_event

    async def get_event_by_idempotency_key(
        self,
        arena_id: str,
        idempotency_key: str,
    ) -> ArenaEvent | None:
        for event in self._store._events.values():
            if event.arena_id == arena_id and event.idempotency_key == idempotency_key:
                return event
        return None

    async def enqueue_delivery(self, delivery: ArenaDelivery) -> ArenaDelivery:
        key = (delivery.arena_id, delivery.event_id, delivery.lease_id)
        existing = self._store._deliveries.get(key)
        if existing is not None:
            return existing
        self._store._deliveries[key] = delivery
        return delivery

    async def get_application_state(
        self,
        arena_id: str,
        application_id: str,
    ) -> ArenaApplicationState | None:
        return self._store._application_states.get((arena_id, application_id))

    async def list_application_states(
        self,
        arena_id: str,
    ) -> list[ArenaApplicationState]:
        return await self._store.list_application_states(arena_id)

    async def put_application_state(
        self,
        state: ArenaApplicationState,
        *,
        expected_version: int | None,
    ) -> None:
        key = (state.arena_id, state.application_id)
        current = self._store._application_states.get(key)
        if current is None:
            if expected_version is not None:
                raise ArenaConflictError(
                    f"application state does not exist: {state.arena_id}/{state.application_id}"
                )
        elif expected_version != current.state_version:
            raise ArenaConflictError(
                "stale application state version: "
                f"expected {expected_version}, found {current.state_version}"
            )
        self._store._application_states[key] = state

    async def put_private_command_submission(
        self,
        *,
        receipt: ArenaCommandReceipt,
        private_command: ArenaPrivateCommand,
        private_payload: ArenaPrivateCommandPayload,
        inbox_items: list[ArenaInboxItem],
        audit_record: ArenaPrivateCommandAuditRecord | None = None,
    ) -> None:
        duplicate = await self.reserve_idempotency_key(receipt)
        if duplicate is not None:
            return
        command_key = (private_command.arena_id, private_command.private_command_id)
        payload_key = (private_payload.arena_id, private_payload.private_payload_id)
        if command_key in self._store._private_commands:
            raise ArenaConflictError(
                f"duplicate private command id: {private_command.private_command_id}"
            )
        if payload_key in self._store._private_command_payloads:
            raise ArenaConflictError(
                f"duplicate private command payload id: {private_payload.private_payload_id}"
            )
        for item in inbox_items:
            item_key = (item.arena_id, item.inbox_item_id)
            if item_key in self._store._inbox_items:
                raise ArenaConflictError(f"duplicate inbox item id: {item.inbox_item_id}")
        self._store._private_commands[command_key] = private_command
        self._store._private_command_payloads[payload_key] = private_payload
        for item in inbox_items:
            self._store._inbox_items[(item.arena_id, item.inbox_item_id)] = item
        if audit_record is not None:
            self._store._private_command_audit.append(
                audit_record.model_copy(
                    update={"audit_id": len(self._store._private_command_audit) + 1}
                )
            )

    async def get_private_command(
        self,
        arena_id: str,
        private_command_id: str,
    ) -> ArenaPrivateCommand | None:
        return self._store._private_commands.get((arena_id, private_command_id))

    async def put_private_command(self, private_command: ArenaPrivateCommand) -> None:
        self._store._private_commands[
            (private_command.arena_id, private_command.private_command_id)
        ] = private_command

    async def get_private_command_payload(
        self,
        arena_id: str,
        private_payload_id: str,
    ) -> ArenaPrivateCommandPayload | None:
        return self._store._private_command_payloads.get((arena_id, private_payload_id))

    async def put_private_command_payload(
        self,
        private_payload: ArenaPrivateCommandPayload,
    ) -> None:
        self._store._private_command_payloads[
            (private_payload.arena_id, private_payload.private_payload_id)
        ] = private_payload

    async def put_private_command_tombstone(
        self,
        tombstone: ArenaPrivateCommandTombstone,
    ) -> None:
        self._store._private_command_tombstones[
            (tombstone.arena_id, tombstone.private_command_id)
        ] = tombstone

    async def get_private_command_tombstone(
        self,
        arena_id: str,
        private_command_id: str,
    ) -> ArenaPrivateCommandTombstone | None:
        return self._store._private_command_tombstones.get((arena_id, private_command_id))

    async def get_inbox_item(
        self,
        arena_id: str,
        inbox_item_id: str,
    ) -> ArenaInboxItem | None:
        return self._store._inbox_items.get((arena_id, inbox_item_id))

    async def put_inbox_item(self, inbox_item: ArenaInboxItem) -> None:
        self._store._inbox_items[(inbox_item.arena_id, inbox_item.inbox_item_id)] = (
            inbox_item
        )

    async def append_private_command_audit(
        self,
        audit_record: ArenaPrivateCommandAuditRecord,
    ) -> None:
        self._store._private_command_audit.append(
            audit_record.model_copy(
                update={"audit_id": len(self._store._private_command_audit) + 1}
            )
        )


def _copy_arena_rows[T](
    rows: dict[tuple[str, str], T],
    arena_id: str,
) -> dict[tuple[str, str], T]:
    return {key: value for key, value in rows.items() if key[0] == arena_id}


def _restore_arena_rows[T](
    rows: dict[tuple[str, str], T],
    arena_id: str,
    snapshot: dict[tuple[str, str], T],
) -> None:
    for key in [key for key in rows if key[0] == arena_id]:
        del rows[key]
    rows.update(snapshot)


def _copy_arena_event_rows(
    rows: dict[tuple[str, int], ArenaEvent],
    arena_id: str,
) -> dict[tuple[str, int], ArenaEvent]:
    return {key: value for key, value in rows.items() if key[0] == arena_id}


def _restore_arena_event_rows(
    rows: dict[tuple[str, int], ArenaEvent],
    arena_id: str,
    snapshot: dict[tuple[str, int], ArenaEvent],
) -> None:
    for key in [key for key in rows if key[0] == arena_id]:
        del rows[key]
    rows.update(snapshot)


def _copy_delivery_rows(
    rows: dict[tuple[str, str, str], ArenaDelivery],
    arena_id: str,
) -> dict[tuple[str, str, str], ArenaDelivery]:
    return {key: value for key, value in rows.items() if key[0] == arena_id}


def _restore_delivery_rows(
    rows: dict[tuple[str, str, str], ArenaDelivery],
    arena_id: str,
    snapshot: dict[tuple[str, str, str], ArenaDelivery],
) -> None:
    for key in [key for key in rows if key[0] == arena_id]:
        del rows[key]
    rows.update(snapshot)


def _event_sequence_for_delivery(
    events: dict[tuple[str, int], ArenaEvent],
    delivery: ArenaDelivery,
) -> int:
    for event in events.values():
        if event.arena_id == delivery.arena_id and event.event_id == delivery.event_id:
            return event.sequence
    return 0


def _find_existing_idempotent_event(
    rows: dict[tuple[str, int], ArenaEvent],
    event: ArenaEvent,
) -> ArenaEvent | None:
    if event.idempotency_key is None:
        return None
    for stored in rows.values():
        if stored.arena_id == event.arena_id and stored.idempotency_key == event.idempotency_key:
            return stored
    return None


async def _private_payload_read_policy(
    store: InMemoryArenaStore,
    record: ArenaPrivatePayloadRecord,
    event: ArenaEvent | None,
    caller: ArenaPrivatePayloadCaller,
    *,
    reason: str | None,
) -> tuple[bool, dict[str, object]]:
    if event is None or event.visibility is not ArenaEventVisibility.PRIVATE:
        return False, {"allowed": False, "predicate": "private_event_exists"}

    lease = (
        await store.get_participant_lease(record.arena_id, caller.lease_id)
        if caller.lease_id is not None
        else None
    )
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


async def _append_private_payload_audit(
    store: InMemoryArenaStore,
    record: ArenaPrivatePayloadRecord,
    caller: ArenaPrivatePayloadCaller,
    *,
    decision: str,
    reason: str | None,
    policy: dict[str, object],
) -> None:
    store._private_payload_audit.append(
        ArenaPrivatePayloadAuditRecord(
            audit_id=len(store._private_payload_audit) + 1,
            payload_ref=record.payload_ref,
            arena_id=record.arena_id,
            event_id=record.event_id,
            lease_id=caller.lease_id,
            principal=caller.principal,
            decision=decision,
            reason=reason,
            policy=policy,
            created_at=datetime.now(UTC),
        )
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
                or private_payload_key_ref(
                    event.arena_id,
                    master_key=master_key,
                )
            ),
        }
    )


def _event_is_visible_to(event: ArenaEvent, lease_id: str | None) -> bool:
    if event.visibility is ArenaEventVisibility.PUBLIC:
        return True
    return lease_id is not None and lease_id in event.recipients
