"""Generic Arena event delivery fan-out and retry helpers."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from p3394.arena.clock import ArenaClock, UtcArenaClock
from p3394.arena.models import (
    ArenaDelivery,
    ArenaDeliveryStatus,
    ArenaEvent,
    ArenaEventVisibility,
    ParticipantLease,
    ParticipantLeaseStatus,
)
from p3394.arena.redaction import redact_private_payload_markers
from p3394.arena.store import ArenaStore, ArenaWriteTransaction

__all__ = [
    "ArenaEventDispatcher",
    "DEFAULT_DELIVERY_MAX_ATTEMPTS",
    "dispatch_pending_deliveries",
    "enqueue_event_deliveries",
]

DEFAULT_DELIVERY_MAX_ATTEMPTS = 3


class ArenaEventDispatcher(Protocol):
    """Transport adapter for one recipient-scoped Arena event send."""

    async def dispatch_arena_event(
        self,
        *,
        lease: ParticipantLease,
        event: ArenaEvent,
    ) -> None:
        """Send one already-filtered event projection to one participant."""
        ...


async def enqueue_event_deliveries(
    tx: ArenaWriteTransaction,
    event: ArenaEvent,
    *,
    active_leases: list[ParticipantLease],
    now: datetime | None = None,
    clock: ArenaClock | None = None,
) -> list[ArenaDelivery]:
    """Create idempotent per-recipient delivery records for one stored event.

    Public events fan out to every active participant. Private events only
    target the event's explicit recipient lease ids, including inactive or
    missing leases so dispatch can record a deterministic skipped state.
    """

    updated_at = now or (clock if clock is not None else UtcArenaClock()).now()
    if event.visibility is ArenaEventVisibility.PUBLIC:
        target_lease_ids = [lease.lease_id for lease in active_leases]
    else:
        target_lease_ids = list(event.recipients)

    deliveries: list[ArenaDelivery] = []
    for lease_id in _dedupe(target_lease_ids):
        delivery = ArenaDelivery(
            arena_id=event.arena_id,
            event_id=event.event_id,
            lease_id=lease_id,
            updated_at=updated_at,
        )
        stored = await tx.enqueue_delivery(delivery)
        deliveries.append(stored)
    return deliveries


async def dispatch_pending_deliveries(
    store: ArenaStore,
    arena_id: str,
    dispatcher: ArenaEventDispatcher,
    *,
    max_attempts: int = DEFAULT_DELIVERY_MAX_ATTEMPTS,
    now: datetime | None = None,
    clock: ArenaClock | None = None,
) -> list[ArenaDelivery]:
    """Attempt ordered per-recipient delivery for pending delivery records.

    Delivery status is terminal at ``delivered``, ``failed``, or ``skipped``.
    Transient dispatch errors leave the row pending until ``max_attempts`` is
    reached, then mark it failed. Later retries never append duplicate events
    and never create duplicate delivery records.
    """

    if max_attempts < 1:
        raise ValueError("max_attempts must be at least 1")

    updated_at = now or (clock if clock is not None else UtcArenaClock()).now()
    pending = await store.list_deliveries(
        arena_id,
        status=ArenaDeliveryStatus.PENDING,
    )
    updated: list[ArenaDelivery] = []
    blocked_lease_ids: set[str] = set()
    for delivery in pending:
        if delivery.lease_id in blocked_lease_ids:
            continue

        lease = await store.get_participant_lease(arena_id, delivery.lease_id)
        if lease is None or lease.status is not ParticipantLeaseStatus.ACTIVE:
            skipped = delivery.model_copy(
                update={
                    "status": ArenaDeliveryStatus.SKIPPED,
                    "last_error": _inactive_lease_error(lease),
                    "updated_at": updated_at,
                }
            )
            await store.put_delivery(skipped)
            updated.append(skipped)
            continue

        event = await store.get_event(
            arena_id,
            delivery.event_id,
            lease_id=delivery.lease_id,
        )
        if event is None:
            failed = delivery.model_copy(
                update={
                    "status": ArenaDeliveryStatus.FAILED,
                    "last_error": "event is not visible to delivery recipient",
                    "updated_at": updated_at,
                }
            )
            await store.put_delivery(failed)
            updated.append(failed)
            blocked_lease_ids.add(delivery.lease_id)
            continue

        try:
            await dispatcher.dispatch_arena_event(lease=lease, event=event)
        except Exception as exc:  # noqa: BLE001 - transport adapters define failures.
            attempts = delivery.attempts + 1
            exhausted = attempts >= max_attempts
            retry = delivery.model_copy(
                update={
                    "status": (
                        ArenaDeliveryStatus.FAILED if exhausted else ArenaDeliveryStatus.PENDING
                    ),
                    "attempts": attempts,
                    "last_error": _delivery_error(exc),
                    "updated_at": updated_at,
                }
            )
            await store.put_delivery(retry)
            updated.append(retry)
            if not exhausted:
                blocked_lease_ids.add(delivery.lease_id)
            continue

        delivered = delivery.model_copy(
            update={
                "status": ArenaDeliveryStatus.DELIVERED,
                "attempts": delivery.attempts + 1,
                "last_error": None,
                "updated_at": updated_at,
            }
        )
        await store.put_delivery(delivered)
        updated.append(delivered)
    return updated


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    deduped: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        deduped.append(value)
    return deduped


def _inactive_lease_error(lease: ParticipantLease | None) -> str:
    if lease is None:
        return "participant lease is missing"
    return f"participant lease is {lease.status.value}"


def _delivery_error(exc: Exception) -> str:
    message = str(redact_private_payload_markers(str(exc))).strip()
    if not message:
        message = exc.__class__.__name__
    return message[:500]
