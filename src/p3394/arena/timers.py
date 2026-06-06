"""Generic Arena deadline and timeout helpers."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from p3394.arena.clock import ArenaClock, UtcArenaClock
from p3394.arena.delivery import enqueue_event_deliveries
from p3394.arena.errors import ArenaClosedError, ArenaNotFoundError
from p3394.arena.models import ArenaEvent, ArenaEventVisibility, ArenaStatus
from p3394.arena.store import ArenaStore

__all__ = ["emit_timeout_event"]


async def emit_timeout_event(
    store: ArenaStore,
    arena_id: str,
    *,
    deadline_id: str,
    deadline_at: datetime,
    kind: str = "arena.timeout",
    body: dict[str, Any] | None = None,
    correlation_id: str | None = None,
    canonical_session_id: str | None = None,
    clock: ArenaClock | None = None,
) -> ArenaEvent | None:
    """Append one generic public timeout event if the deadline has passed.

    ``deadline_id`` is the generic idempotency boundary. The helper intentionally
    does not interpret game state or decide which command should win a turn.
    """

    effective_clock = clock if clock is not None else UtcArenaClock()
    now = effective_clock.now()
    if now <= deadline_at:
        return None

    idempotency_key = f"arena.timeout:{deadline_id}"
    async with store.write_transaction(arena_id) as tx:
        arena = await tx.get_arena(arena_id)
        if arena is None:
            raise ArenaNotFoundError(f"unknown arena id: {arena_id}")
        if arena.status is not ArenaStatus.OPEN:
            raise ArenaClosedError(f"arena is not open: {arena_id}")

        active_leases = await tx.list_active_participant_leases(arena_id)
        existing = await tx.get_event_by_idempotency_key(arena_id, idempotency_key)
        if existing is not None:
            return existing

        timeout_body: dict[str, Any] = dict(body or {})
        timeout_body.update(
            {
                "deadline_id": deadline_id,
                "deadline_at": deadline_at.isoformat(),
                "timed_out_at": now.isoformat(),
            }
        )

        event = await tx.append_event(
            ArenaEvent(
                arena_id=arena_id,
                event_id=f"evt:{uuid.uuid4().hex}",
                sequence=await tx.next_event_sequence(arena_id),
                kind=kind,
                visibility=ArenaEventVisibility.PUBLIC,
                body=timeout_body,
                idempotency_key=idempotency_key,
                correlation_id=correlation_id,
                canonical_session_id=canonical_session_id,
                created_at=now,
            )
        )
        await enqueue_event_deliveries(tx, event, active_leases=active_leases, now=now)
        return event
