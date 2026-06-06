"""In-memory ``SessionStore`` implementation.

Phase 6 deliverable per plan/phase-06-session-core.md §5.5.

``InMemorySessionStore`` is the **default** backend: a per-process dict
keyed by ``canonical_session_id``. Sessions are lost on process exit —
suitable for ``session``-mode single-invocation use and for all Phase 6
unit/integration tests.

Plan A5: per-session ``asyncio.Lock`` keyed by ``canonical_session_id``
serialises read-modify-write cycles in the dispatcher without blocking
unrelated sessions.

Plan A12: the narrow Protocol surface (``get`` / ``put`` / ``delete`` /
``list_for_principal`` / ``lock``) is the only public API. No batch ops,
no migrations, no transactions.

Spec: specs/04-session.md *Implementation Notes* (storage layout is
      informative).
Plan: plan/phase-06-session-core.md A4 / A5 / A10 / A12, §5.5.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from p3394.security import same_party
from p3394.session.storage import SessionRecord
from p3394.umf import ServicePrincipal

__all__ = ["InMemorySessionStore"]


class InMemorySessionStore:
    """Per-process in-memory session store.

    Implements the ``SessionStore`` Protocol (plan A12). Thread-safety is
    provided by per-session ``asyncio.Lock`` instances (plan A5) which
    serialise the dispatcher's read-modify-write cycle. Lock-free reads
    (``get``, ``list_for_principal``) are safe because ``SessionRecord``
    is frozen-Pydantic — readers never see a torn write.

    Lifecycle: lives for the duration of the process. All sessions are
    lost on exit. For persistence across CLI invocations, use
    ``SqliteSessionStore``.
    """

    def __init__(self) -> None:
        self._records: dict[str, SessionRecord] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def get(self, canonical_session_id: str) -> SessionRecord | None:
        """Return the stored record, or ``None`` if absent.

        Lock-free read — safe because ``SessionRecord`` is frozen-Pydantic
        (plan A10 / A5 note on lock-free reads).
        """
        return self._records.get(canonical_session_id)

    async def put(self, record: SessionRecord) -> None:
        """Store ``record``. Last-writer-wins under the per-session lock (STO-004).

        Callers MUST acquire ``lock(record.canonical_session_id)`` before
        calling ``put`` to ensure atomicity of read-modify-write cycles
        (plan A5). ``put`` itself does not acquire the lock to avoid
        deadlocks when the caller already holds it.
        """
        self._records[record.canonical_session_id] = record

    async def delete(self, canonical_session_id: str) -> None:
        """Remove the record and its associated lock. No-op if absent."""
        self._records.pop(canonical_session_id, None)
        self._locks.pop(canonical_session_id, None)

    async def list_for_principal(
        self,
        principal: ServicePrincipal,
    ) -> list[SessionRecord]:
        """Return records whose ``service_principal`` OR ``owner`` matches.

        Both surfaces are queried per STO-006 (the spec is silent; Phase 6
        unions). Uses ``p3394.security.same_party`` for comparison so that
        equivalent principal shapes always match regardless of field ordering
        (Phase 3 guarantee).

        Lock-free read (snapshot of ``_records.values()`` at call time).
        """
        return [
            r
            for r in self._records.values()
            if same_party(r.service_principal, principal) or same_party(r.owner, principal)
        ]

    async def iter_for_parent(
        self,
        parent_session_id: str,
    ) -> AsyncIterator[SessionRecord]:
        """Yield direct children of the named parent session.

        Phase 7 addition per plan/phase-07-session-nesting.md A12 / §5.1.
        Sub-agent 7.2 overrides this with an efficient implementation.
        This baseline walks all records and filters by nesting_link.

        Lock-free read (snapshot semantics; see plan A5).
        """
        for record in self._records.values():
            if (
                record.nesting_link is not None
                and record.nesting_link.parent_session_id == parent_session_id
            ):
                yield record

    @asynccontextmanager
    async def lock(self, canonical_session_id: str) -> AsyncIterator[None]:
        """Per-session asyncio.Lock context manager (plan A5).

        Creates the lock lazily on first use. The lock is removed when the
        session is deleted (``delete`` cleans up the lock dict to avoid
        unbounded growth).

        Usage::

            async with store.lock(session_id):
                record = await store.get(session_id)
                new_record = record.model_copy(update={...})
                await store.put(new_record)

        ``session.context.fetch`` reads MAY skip the lock (frozen-Pydantic
        snapshot semantics; see plan A5 note on lock-free reads).
        """
        lk = self._locks.setdefault(canonical_session_id, asyncio.Lock())
        async with lk:
            yield
