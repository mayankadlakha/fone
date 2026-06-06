"""Session storage Protocol + ``SessionRecord`` shape.

Phase 6 deliverable per plan/phase-06-session-core.md §5.5.
Phase 7 extension: sub-agent 7.1 adds nesting + archival fields to
``SessionRecord`` and extends ``SessionStore`` with ``iter_for_parent``
per plan/phase-07-session-nesting.md A12 / §5.1.

This module is **pre-landed by the orchestrator** with the ``SessionStore``
Protocol (the single point of pluggability per A12) and the
``SessionRecord`` Pydantic shape (the unit of session-state persistence).
Concrete implementations (``InMemorySessionStore``, ``SqliteSessionStore``)
land in sibling modules ``in_memory_store.py`` / ``sqlite_store.py``
(sub-agent 6.5). Sub-agent 7.2 implements ``iter_for_parent`` in both
concrete backends.

Plan A12 keeps the Protocol surface intentionally narrow: ``get`` /
``put`` / ``delete`` / ``list_for_principal`` / ``iter_for_parent``.
No transactions, no batch ops, no migrations.

Spec: specs/04-session.md *Implementation Notes* (storage layout is
      informative).
Plan: plan/phase-06-session-core.md A1 / A4 / A5 / A10 / A12, §5.5;
      plan/phase-07-session-nesting.md A12 / §5.1.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager
from datetime import datetime
from typing import Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict

from p3394.session.context import SessionContext
from p3394.session.nesting import NestingLink
from p3394.umf import LifecycleState, SecurityContextLevel, ServicePrincipal, SessionMode

__all__ = [
    "SessionRecord",
    "SessionStore",
    "SessionStoreError",
]


# ---------------------------------------------------------------------------
# Exception
# ---------------------------------------------------------------------------


class SessionStoreError(Exception):
    """Raised by storage backends on persistence failure.

    Concrete sub-classes MAY carry a ``SecurityViolation`` (e.g. STO-005
    round-trip failure) when the failure is observable to the dispatcher.
    """


# ---------------------------------------------------------------------------
# SessionRecord — the unit of session-state persistence
# ---------------------------------------------------------------------------


class SessionRecord(BaseModel):
    """The unit of session-state persistence.

    Frozen — mutations produce a NEW record (plan A10). The dispatcher
    reads the current record, applies a delta to ``context``, and writes
    the new record back under the per-session lock (A5).

    Spec: §4 *Required Elements — session_context*; *Session Ownership*
    (owner is the smart agent's resolved service principal).

    Phase 6 stores ``requested_mode == SESSION`` records only; ``PERSISTENT``
    is reserved for Phase 7+ / out of 1.0-stable scope per OQ-2.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    canonical_session_id: str
    owner: ServicePrincipal
    service_principal: ServicePrincipal
    """The party on whose behalf the session runs (§4 lines 55, 262–265).

    Verified at session.create time to equal the authenticated principal
    (plan A20 / BSR-007). MAY equal ``owner`` for single-tenant
    deployments; MUST differ in shared-agent deployments where the owner
    is the agent service identity and the service_principal is the
    invoking user."""

    requested_mode: SessionMode
    declared_channel: str
    lifecycle_state: LifecycleState
    security_context_level: SecurityContextLevel
    context: SessionContext
    last_activity_at: datetime
    """Lazy idle-timeout input (plan A19). Updated by the dispatcher on
    every applied mutation; compared against
    ``context.budgets_and_constraints.idle_timeout_ms`` /
    ``hard_timeout_ms`` on the next inbound."""

    created_at: datetime

    # Phase 7 additions (sub-agent 7.1 per plan/phase-07-session-nesting.md §5.1)
    nesting_link: NestingLink | None = None
    """Cross-session linkage carried on a child ``SessionRecord``.

    ``None`` indicates a root session (Phase 6 behaviour unchanged).
    Populated at child-session bootstrap (NST-001..007). Plan A10: nesting
    metadata lives on ``SessionRecord``, not ``SessionContext``, so that
    Phase 6's frozen-Pydantic + per-session-lock invariants stay intact.

    Plan A6: ``nesting_link.depth`` is computed once at child-creation time;
    it is NOT re-derived by walking the parent chain on every check.
    """

    archived_at: datetime | None = None
    """UTC timestamp of the CLOSED/FAILED/ABORTED → ARCHIVED transition.

    ``None`` for non-archived sessions. Populated by
    ``LifecycleStateMachine.transition`` when the transition gate passes
    (manifest.session.archival.enabled is True). Phase 7 / plan A23.
    """

    archived_by_principal: ServicePrincipal | None = None
    """The ``ServicePrincipal`` that authored the ARCHIVED transition.

    MUST equal ``record.owner`` (LFC-004 enforced in the FSM). Populated
    alongside ``archived_at``. Phase 7 / plan A23.
    """


# ---------------------------------------------------------------------------
# SessionStore Protocol
# ---------------------------------------------------------------------------


@runtime_checkable
class SessionStore(Protocol):
    """Pluggable persistence interface for ``SessionRecord``.

    Plan A12: the Protocol surface is narrow on purpose. Concrete
    implementations:
      - ``InMemorySessionStore`` (default; per-process dict).
      - ``SqliteSessionStore`` (optional; survives CLI invocations).

    Downstream deployments wanting Redis / Postgres / external KV
    implement this Protocol; Phase 6 ships only the two minimum-viable
    backends.

    Plan A4: ``get`` / ``put`` / ``delete`` / ``list_for_principal`` are
    async because concrete implementations may hit a network or thread
    pool (the SQLite implementation wraps stdlib ``sqlite3`` in
    ``asyncio.to_thread``).

    Plan A5: per-session locking is exposed via ``lock`` so the
    dispatcher can serialize read-modify-write cycles per session
    without blocking other sessions.
    """

    async def get(self, canonical_session_id: str) -> SessionRecord | None:
        """Return the stored record, or ``None`` if absent."""
        ...

    async def put(self, record: SessionRecord) -> None:
        """Store ``record``. Last-writer-wins under the per-session lock (STO-004)."""
        ...

    async def delete(self, canonical_session_id: str) -> None:
        """Remove the record. No-op if absent (idempotent)."""
        ...

    async def list_for_principal(
        self,
        principal: ServicePrincipal,
    ) -> list[SessionRecord]:
        """Return records whose ``service_principal`` OR ``owner`` matches.

        Both surfaces are useful (the spec is silent so Phase 6 unions
        per STO-006). Used by ``-s use`` / ``-s fetch`` to enumerate
        the caller's active sessions when a session_id is omitted (the
        adapter layer's responsibility — Phase 6 just exposes the query).
        """
        ...

    def lock(
        self,
        canonical_session_id: str,
    ) -> AbstractAsyncContextManager[None]:
        """Per-session lock context manager (plan A5).

        The dispatcher wraps every read-modify-write in:

            async with store.lock(canonical_session_id):
                record = await store.get(canonical_session_id)
                ... apply delta ...
                await store.put(new_record)

        Fetch reads MAY skip the lock (frozen-Pydantic snapshot
        semantics — readers never see a torn write).
        """
        ...

    def iter_for_parent(
        self,
        parent_session_id: str,
    ) -> AsyncIterator[SessionRecord]:
        """Return an async iterator yielding direct children of the named parent session.

        Phase 7 addition per plan/phase-07-session-nesting.md A12 / §5.1.

        Declared as a non-async method returning ``AsyncIterator`` so that
        both coroutine-based and async-generator-based concrete implementations
        satisfy the Protocol (mypy does not conflate the two when both sides
        use ``async def``).

        Used by ``LifecycleCascadeOrchestrator`` to walk children when the
        parent's ``child_sessions`` registry is suspected stale (e.g., after
        crash recovery from SQLite).

        Backends MAY index by ``parent_session_id`` for O(1) lookup (the
        SQLite store adds an indexed column — sub-agent 7.2). The default
        contract: filter ``list_for_principal`` output for records whose
        ``nesting_link.parent_session_id == parent_session_id``. Sub-agent
        7.2 overrides both ``InMemorySessionStore`` and ``SqliteSessionStore``
        with efficient implementations.

        Spec: §4 *Nesting* (lines 293–311); plan A12.
        """
        ...


# Type alias retained for documentation purposes; concrete stores expose
# ``lock`` as an ``@asynccontextmanager`` whose ``__aenter__`` yields
# ``None`` (the lock is the side-effect, not a value).
_LockContext = AsyncIterator[None]
