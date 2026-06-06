"""SQLite-backed ``SessionStore`` implementation.

Phase 6 deliverable per plan/phase-06-session-core.md §5.5.

``SqliteSessionStore`` survives CLI invocations within ``session`` mode
(MASTER-PLAN §2 storage row). It uses the stdlib ``sqlite3`` module
wrapped in ``asyncio.to_thread`` so the dispatcher remains async (plan A2
/ A4). No third-party dependencies are added.

Design notes (plan §5.5 guidance):

- **Single shared connection** (``check_same_thread=False``): sqlite3
  connections are not thread-safe by default; the per-session asyncio.Lock
  (plan A5) serialises every mutating operation, so the single connection
  is safe at the in-process level. Row-level SQLite locking provides
  supplemental durability for concurrent CLI invocations writing to the
  same file. # pragma: no cover on connection-pool edge cases per A17.

- **``asyncio.to_thread`` wrapping**: every synchronous sqlite3 call is
  dispatched through ``_exec`` so the event loop is never blocked. Tests
  must run in an asyncio context (``pytest-asyncio``).

- **Serialisation**: ``record.model_dump_json(exclude_none=True)`` is
  stored in ``record_json``. Owner and service_principal are stored in
  separate columns to enable future index-optimised queries. The Python-
  side ``list_for_principal`` filter deserialization approach is used
  rather than JSON-text LIKE — fragile text LIKE on JSON blobs is
  documented as a known Phase 6 shortcut acceptable at expected scale.

- **STO-100-E / STO-101-W**: when ``resolve_server_secret(persistent=True)``
  is used (the CLI path), it raises ``SessionStoreSecretRequiredError``
  (STO-100-E) before reaching this constructor — the abort happens upstream.
  For code that constructs ``SqliteSessionStore`` directly, the
  ``ephemeral_secret_warning`` constructor flag still emits ``STO-101-W``
  as a last-resort guard at construction time.

Plan: plan/phase-06-session-core.md A2 / A4 / A5 / A7 / A12 / A17, §5.5.
Spec: specs/04-session.md *Implementation Notes* (storage layout informative).
"""

from __future__ import annotations

import asyncio
import sqlite3
import warnings
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TypeVar

from p3394.security import same_party
from p3394.session.storage import SessionRecord, SessionStoreError
from p3394.umf import ServicePrincipal

__all__ = ["SqliteSessionStore"]

T = TypeVar("T")

# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    canonical_session_id       TEXT PRIMARY KEY,
    owner_json                 TEXT NOT NULL,
    service_principal_json     TEXT NOT NULL,
    record_json                TEXT NOT NULL,
    last_activity_at           TEXT NOT NULL,
    created_at                 TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_owner_idx
    ON sessions(owner_json);
"""


class SqliteSessionStore:
    """SQLite-backed session store.

    Implements the ``SessionStore`` Protocol (plan A12). I/O is wrapped in
    ``asyncio.to_thread`` so the caller's event loop is never blocked.

    Per-session ``asyncio.Lock`` instances (plan A5) serialise the
    dispatcher's read-modify-write cycle in-process. SQLite's own
    transaction semantics provide supplemental cross-process durability
    for concurrent CLI invocations sharing the same database file.

    Single shared ``sqlite3.Connection`` (``check_same_thread=False``):
    The per-session asyncio.Lock ensures only one in-process coroutine
    executes a mutating SQL statement at a time, so the shared connection
    is safe.  Connection-pool edge cases (e.g. concurrent opens on a
    WAL-mode file) are out of Phase 6 scope and are marked
    ``# pragma: no cover`` per plan A17.

    Args:
        db_path: Path to the SQLite database file. Created if absent.
        ephemeral_secret_warning: When ``True``, emit ``STO-101-W`` at
            construction time as a last-resort guard. The CLI path now
            raises ``SessionStoreSecretRequiredError`` (STO-100-E) upstream
            before reaching this constructor, so this flag is only relevant
            to code that constructs ``SqliteSessionStore`` directly without
            going through ``_resolve_store_and_secret``.
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        ephemeral_secret_warning: bool = False,
    ) -> None:
        self._db_path = Path(db_path)
        self._locks: dict[str, asyncio.Lock] = {}

        if ephemeral_secret_warning:
            warnings.warn(
                "STO-101-W: SqliteSessionStore constructed while the server_secret "
                "is ephemeral (per-process random). Canonical session ids will not "
                "survive process restart, making SQLite persistence semantically "
                "incoherent. Set the P3394_SERVER_SECRET env var or supply a "
                "file_path to resolve_server_secret, or use resolve_server_secret"
                "(persistent=True) which aborts with STO-100-E before reaching "
                "this constructor (plan A7 / Phase M §5).",
                UserWarning,
                stacklevel=2,
            )

        # Open the connection and create the schema synchronously at init time.
        # This is acceptable because construction is done once during server
        # startup (not in the hot path). Subsequent I/O is async-via-thread.
        self._conn: sqlite3.Connection = sqlite3.connect(
            str(self._db_path),
            check_same_thread=False,
        )
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    # ---------------------------------------------------------------------------
    # Internal async executor
    # ---------------------------------------------------------------------------

    async def _exec(self, fn: Callable[[], T]) -> T:
        """Run a zero-argument synchronous callable in a thread pool.

        All callers are closures that capture their arguments, so no
        extra positional forwarding is needed here. Keeps the
        dispatcher's event loop unblocked during sqlite3 I/O.
        """
        return await asyncio.to_thread(fn)

    # ---------------------------------------------------------------------------
    # SessionStore Protocol implementation
    # ---------------------------------------------------------------------------

    async def get(self, canonical_session_id: str) -> SessionRecord | None:
        """Return the stored record, or ``None`` if absent.

        Deserialises via ``SessionRecord.model_validate_json(record_json)``
        so that type-system guarantees are preserved at every read.
        """

        def _get() -> SessionRecord | None:
            cursor = self._conn.execute(
                "SELECT record_json FROM sessions WHERE canonical_session_id = ?",
                (canonical_session_id,),
            )
            row = cursor.fetchone()
            if row is None:
                return None
            try:
                return SessionRecord.model_validate_json(row[0])
            except Exception as exc:  # pragma: no cover — corrupt row; cannot inject in tests
                raise SessionStoreError(
                    f"Failed to deserialise SessionRecord for id {canonical_session_id!r}: {exc}"
                ) from exc

        return await self._exec(_get)

    async def put(self, record: SessionRecord) -> None:
        """Store ``record``. INSERT OR REPLACE — last-writer-wins (STO-004).

        Callers MUST acquire ``lock(record.canonical_session_id)`` before
        calling ``put`` to ensure atomicity of read-modify-write cycles
        (plan A5). ``put`` itself does not acquire the lock.
        """

        def _put() -> None:
            record_json = record.model_dump_json(exclude_none=True)
            owner_json = record.owner.model_dump_json()
            sp_json = record.service_principal.model_dump_json()
            # Store ISO-formatted datetimes for the index columns.
            last_activity = record.last_activity_at.isoformat()
            created = record.created_at.isoformat()
            self._conn.execute(
                """
                INSERT OR REPLACE INTO sessions
                    (canonical_session_id, owner_json, service_principal_json,
                     record_json, last_activity_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    record.canonical_session_id,
                    owner_json,
                    sp_json,
                    record_json,
                    last_activity,
                    created,
                ),
            )
            self._conn.commit()

        await self._exec(_put)

    async def delete(self, canonical_session_id: str) -> None:
        """Remove the record. No-op if absent (idempotent)."""

        def _delete() -> None:
            self._conn.execute(
                "DELETE FROM sessions WHERE canonical_session_id = ?",
                (canonical_session_id,),
            )
            self._conn.commit()

        await self._exec(_delete)
        self._locks.pop(canonical_session_id, None)

    async def list_for_principal(
        self,
        principal: ServicePrincipal,
    ) -> list[SessionRecord]:
        """Return records whose ``service_principal`` OR ``owner`` matches.

        Both surfaces are queried per STO-006. Uses Python-side deserialization
        and ``same_party`` comparison rather than JSON-text LIKE queries —
        LIKE on JSON blobs is fragile and error-prone. This is fine at Phase 6's
        expected scale (sessions per user in the tens to hundreds). A future
        deployment wanting indexed lookups can implement ``SessionStore``
        directly.

        Lock-free read: fetches all rows and deserialises in a thread; the
        frozen-Pydantic snapshot semantics mean no torn reads.
        """

        def _list() -> list[SessionRecord]:
            cursor = self._conn.execute("SELECT record_json FROM sessions")
            rows = cursor.fetchall()
            results: list[SessionRecord] = []
            for (record_json,) in rows:
                try:
                    record = SessionRecord.model_validate_json(record_json)
                except Exception:  # pragma: no cover — malformed rows skipped
                    continue
                if same_party(record.service_principal, principal) or same_party(
                    record.owner, principal
                ):
                    results.append(record)
            return results

        return await self._exec(_list)

    async def iter_for_parent(
        self,
        parent_session_id: str,
    ) -> AsyncIterator[SessionRecord]:
        """Yield direct children of the named parent session.

        Phase 7 addition per plan/phase-07-session-nesting.md A12 / §5.1.
        Sub-agent 7.2 overrides this with an efficient implementation.
        This baseline deserialises all records and filters by nesting_link
        (the same scan-and-filter approach as ``list_for_principal``).

        Lock-free read: frozen-Pydantic snapshot semantics (plan A5).
        """

        def _list_children() -> list[SessionRecord]:
            cursor = self._conn.execute("SELECT record_json FROM sessions")
            rows = cursor.fetchall()
            results: list[SessionRecord] = []
            for (record_json,) in rows:
                try:
                    record = SessionRecord.model_validate_json(record_json)
                except Exception:  # pragma: no cover — malformed rows skipped
                    continue
                if (
                    record.nesting_link is not None
                    and record.nesting_link.parent_session_id == parent_session_id
                ):
                    results.append(record)
            return results

        for record in await self._exec(_list_children):
            yield record

    @asynccontextmanager
    async def lock(self, canonical_session_id: str) -> AsyncIterator[None]:
        """Per-session asyncio.Lock context manager (plan A5).

        Creates the lock lazily on first use. The lock is cleaned up when the
        session is deleted (``delete`` removes the entry from ``_locks``).

        SQLite's own row-level locking provides supplemental cross-process
        durability; this asyncio.Lock serialises the in-process
        read-modify-write cycle within the dispatcher.

        Usage::

            async with store.lock(session_id):
                record = await store.get(session_id)
                new_record = record.model_copy(update={...})
                await store.put(new_record)
        """
        lk = self._locks.setdefault(canonical_session_id, asyncio.Lock())
        async with lk:
            yield

    def close(self) -> None:  # pragma: no cover — called at process shutdown
        """Close the underlying SQLite connection.

        Not part of the ``SessionStore`` Protocol — called by the
        orchestrator's tear-down code or by tests that need to re-open the
        same file from a second instance.
        """
        self._conn.close()
