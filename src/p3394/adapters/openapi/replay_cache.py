"""In-process JTI replay-protection cache for inbound JWT assertions.

# Plan: plan/phase-13-asymmetric-keys.md §8 (Replay protection, item 8)

## Design

The replay cache prevents an attacker from replaying a captured JWT assertion
within its validity window.  It is keyed by ``(iss, jti)`` and stores the
``exp`` epoch second for each entry.

**Per-issuer scoping.** ``(iss=A, jti=X)`` and ``(iss=B, jti=X)`` are
distinct entries — the same ``jti`` from two different issuers does not
collide.  This matches the claim space for ``jti``: RFC 7519 §4.1.7 makes
``jti`` unique *within an issuer's namespace*, not globally.

**Memory only — never persisted.** Per the Phase 13 decision (see plan §8,
"Out of scope" → "Persistent jti cache"): the in-memory store is the correct
tradeoff for the current threat model.  On server restart, the cache is empty;
a ``jti`` issued just before restart and replayed just after is accepted once
(within its ``exp`` window, before any other entry triggers eviction).  The
acceptable risk window is bounded by the assertion TTL (60s default); a
persistent store would require a broker-level durable backend (flagged as a
prerequisite for production; see plan §OOS).

## Eviction

Lazy scan on every ``check_and_record`` call: remove all entries whose ``exp``
is in the past before checking or inserting.  The cache is expected to be
small (all currently-valid JWTs — at 60s TTL and moderate request rates this
is hundreds of entries at most).  The linear scan is O(n) but ``n`` is tiny
compared to any I/O cost.

If the entry count would exceed ``MAX_ENTRIES`` after lazy eviction, the entry
with the lowest ``exp`` (soonest to expire) is additionally evicted to keep
the store bounded.  ``MAX_ENTRIES = 8192`` is a safety net, not a sizing
target; it is documented explicitly so a future operator deploying a
high-throughput server can tune or replace this cache.

## Async safety

A single ``asyncio.Lock`` serialises all ``check_and_record`` calls.  The
check-and-record operation is atomic under the lock: no two coroutines can
simultaneously observe a miss and both succeed; exactly one records and
returns ``True``; the other sees the entry and returns ``False``.

## Logging

Replay events are logged at WARNING on ``p3394.auth`` (high-signal; must
not be muted at default configuration).  Normal ``True`` outcomes are logged
at DEBUG.  The ``jti`` value is logged (it is a nonce, not a secret); the
JWT payload claims are never logged.

Spec: specs/05-security.md §8 (Replay protection)
Plan: plan/phase-13-asymmetric-keys.md §8 (item 8)
"""

from __future__ import annotations

import asyncio
import time

from p3394.logging import AUTH, get_logger

__all__ = [
    "JtiReplayCache",
]

_LOG = get_logger(AUTH)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Safety-net upper bound on stored entries.  Not a sizing target — the
# expected population is "all valid JWTs currently in flight" which is
# O(hundreds) at normal assertion TTLs.  Tune upward if a deployment sustains
# very high request rates (e.g., >100 req/s with 60s TTL → ~6000 entries).
MAX_ENTRIES: int = 8192

# ---------------------------------------------------------------------------
# JtiReplayCache
# ---------------------------------------------------------------------------


class JtiReplayCache:
    """In-process, per-process JTI replay-protection cache.

    Keyed by ``(iss, jti)`` → ``exp`` epoch second.  Per-issuer scoping means
    the same ``jti`` value from two different issuers never collides.

    Instantiate once per process (or per server adapter lifecycle) and inject
    into the inbound JWT verifier.

    Example usage::

        replay = JtiReplayCache()

        # Inside the inbound JWT verifier, after signature and exp checks:
        fresh = await replay.check_and_record(iss=claims["iss"],
                                               jti=claims["jti"],
                                               exp=int(claims["exp"]))
        if not fresh:
            raise ReplayDetectedError("JTI-REPLAY")
    """

    def __init__(self, *, max_entries: int = MAX_ENTRIES) -> None:
        """
        Args:
            max_entries: Safety-net upper bound on stored entries.  Default
                8192.  Entries are also evicted by ``exp`` on every call so
                the bound is rarely reached under normal assertion TTLs.
        """
        self._max_entries: int = max_entries
        # Stored shape: (iss, jti) -> exp epoch second.
        self._store: dict[tuple[str, str], int] = {}
        self._lock: asyncio.Lock | None = None

    # ------------------------------------------------------------------
    # Lock (lazy creation — compatible with pre-loop construction)
    # ------------------------------------------------------------------

    def _get_lock(self) -> asyncio.Lock:
        """Return the lock, creating it the first time (within the loop)."""
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def check_and_record(self, iss: str, jti: str, exp: int) -> bool:
        """Check ``(iss, jti)`` for replay and, if fresh, record it.

        The operation is atomic under the internal ``asyncio.Lock``:
        exactly one concurrent caller for a given ``(iss, jti)`` pair
        will receive ``True``; all subsequent callers with the same pair
        receive ``False`` until the entry expires (at ``exp``).

        Lazy eviction runs on every call: all entries whose ``exp`` is in
        the past are removed before the check, so the store is always
        bounded to currently-valid entries (plus the safety-net cap).

        Args:
            iss: JWT ``iss`` claim — the issuer identifier.
            jti: JWT ``jti`` claim — the unique token identifier.
            exp: JWT ``exp`` claim as an integer epoch second.  Entries
                with ``exp ≤ now`` are treated as already expired and are
                never inserted.

        Returns:
            ``True`` if this ``(iss, jti)`` was not previously seen (fresh
            token; recorded for future replay detection).
            ``False`` if this ``(iss, jti)`` is already in the cache
            (replay detected); also logs a WARNING.
        """
        now = int(time.time())

        async with self._get_lock():
            # Step 1: lazy eviction — remove all expired entries.
            self._evict_expired_locked(now)

            key = (iss, jti)

            # Step 2: replay check.
            if key in self._store:
                _LOG.warning(
                    "JTI-REPLAY detected: iss=%r jti=%r exp=%d",
                    iss,
                    jti,
                    exp,
                )
                return False

            # Step 3: guard against inserting an already-expired jti.
            if exp <= now:
                # The token is expired; accept it once (caller has already
                # verified exp — this is a defensive guard), but do NOT store
                # it (nothing to protect against replay once exp has passed).
                _LOG.debug(
                    "jti-replay-cache: not recording already-expired jti: "
                    "iss=%r jti=%r exp=%d",
                    iss,
                    jti,
                    exp,
                )
                return True

            # Step 4: capacity guard — evict soonest-expiring if at the bound.
            if len(self._store) >= self._max_entries:
                self._evict_soonest_locked()

            # Step 5: record the fresh jti.
            self._store[key] = exp
            _LOG.debug(
                "jti-replay-cache recorded: iss=%r jti=%r exp=%d",
                iss,
                jti,
                exp,
            )
            return True

    async def clear(self) -> None:
        """Remove all entries (e.g. on test teardown or graceful shutdown)."""
        async with self._get_lock():
            self._store.clear()

    def size(self) -> int:
        """Return the current number of stored entries (not async-safe; read-only)."""
        return len(self._store)

    # ------------------------------------------------------------------
    # Internal helpers (caller must hold the lock)
    # ------------------------------------------------------------------

    def _evict_expired_locked(self, now: int) -> None:
        """Remove all entries whose ``exp`` is at or before ``now``."""
        expired = [k for k, exp in self._store.items() if exp <= now]
        for k in expired:
            del self._store[k]

    def _evict_soonest_locked(self) -> None:
        """Remove the entry with the smallest ``exp`` to free one slot."""
        if not self._store:
            return
        soonest = min(self._store, key=lambda k: self._store[k])
        del self._store[soonest]
