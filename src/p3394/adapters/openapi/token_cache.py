"""In-process LRU token cache for outbound bearer credentials.

# Plan: plan/phase-12-auth-uplift.md §5 (Token cache), §X (Agent isolation)
# Plan: plan/phase-13-asymmetric-keys.md §7 (Token cache widening, item 4)

## Design

The cache stores resolved plaintext secrets keyed by
``(alias, channel, audience, signing_channel_kid)`` so that repeated
outbound calls to the same peer bypass the secret-backend roundtrip
(keyring, sealed-file, env lookup).

``signing_channel_kid`` is either ``None`` (non-private_key_jwt entries,
i.e. bearer/API-key/mTLS modes) or a ``"<signing_channel>:<kid>"`` string
(private_key_jwt mode, uniquely identifying which channel and key signed
the assertion).  The ``None`` slot is backward-compatible with Phase 12
entries: existing call sites that pass three positional arguments still work
because ``signing_channel_kid`` defaults to ``None``.

**Memory only — never persisted to disk.**  This invariant is non-negotiable per
§X agent-isolation: the wallet's ``secret_ref`` indirection is the broker-ready
seam, and a disk cache would hand the agent a long-lived cleartext copy that
bypasses the broker.  No ``open()``, no ``Path.write_*``, no SQLite in this module.

## TTL

Two TTL regimes, split by ``signing_channel_kid``:

**Non-signed (``signing_channel_kid is None``) — Phase 12 behaviour:**

For tokens with a JWT ``exp`` claim::

    ttl = min(exp - now - 60s,  30 min)

- The 60-second cushion ensures the recipient sees a non-expired token even
  accounting for clock skew and network latency.
- If ``exp - now - 60s`` is negative (token expires in under a minute), the
  token is **not cached** (returns immediately with a zero/negative TTL).
- Opaque bearers / API keys with no ``exp``: TTL defaults to
  ``DEFAULT_TTL_SECONDS`` (30 minutes).

**Signed (``signing_channel_kid`` is non-None) — Phase 13 signed-JWT regime:**

The assertion has a short default lifetime (60 seconds per spec) so caching
it for 30 minutes would be absurd::

    ttl = min(exp - now - 5s,  30s)

- The 5-second cushion is chosen to avoid sending an assertion that expires
  between the client and the server (clock skew is bounded at 30s by spec,
  but the cache only keeps the entry for 30s max anyway).
- If ``exp - now - 5s <= 0``, the assertion is **not cached**.
- The 30s ceiling is half the default assertion lifetime (60s); it guarantees
  the cached entry is always replaced well before its window expires.

## Capacity

Soft cap at ``MAX_ENTRIES`` (256).  When the cache reaches capacity, the
entry whose expiry is soonest is evicted to make room for the new one.  This
is cheap (one linear scan) and appropriate for small wallets.  Lazy expiry on
read also runs before every ``get``, so dead entries are removed on access.

## Async safety and lock discipline (R1 avoidance)

A single ``asyncio.Lock`` serialises all ``get`` and ``set`` operations.
This is a coarse lock; at the expected entry count (small wallet) it is not a
bottleneck.

**CRITICAL — do not sign inside the lock.**  The caller (outbound.py) must
follow the read-release-sign-write pattern::

    1. Acquire lock, read cache → release lock.
    2. If miss: call ``await signer.sign(...)`` *outside* the lock.
    3. Acquire lock, insert result → release lock.

Holding the lock across an ``await signer.sign(...)`` call would block every
other coroutine that needs a different cache entry, creating artificial
contention under concurrent outbound calls (R1 risk).  This module does not
call any signer; it is the caller's responsibility to obey the discipline.
The pattern is safe because ``set`` is idempotent: if two coroutines race on
the same key after a miss, the second write simply overwrites the first with
an equivalent value (same peer, same key, same token — no double-sign harm).

## Cache key

``(alias, channel, audience, signing_channel_kid)`` as specified so a future
broker can intercept by the same key without touching call sites.

## Logging

Cache hits and misses are logged at DEBUG under ``p3394.adapter.openapi``.
Token material is NEVER logged at any level.

Spec: specs/05-security.md §X (agent isolation)
Plan: plan/phase-12-auth-uplift.md §5, §X
Plan: plan/phase-13-asymmetric-keys.md §7 (item 4)
"""

from __future__ import annotations

import asyncio
import time
from typing import TYPE_CHECKING

from p3394.logging import ADAPTER_OPENAPI, get_logger

if TYPE_CHECKING:
    pass

__all__ = [
    "TokenCache",
]

_LOG = get_logger(ADAPTER_OPENAPI)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# TTL for non-signed tokens that carry no ``exp`` claim (opaque bearers, API keys).
# 30 minutes matches the overall cap to keep the two paths consistent.
DEFAULT_TTL_SECONDS: int = 1800  # 30 min

# Hard upper bound on TTL for non-signed JWT entries (opaque/bearer/API-key).
_MAX_TTL_SECONDS: int = 1800  # 30 min

# For non-signed JWT entries: number of seconds before ``exp`` at which a JWT
# is considered too close to expiry to be worth caching.
_EXP_MARGIN_SECONDS: int = 60

# For signed-JWT entries (private_key_jwt): short assertion lifetimes need a
# tighter margin and a much lower TTL ceiling.
_SIGNED_EXP_MARGIN_SECONDS: int = 5
_SIGNED_MAX_TTL_SECONDS: int = 30  # 30s — half the 60s default assertion TTL

# Soft capacity cap.  When at capacity, the soonest-expiring entry is evicted.
MAX_ENTRIES: int = 256

# ---------------------------------------------------------------------------
# Cache entry (internal)
# ---------------------------------------------------------------------------

# Cache key: (alias, channel, audience, signing_channel_kid)
# signing_channel_kid is None for non-private_key_jwt entries; for
# private_key_jwt entries it is "<signing_channel>:<kid>".
_CacheKey = tuple[str, str, str, str | None]


class _CacheEntry:
    """Internal record stored for each cache key."""

    __slots__ = ("secret", "expires_at")

    def __init__(self, secret: str, expires_at: float) -> None:
        # ``secret`` is the resolved plaintext credential string.
        # NEVER log or repr this value.
        self.secret = secret
        # Absolute monotonic timestamp (``time.monotonic()``) after which
        # this entry is stale and must be discarded.
        self.expires_at = expires_at


# ---------------------------------------------------------------------------
# TokenCache
# ---------------------------------------------------------------------------


class TokenCache:
    """In-process LRU-ish token cache for outbound bearer credentials.

    Instantiate once per process (or once per ``OpenApiOutboundClient``
    lifecycle; the default singleton is ``_GLOBAL_CACHE``).

    Thread and async safety: a single ``asyncio.Lock`` guards all state
    mutations.  The lock is created lazily on first use so the cache can be
    constructed synchronously before the event loop starts.

    Lock discipline (R1 avoidance):
        The caller MUST NOT hold this lock across an ``await signer.sign(...)``
        call.  The correct pattern is: read under lock, release, sign, write
        under lock.  See module docstring for details.

    Example usage (non-signed)::

        cache = TokenCache()
        secret = await cache.get("agent-b", "agent-b-public", "agent-b-public")
        if secret is None:
            secret = await resolve_secret(...)
            await cache.set(
                "agent-b", "agent-b-public", "agent-b-public",
                secret=secret,
                exp=jwt_exp_timestamp,   # float | None
            )

    Example usage (signed — private_key_jwt)::

        kid_key = "agent-a-public:01HXX..."
        secret = await cache.get(
            "agent-b", "agent-b-public", "agent-b-public",
            signing_channel_kid=kid_key,
        )
        if secret is None:
            # sign OUTSIDE the lock (R1 discipline)
            jwt_str = await signer.sign(claims)
            await cache.set(
                "agent-b", "agent-b-public", "agent-b-public",
                secret=jwt_str,
                exp=claims["exp"],
                signing_channel_kid=kid_key,
            )
    """

    def __init__(
        self,
        *,
        default_ttl_seconds: int = DEFAULT_TTL_SECONDS,
        max_entries: int = MAX_ENTRIES,
    ) -> None:
        """
        Args:
            default_ttl_seconds: TTL for tokens that carry no ``exp`` claim.
                Default 1800 (30 minutes).
            max_entries: Soft capacity cap.  When reached, the soonest-expiring
                entry is evicted before inserting the new one.  Default 256.
        """
        self._default_ttl: int = default_ttl_seconds
        self._max_entries: int = max_entries
        self._store: dict[_CacheKey, _CacheEntry] = {}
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

    async def get(
        self,
        alias: str,
        channel: str,
        audience: str,
        signing_channel_kid: str | None = None,
    ) -> str | None:
        """Return the cached secret for the key tuple, or None.

        A cache hit removes the entry if it has already expired (lazy eviction).
        Token material is never emitted to logs.

        Args:
            alias: Wallet alias (e.g. ``"agent-b"``).
            channel: Channel id (e.g. ``"agent-b-public"``).
            audience: Audience string (e.g. ``"agent-b-public"``).
            signing_channel_kid: For ``private_key_jwt`` entries, the string
                ``"<signing_channel>:<kid>"``.  ``None`` for all other auth
                kinds (backward-compatible with Phase 12 call sites).

        Returns:
            The plaintext secret string if cached and non-expired, else None.
        """
        key: _CacheKey = (alias, channel, audience, signing_channel_kid)
        async with self._get_lock():
            entry = self._store.get(key)
            if entry is None:
                _LOG.debug(
                    "token-cache miss: alias=%r channel=%r audience=%r kid=%r",
                    alias,
                    channel,
                    audience,
                    signing_channel_kid,
                )
                return None
            if time.monotonic() >= entry.expires_at:
                # Lazy expiry: the entry is stale — remove and report miss.
                del self._store[key]
                _LOG.debug(
                    "token-cache expired (lazy evict): alias=%r channel=%r "
                    "audience=%r kid=%r",
                    alias,
                    channel,
                    audience,
                    signing_channel_kid,
                )
                return None
            _LOG.debug(
                "token-cache hit: alias=%r channel=%r audience=%r kid=%r",
                alias,
                channel,
                audience,
                signing_channel_kid,
            )
            return entry.secret

    async def set(
        self,
        alias: str,
        channel: str,
        audience: str,
        *,
        secret: str,
        exp: float | None = None,
        signing_channel_kid: str | None = None,
    ) -> bool:
        """Store ``secret`` for the key tuple.

        Args:
            alias: Wallet alias.
            channel: Channel id.
            audience: Audience string.
            secret: The resolved plaintext secret.  MUST NOT be logged.
            exp: Unix-epoch ``float`` of the JWT ``exp`` claim, or ``None``
                for opaque tokens without an expiry.

                For **non-signed** entries (``signing_channel_kid is None``):
                    TTL = ``min(exp - now - 60s, 30min)``.  If ≤ 0, not cached.

                For **signed** entries (``signing_channel_kid`` non-None):
                    TTL = ``min(exp - now - 5s, 30s)``.  If ≤ 0, not cached.

                When ``exp=None`` for a signed entry, the DEFAULT_TTL_SECONDS
                is used (unusual; callers should always supply ``exp`` for JWTs).

            signing_channel_kid: ``"<signing_channel>:<kid>"`` for
                ``private_key_jwt`` entries; ``None`` otherwise.

        Returns:
            ``True`` if the secret was stored, ``False`` if it was not cached
            (e.g. the token was already too close to expiry to be worth it).

        Note:
            Callers MUST NOT hold any other lock around this call when the
            secret was produced by an async signer.  Sign outside all locks;
            call ``set`` after signing.  See module docstring (R1 discipline).
        """
        now = time.time()
        now_monotonic = time.monotonic()

        if exp is not None:
            if signing_channel_kid is not None:
                # Signed-JWT regime: narrow margin, narrow ceiling.
                ttl_wall = exp - now - _SIGNED_EXP_MARGIN_SECONDS
                max_ttl = float(_SIGNED_MAX_TTL_SECONDS)
            else:
                # Non-signed regime: Phase 12 behaviour.
                ttl_wall = exp - now - _EXP_MARGIN_SECONDS
                max_ttl = float(_MAX_TTL_SECONDS)

            if ttl_wall <= 0:
                # Token already too close to expiry — don't cache.
                _LOG.debug(
                    "token-cache: skipping set — token too close to expiry: "
                    "alias=%r channel=%r audience=%r kid=%r ttl_computed=%.1fs",
                    alias,
                    channel,
                    audience,
                    signing_channel_kid,
                    ttl_wall,
                )
                return False
            ttl = min(ttl_wall, max_ttl)
        else:
            ttl = float(self._default_ttl)

        expires_at = now_monotonic + ttl
        key: _CacheKey = (alias, channel, audience, signing_channel_kid)

        async with self._get_lock():
            # Evict expired entries before checking capacity.
            self._evict_expired_locked(now_monotonic)

            # If still at capacity, evict the soonest-expiring entry.
            if len(self._store) >= self._max_entries and key not in self._store:
                self._evict_soonest_locked()

            self._store[key] = _CacheEntry(secret=secret, expires_at=expires_at)
            _LOG.debug(
                "token-cache stored: alias=%r channel=%r audience=%r kid=%r ttl=%.1fs",
                alias,
                channel,
                audience,
                signing_channel_kid,
                ttl,
            )
        return True

    async def invalidate(
        self,
        alias: str,
        channel: str,
        audience: str,
        signing_channel_kid: str | None = None,
    ) -> None:
        """Remove a single cache entry (e.g. after a 401 response).

        No-op if the key is not present.

        Args:
            alias: Wallet alias.
            channel: Channel id.
            audience: Audience string.
            signing_channel_kid: ``"<signing_channel>:<kid>"`` for signed
                entries; ``None`` for non-signed entries.
        """
        key: _CacheKey = (alias, channel, audience, signing_channel_kid)
        async with self._get_lock():
            self._store.pop(key, None)
            _LOG.debug(
                "token-cache invalidated: alias=%r channel=%r audience=%r kid=%r",
                alias,
                channel,
                audience,
                signing_channel_kid,
            )

    async def clear(self) -> None:
        """Remove all entries (e.g. on process shutdown or test teardown)."""
        async with self._get_lock():
            self._store.clear()

    def size(self) -> int:
        """Return the current number of entries (not async-safe for tests; read-only)."""
        return len(self._store)

    # ------------------------------------------------------------------
    # Internal helpers (caller must hold the lock)
    # ------------------------------------------------------------------

    def _evict_expired_locked(self, now_monotonic: float) -> None:
        """Remove all entries whose ``expires_at`` has passed."""
        expired = [k for k, v in self._store.items() if now_monotonic >= v.expires_at]
        for k in expired:
            del self._store[k]

    def _evict_soonest_locked(self) -> None:
        """Remove the entry with the smallest ``expires_at`` to free one slot."""
        if not self._store:
            return
        soonest_key = min(self._store, key=lambda k: self._store[k].expires_at)
        del self._store[soonest_key]


# ---------------------------------------------------------------------------
# Process-global default instance
# ---------------------------------------------------------------------------

#: Process-wide default ``TokenCache``.  Import and use this in
#: ``build_authenticator_from_channel`` so all outbound calls share one cache.
#: Tests that need isolation should construct their own ``TokenCache()``.
_GLOBAL_CACHE: TokenCache = TokenCache()
