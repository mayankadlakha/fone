"""Per-source-IP token bucket rate limiter for the auth failure path (Phase M §6, Step 10).

This module protects the inbound auth path from CPU exhaustion caused by a flood
of garbage tokens from a single source.  JWT signature verification, JWKS lookup,
and API-key comparison are all CPU-bound operations; an attacker sending thousands
of invalid tokens per second can pin a core before the payload ever reaches
application logic.

**Scope — what this rate limiter does and does not do**

- It fires **only on auth failures**.  Successful authentications do not consume
  a token and are not counted.  The goal is to throttle attackers, not legitimate
  clients.
- It is **not** a replacement for per-``client``-relationship rate limiting
  (declared under ``manifest.constraints.rate_limit``; that is still
  unimplemented and explicitly out of scope here).
- It is **not** a replacement for general HTTP rate limiting at a load balancer
  or reverse proxy.  It is a CPU-protection circuit at the auth layer only.

**Header trust and source IP resolution**

The source IP used for bucket selection is determined as follows:

- When the immediate peer IP of the connection is in the operator-configured
  ``trusted_proxy_cidr`` list (the same field used by Step 8 mTLS header
  fallback), the **leftmost entry of the X-Forwarded-For header** is used as
  the source IP.  This avoids penalising the load balancer instead of the real
  attacker.
- When the immediate peer IP is *not* in ``trusted_proxy_cidr`` (or no CIDR
  list is configured), the **immediate peer IP** is used directly.

CRITICAL: an attacker that is *not* behind a trusted proxy MUST NOT be able to
spoof the source by injecting an X-Forwarded-For header.  The implementation
enforces this by only honouring X-Forwarded-For when the peer IP is in the
trusted CIDR list.  Misconfiguring ``trusted_proxy_cidr`` (e.g. by including
0.0.0.0/0) defeats this protection — document prominently and validate at
construction time.

**Thread safety**

All mutable state is protected by a single ``asyncio.Lock`` (the FastAPI app
stack is async throughout; a threading lock would block the event loop).

**Bucket parameters and eviction**

The bucket is a leaky-token-bucket:
  - ``burst_capacity`` tokens available at the start.
  - On each *failed* auth, one token is consumed.
  - Tokens refill continuously via elapsed-time math (no background tick needed).
    Refill rate = ``burst_capacity / refill_period_seconds`` tokens/second.
  - When the bucket is empty, ``should_allow`` returns ``False`` (429).
  - Successful auths do NOT consume a token.

LRU-style eviction caps the dict at ``max_tracked_ips`` entries.  On overflow,
the oldest-touched entries are evicted first.  This caps memory under attack.

Plan: plan/phase-m-auth-uplift.md §6 (Step 10).
Spec: specs/02-channel-and-channel-adapter.md §2 (channel adapter constraints).
"""

from __future__ import annotations

import asyncio
import ipaddress
import math
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from p3394.logging import AUTH, get_logger

if TYPE_CHECKING:
    pass

__all__ = [
    "AuthFailureRateLimiter",
    "AuthFailureRateLimitSpec",
]

logger = get_logger(AUTH)


# ---------------------------------------------------------------------------
# Config spec (mirrors the Pydantic model in manifest.models — defined here
# as a plain dataclass so this module has NO manifest dependency at import
# time; the Pydantic model in manifest/models.py references this only by
# name, not by import).
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AuthFailureRateLimitSpec:
    """Runtime configuration for the auth-failure token bucket.

    All fields have safe defaults so the limiter works out-of-the-box.

    Attributes:
        burst_capacity: Maximum number of auth failures allowed in a burst
            before a 429 is returned.  Must be >= 1.
        refill_period_seconds: Time (in seconds) over which the bucket fully
            refills from empty to ``burst_capacity``.  Must be > 0.
        max_tracked_ips: Maximum number of distinct source IPs tracked before
            eviction kicks in.  Must be >= 100.
        enabled: Kill-switch — when False the limiter short-circuits to allow
            every request regardless of failure count.  Intended for CI
            environments or synthetic-load tests.
        trusted_proxy_cidr: List of CIDR strings (e.g. ``["10.0.0.0/8"]``)
            whose connection-peer IPs indicate that X-Forwarded-For should be
            trusted for source-IP determination.
    """

    burst_capacity: int = 50
    refill_period_seconds: float = 10.0
    max_tracked_ips: int = 10_000
    enabled: bool = True
    trusted_proxy_cidr: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.burst_capacity < 1:
            raise ValueError(
                f"AuthFailureRateLimitSpec.burst_capacity must be >= 1; "
                f"got {self.burst_capacity}"
            )
        if self.refill_period_seconds <= 0:
            raise ValueError(
                f"AuthFailureRateLimitSpec.refill_period_seconds must be > 0; "
                f"got {self.refill_period_seconds}"
            )
        if self.max_tracked_ips < 100:
            raise ValueError(
                f"AuthFailureRateLimitSpec.max_tracked_ips must be >= 100; "
                f"got {self.max_tracked_ips}"
            )


# ---------------------------------------------------------------------------
# Internal bucket state
# ---------------------------------------------------------------------------


@dataclass
class _Bucket:
    """Token bucket state for a single source IP.

    tokens: Current token count (float, >= 0, <= burst_capacity).
    last_refill_ts: Monotonic timestamp of the last refill computation.
    last_seen_ts: Wall-clock timestamp of the last access; used for LRU eviction.
    """

    tokens: float
    last_refill_ts: float
    last_seen_ts: float


# ---------------------------------------------------------------------------
# AuthFailureRateLimiter
# ---------------------------------------------------------------------------


class AuthFailureRateLimiter:
    """Per-source-IP token bucket rate limiter for the inbound auth failure path.

    Usage::

        limiter = AuthFailureRateLimiter(spec)

        # Before any auth work:
        ip = limiter.resolve_source_ip(request)
        if not await limiter.should_allow(ip):
            # Return 429 with Retry-After header.
            retry_after = limiter.retry_after_seconds(ip)
            ...

        # After auth runs and fails:
        await limiter.record_failure(ip)

    The ``should_allow`` / ``record_failure`` separation is intentional:
    ``should_allow`` is called *before* the expensive verification work;
    ``record_failure`` is called *after* verification determines the token was
    invalid.  Successful auths do NOT call ``record_failure``.

    Thread-safety: all state mutations are serialised through ``self._lock``
    (``asyncio.Lock``).

    Plan: plan/phase-m-auth-uplift.md §6 Step 10 Deliverable A.
    """

    def __init__(self, spec: AuthFailureRateLimitSpec | None = None) -> None:
        """Initialise the limiter with the given spec (or safe defaults).

        Args:
            spec: Rate-limit configuration.  When ``None``, the safe default
                spec is used (50 failures / 10 s, 10 000-IP cap).
        """
        self._spec = spec or AuthFailureRateLimitSpec()
        # Ordered dict preserves insertion order; oldest-inserted == LRU target.
        # Use a plain dict (Python 3.7+ guarantees insertion order).
        self._buckets: dict[str, _Bucket] = {}
        self._lock: asyncio.Lock = asyncio.Lock()
        self._parsed_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = (
            self._parse_cidrs()
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def resolve_source_ip(self, request: object) -> str:
        """Determine the effective source IP for rate-limit purposes.

        When the immediate connection peer is in ``trusted_proxy_cidr``, the
        leftmost entry of ``X-Forwarded-For`` is used (the original client IP
        as asserted by the proxy chain).  Otherwise, the immediate peer IP is
        used.

        This is **for rate-limit key selection only**.  It has no bearing on
        any auth decision.

        Args:
            request: A Starlette/FastAPI ``Request`` object.

        Returns:
            The effective source IP string (may be an IPv4 or IPv6 address).
        """
        # Starlette Request: request.client is (host, port) | None.
        client = getattr(request, "client", None)
        peer_ip: str = client[0] if (client is not None and client[0]) else "unknown"

        if not self._parsed_cidrs:
            return peer_ip

        if self._is_trusted_proxy(peer_ip):
            xff = self._get_forwarded_for(request)
            if xff:
                return xff
        return peer_ip

    async def should_allow(self, source_ip: str) -> bool:
        """Check whether the source IP has tokens remaining in its bucket.

        This is called BEFORE auth verification.  It does NOT consume a token —
        ``record_failure`` consumes a token after verification determines the
        credentials are invalid.

        Args:
            source_ip: The effective source IP (from ``resolve_source_ip``).

        Returns:
            ``True`` when the request may proceed; ``False`` when the bucket is
            empty and the caller should return HTTP 429.
        """
        if not self._spec.enabled:
            return True

        async with self._lock:
            bucket = self._get_or_create_bucket(source_ip)
            self._refill(bucket)
            # Touch the LRU timestamp.
            bucket.last_seen_ts = time.monotonic()
            return bucket.tokens >= 1.0

    async def record_failure(self, source_ip: str) -> None:
        """Consume one token from the bucket for a failed auth attempt.

        Called AFTER auth verification determines the credentials are invalid.
        Successful auths MUST NOT call this method.

        If the bucket is already at 0.0 (already rate-limited), the count is
        not decremented below 0 — floor at 0.

        Args:
            source_ip: The effective source IP (from ``resolve_source_ip``).
        """
        if not self._spec.enabled:
            return

        async with self._lock:
            bucket = self._get_or_create_bucket(source_ip)
            self._refill(bucket)
            bucket.tokens = max(0.0, bucket.tokens - 1.0)
            bucket.last_seen_ts = time.monotonic()

    def retry_after_seconds(self, source_ip: str) -> int:
        """Return the integer seconds until the bucket has at least one token.

        This is called synchronously after ``should_allow`` returns ``False``,
        so the lock is not held.  The estimate is computed from the last-known
        bucket state; it may be slightly stale if concurrent failures are in
        flight, but ``Retry-After`` is advisory by nature.

        The returned value is always >= 1 (never 0, which could mislead the
        client into retrying immediately).

        Args:
            source_ip: The effective source IP.

        Returns:
            Integer seconds until the next token is available.
        """
        bucket = self._buckets.get(source_ip)
        if bucket is None or bucket.tokens >= 1.0:
            return 1

        # Tokens needed to reach 1.0 from current level.
        deficit = 1.0 - bucket.tokens
        refill_rate = self._spec.burst_capacity / self._spec.refill_period_seconds
        seconds_needed = deficit / refill_rate
        return max(1, math.ceil(seconds_needed))

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _parse_cidrs(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """Parse the trusted_proxy_cidr strings into network objects."""
        result: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for cidr_str in self._spec.trusted_proxy_cidr:
            try:
                result.append(ipaddress.ip_network(cidr_str, strict=False))
            except ValueError:
                logger.warning(
                    "AuthFailureRateLimiter: could not parse trusted_proxy_cidr %r — skipped",
                    cidr_str,
                )
        return result

    def _is_trusted_proxy(self, ip_str: str) -> bool:
        """Return True when ``ip_str`` is within a trusted-proxy CIDR."""
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(addr in net for net in self._parsed_cidrs)

    @staticmethod
    def _get_forwarded_for(request: object) -> str | None:
        """Extract the leftmost entry from X-Forwarded-For (if present)."""
        headers = getattr(request, "headers", None)
        if headers is None:
            return None
        xff: str | None = None
        try:
            xff = headers.get("x-forwarded-for")
        except Exception:  # noqa: BLE001
            return None
        if not xff:
            return None
        # X-Forwarded-For: client, proxy1, proxy2 — leftmost is the originating client.
        leftmost = xff.split(",", 1)[0].strip()
        return leftmost or None

    def _get_or_create_bucket(self, source_ip: str) -> _Bucket:
        """Return the existing bucket or create a new full one.

        Evicts the oldest-seen entry when the dict is at capacity (LRU).
        Must be called with ``self._lock`` held.
        """
        now_mono = time.monotonic()
        now_wall = time.monotonic()  # same value used for both ts fields

        bucket = self._buckets.get(source_ip)
        if bucket is not None:
            return bucket

        # Evict when at capacity before inserting.
        if len(self._buckets) >= self._spec.max_tracked_ips:
            self._evict_oldest()

        new_bucket = _Bucket(
            tokens=float(self._spec.burst_capacity),
            last_refill_ts=now_mono,
            last_seen_ts=now_wall,
        )
        self._buckets[source_ip] = new_bucket
        return new_bucket

    def _evict_oldest(self) -> None:
        """Remove the entry with the smallest (oldest) ``last_seen_ts``.

        Must be called with ``self._lock`` held.
        """
        if not self._buckets:
            return
        oldest_key = min(self._buckets, key=lambda k: self._buckets[k].last_seen_ts)
        del self._buckets[oldest_key]

    def _refill(self, bucket: _Bucket) -> None:
        """Update ``bucket.tokens`` based on elapsed time since last refill.

        Refill rate = ``burst_capacity / refill_period_seconds`` tokens/second.
        Tokens are capped at ``burst_capacity``.

        Must be called with ``self._lock`` held.
        """
        now = time.monotonic()
        elapsed = now - bucket.last_refill_ts
        if elapsed <= 0:
            return
        refill_rate = self._spec.burst_capacity / self._spec.refill_period_seconds
        added = elapsed * refill_rate
        bucket.tokens = min(float(self._spec.burst_capacity), bucket.tokens + added)
        bucket.last_refill_ts = now
