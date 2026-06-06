"""Multi-issuer JWKS fetcher dispatcher for federated inbound JWT verification.

# Spec: specs/05-security.md §5 Principal-Scoped Access Token
# Plan: plan/phase-13-asymmetric-keys.md §"JWKS fetcher reuse" item 7

This module provides ``JwksDispatch``, a thin wrapper that holds one
``JwksKeyResolver`` per federated issuer and lazily constructs resolvers on
first use.  It is the entry point for the inbound verification path when an
inbound JWT carries ``iss = <peer-channel-id>`` instead of an IdP URL.

## Design decisions

### Lazy construction
Resolvers are created on first ``get_signing_key`` call for an issuer, not at
startup.  This keeps the dispatch table cheap at boot (no network calls) and
defers TLS connection costs to the first real request from each peer.  The
trade-off is that the first request from each peer pays a network RTT; this
is acceptable because the background-refresh task immediately kicks off and
amortises the cost across all subsequent requests.

### Dependency inversion
The constructor accepts a callable ``lookup_federated_trust(issuer) ->
FederatedTrust | None`` rather than a direct reference to
``FilePrincipalMappingRegistry``.  This keeps ``jwks_dispatch.py`` free of a
hard dependency on the registry, simplifying mocking and enabling future
alternative stores.

### Per-issuer algorithm allowlist
The ``get_signing_key`` method returns the ``PyJWK`` object from the issuer's
``JwksKeyResolver``, but enforcement of the per-issuer algorithm allowlist is
the caller's responsibility — it must compare the returned key's algorithm
against ``FederatedTrust.allowed_algorithms`` after calling this method.  The
dispatch layer exposes ``issuer_allowed_algorithms(iss)`` as a convenience so
callers don't need to call ``lookup_federated_trust`` a second time.

The design keeps the dispatcher thin: it resolves keys, not tokens.  Token
validation — including ``alg`` allowlist, ``aud``, ``exp``, ``iss`` checks —
stays in the calling layer (``OAuth2TokenExtractor`` or the chain verifier in
Phase 13 item 9).  Collocating those checks with dispatch would create a
second verification path and break the single-responsibility of ``JwksKeyResolver``.

### Background refresh
``JwksKeyResolver`` already schedules a background refresh at ~80% of the
effective TTL (implemented in Phase 12).  ``JwksDispatch`` does not add a
second scheduling layer — it simply stores the resolved ``FederatedTrust``
alongside each child resolver so callers can access ``allowed_algorithms``
without a second registry lookup.

### Thread / task safety
Child resolvers use ``asyncio.create_task`` internally for background refresh.
``JwksDispatch`` itself is not concurrency-safe at the Python level: a race
between two concurrent ``get_signing_key`` calls for the same previously-unseen
issuer could create two resolvers.  The second one immediately replaces the
first in ``_resolvers``, and the orphaned first one leaks a background task.

To prevent this, ``_ensure_resolver`` uses a per-issuer ``asyncio.Lock``
(stored in ``_resolver_locks``) that serialises resolver creation for each
issuer independently.  Cross-issuer calls proceed concurrently.

## Error codes
  FEDERATED-UNKNOWN-ISS    ``iss`` not in the principal registry's federated_trust index.
                           Code owned by C.3 (errors.py); used as a string here until
                           that module lands.  Raises ``FederatedUnknownIssError``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import TYPE_CHECKING

import jwt

from p3394.adapters.openapi.jwks import JwksKeyResolver
from p3394.logging import AUTH, get_logger

if TYPE_CHECKING:
    import httpx

    from p3394.security.principal_store import FederatedTrust

__all__ = [
    "FederatedUnknownIssError",
    "JwksDispatch",
]

_LOG = get_logger(AUTH)

# C.3 owns FEDERATED-UNKNOWN-ISS in errors.py; used as a string constant until that
# module lands at the checkpoint.
_FEDERATED_UNKNOWN_ISS = "FEDERATED-UNKNOWN-ISS"


# ---------------------------------------------------------------------------
# Error classes
# ---------------------------------------------------------------------------


class FederatedUnknownIssError(Exception):
    """Raised when the JWT ``iss`` is not in the principal registry.

    ``code`` is ``"FEDERATED-UNKNOWN-ISS"``.  ``message`` is a self-describing
    operator-facing string identifying the unknown issuer.
    """

    def __init__(self, iss: str) -> None:
        self.code = _FEDERATED_UNKNOWN_ISS
        self.iss = iss
        super().__init__(
            f"FEDERATED-UNKNOWN-ISS: issuer {iss!r} is not registered in the principal "
            "store's federated_trust index.  Add the peer via 'fone principals add "
            "--federated' before accepting its self-signed JWTs."
        )


# ---------------------------------------------------------------------------
# JwksDispatch
# ---------------------------------------------------------------------------


class JwksDispatch:
    """Multi-issuer JWKS dispatcher that lazily constructs per-issuer resolvers.

    One ``JwksDispatch`` per server; typically constructed once at adapter
    startup and closed at shutdown.  Each distinct federated issuer gets its
    own ``JwksKeyResolver`` created on first use.

    Args:
        lookup_federated_trust: Callable that maps an issuer string to the
            ``FederatedTrust`` block for that issuer, or ``None`` if the
            issuer is not registered.  The callable is invoked once per new
            issuer; the result is cached for the lifetime of the resolver.
        http_client_factory: Optional callable returning an
            ``httpx.AsyncClient`` for injection in tests.  When ``None``,
            each resolver creates its own TLS-enabled client.  The dispatch
            layer does not own the injected client — it is passed through to
            the child resolver which manages its own lifecycle.

    Lifecycle::

        dispatch = JwksDispatch(lookup_federated_trust=registry.lookup_federated_trust)
        try:
            key = await dispatch.get_signing_key(iss="agent-b", kid="01HXX...")
        finally:
            await dispatch.aclose()
    """

    def __init__(
        self,
        *,
        lookup_federated_trust: Callable[[str], FederatedTrust | None],
        http_client_factory: Callable[[], httpx.AsyncClient] | None = None,
    ) -> None:
        self._lookup = lookup_federated_trust
        self._http_client_factory = http_client_factory

        # Keyed by effective issuer string.
        self._resolvers: dict[str, JwksKeyResolver] = {}
        # Cached FederatedTrust per issuer (set alongside the resolver).
        self._trust: dict[str, FederatedTrust] = {}
        # Per-issuer lock to serialise concurrent resolver-creation races.
        self._resolver_locks: dict[str, asyncio.Lock] = {}
        self._closed = False

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def get_signing_key(self, iss: str, kid: str) -> jwt.PyJWK:
        """Return the ``PyJWK`` for ``(iss, kid)``.

        Lazily constructs the ``JwksKeyResolver`` for *iss* on first call
        using the ``FederatedTrust`` block returned by the registry callable.

        Args:
            iss: JWT ``iss`` claim — the issuer identity string.
            kid: JWT ``kid`` header — the key identifier.

        Returns:
            The ``PyJWK`` for the given ``(iss, kid)`` pair.

        Raises:
            FederatedUnknownIssError: *iss* not in the principal registry.
            JwksFetchError:           JWKS-KID-MISS / JWKS-FETCH-FAIL / JWKS-EMPTY.
            JwksPinMismatchError:     Document hash != configured pin.
        """
        resolver = await self._ensure_resolver(iss)
        return await resolver.get_key(kid)

    def issuer_allowed_algorithms(self, iss: str) -> list[str]:
        """Return the per-issuer algorithm allowlist for *iss*.

        The issuer MUST have been seen by at least one prior ``get_signing_key``
        call (so the resolver and trust block are cached).

        Args:
            iss: JWT ``iss`` claim for a previously-resolved issuer.

        Returns:
            The ``FederatedTrust.allowed_algorithms`` list for *iss*.

        Raises:
            FederatedUnknownIssError: *iss* has never been resolved (no cache entry).
        """
        if iss not in self._trust:
            # Either the issuer was never seen, or it was an unknown iss.
            raise FederatedUnknownIssError(iss)
        return self._trust[iss].allowed_algorithms

    async def aclose(self) -> None:
        """Cancel all background refresh tasks and release all HTTP clients.

        Must be called before discarding the dispatcher to avoid task leaks.
        Safe to call multiple times (idempotent after first call).
        """
        self._closed = True
        resolvers = list(self._resolvers.values())
        self._resolvers.clear()
        self._trust.clear()
        self._resolver_locks.clear()

        for resolver in resolvers:
            try:
                await resolver.aclose()
            except Exception as exc:  # noqa: BLE001
                _LOG.warning("JwksDispatch: error closing resolver: %s", exc)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _get_or_create_lock(self, iss: str) -> asyncio.Lock:
        """Return the per-issuer lock, creating it if absent."""
        if iss not in self._resolver_locks:
            self._resolver_locks[iss] = asyncio.Lock()
        return self._resolver_locks[iss]

    async def _ensure_resolver(self, iss: str) -> JwksKeyResolver:
        """Return the cached resolver for *iss*, creating it if needed.

        Per-issuer locking ensures that concurrent first-calls for the same
        issuer do not create duplicate resolvers.
        """
        # Fast path: resolver already exists.
        if iss in self._resolvers:
            return self._resolvers[iss]

        lock = self._get_or_create_lock(iss)
        async with lock:
            # Double-checked locking: another coroutine may have created the
            # resolver while we waited for the lock.
            if iss in self._resolvers:
                return self._resolvers[iss]

            trust = self._lookup(iss)
            if trust is None:
                _LOG.warning(
                    "JwksDispatch: unknown federated issuer %r — "
                    "not in principal registry",
                    iss,
                )
                raise FederatedUnknownIssError(iss)

            http_client = self._http_client_factory() if self._http_client_factory else None
            resolver = JwksKeyResolver(
                trust.jwks_url,
                jwks_pin_sha256=trust.jwks_pin_sha256,
                http_client=http_client,
            )
            self._resolvers[iss] = resolver
            self._trust[iss] = trust
            _LOG.info(
                "JwksDispatch: created resolver for issuer=%r jwks_url=%r",
                iss,
                trust.jwks_url,
            )
            return resolver
