"""JWKS key resolver for inbound JWT verification in the OpenAPI adapter.

# Plan: plan/phase-m-auth-uplift.md §"Server-side uplift" §4 (JWKS fetcher, OQ-20)

This module provides ``JwksKeyResolver``, an async, TTL-cached resolver that
fetches JSON Web Key Sets from a remote JWKS endpoint and uses them to
verify inbound JWTs signed by a remote issuer.

## Pin semantics — document-hash (SHA-256 of the JWKS JSON response bytes)

We pin the JWKS *document hash* rather than the TLS SPKI of the endpoint.
Rationale: key rotation replaces key material inside the JWKS document,
which changes the document hash and forces the operator to re-pin. TLS
SPKI pinning would survive a key rotation without notice (the cert
fingerprint is unchanged), defeating the pin's purpose for JWKS. Pinning
the document hash means pin = "I expect these specific keys" — which is
exactly the right invariant.

TLS verification is ON with system trust for all JWKS fetches. The
document-hash pin is applied IN ADDITION to TLS, not as a replacement.
A man-in-the-middle that has a valid CA-issued cert for the JWKS host
would still fail the document-hash check if it serves different keys.

The served hash is logged at DEBUG only — it is potential evidence of a
MITM and must not appear in user-visible output (same posture as
``pinning.py``'s SPKI handling).

## Cache behaviour

  - TTL defaults to 600 s (10 min).
  - ``Cache-Control: max-age=N`` headers are honoured: the effective TTL
    is ``min(configured_ttl, max_age)``.
  - ``Cache-Control: no-store`` or ``no-cache`` forces a re-fetch on every
    ``get_key`` call. This is unusual for JWKS endpoints but is documented
    behaviour — ``no-store`` / ``no-cache`` says "don't cache" and we comply.
  - A background task refreshes the keyset at ~80% of the current TTL so
    normal lookups are never blocked waiting for a fetch. Call ``aclose()``
    before dropping the resolver or the background task leaks across tests.

## Error codes

  JWKS-EMPTY         200 response with an empty ``keys`` list.
  JWKS-FETCH-FAIL    Network error or non-200 during a synchronous refresh.
  JWKS-KID-MISS      ``kid`` not found after a forced re-fetch.
  JWKS-PIN-MISMATCH  Document hash does not match the configured pin.

## Lifecycle

Construct one ``JwksKeyResolver`` per ``jwks_url``, share it across
requests for that URL, and call ``aclose()`` during server shutdown. The
``OAuth2TokenExtractor`` accepts an optional resolver; when ``jwks_url``
is set in the ``JwtVerificationKey``, the extractor constructs one and
holds it. The server shutdown path (``OpenApiUvicornRunner.stop()``)
calls ``aclose()`` if the extractor is a ``JwksAwareOAuth2TokenExtractor``.

If constructing the resolver in a context where the singleton pattern is
awkward (e.g. unit tests that spin up many extractors), pass a fresh
resolver per instance and call ``aclose()`` in test teardown. The module
docstring documents this instead of papering over it with a hidden registry.

Imports flow downstream only:
  - stdlib: asyncio, hashlib, logging, time
  - httpx (already in runtime deps)
  - jwt (PyJWT[crypto] — already in runtime deps)
  - p3394.adapters.openapi.errors (JWKS-area codes)

Never imports from ``app.py``, ``base.py``, ``extractors.py``, or
``outbound.py``.

Spec: specs/05-security.md §5 Principal-Scoped Access Token.
Plan: plan/phase-m-auth-uplift.md §4.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import time
from typing import Any

import httpx
import jwt

from p3394.logging import AUTH, get_logger

__all__ = [
    "JwksFetchError",
    "JwksKeyResolver",
    "JwksPinMismatchError",
]

_LOG = get_logger(AUTH)

# ---------------------------------------------------------------------------
# Error classes
# ---------------------------------------------------------------------------


class JwksFetchError(Exception):
    """Raised when the JWKS endpoint returns an error or empty key set.

    ``code`` is one of: ``JWKS-EMPTY``, ``JWKS-FETCH-FAIL``, ``JWKS-KID-MISS``.
    ``message`` is a self-describing operator-facing string naming what went
    wrong and what to check.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class JwksPinMismatchError(Exception):
    """Raised when the fetched JWKS document hash does not match the configured pin.

    The user-visible message names the configured pin and the JWKS URL.
    The served hash is logged at DEBUG only — never embedded in the message.
    """


# ---------------------------------------------------------------------------
# JwksKeyResolver
# ---------------------------------------------------------------------------


class JwksKeyResolver:
    """Async TTL-cached resolver for JWKS-based JWT signing keys.

    One resolver per ``jwks_url``. Construct at server startup; hold for the
    server lifetime; call ``aclose()`` at shutdown.

    Args:
        jwks_url:         HTTPS URL of the JWKS endpoint.
        jwks_pin_sha256:  Optional lowercase-hex SHA-256 of the expected
                          JWKS JSON response bytes (document-hash pin).
                          When present, every fetch is checked against this
                          pin. Mismatch raises ``JwksPinMismatchError``.
        ttl_seconds:      Maximum cache lifetime in seconds (default 600).
                          Honoured as an upper bound; ``Cache-Control:
                          max-age=N`` with N < ttl_seconds overrides it.
        http_client:      Optional injected ``httpx.AsyncClient`` for
                          testability. When ``None``, a new client with
                          TLS verification enabled (system trust) is
                          created internally.
    """

    def __init__(
        self,
        jwks_url: str,
        *,
        jwks_pin_sha256: str | None = None,
        ttl_seconds: int = 600,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._jwks_url = jwks_url
        self._pin = jwks_pin_sha256.lower() if jwks_pin_sha256 else None
        self._configured_ttl = ttl_seconds
        self._client = http_client
        self._owns_client = http_client is None

        # Cached keyset and metadata.
        self._keyset: jwt.PyJWKSet | None = None
        self._expires_at: float = 0.0  # monotonic time; 0 = expired
        self._effective_ttl: float = float(ttl_seconds)  # may shrink per Cache-Control

        # Background refresh task.
        self._refresh_task: asyncio.Task[None] | None = None
        self._closed = False

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    async def get_key(self, kid: str) -> jwt.PyJWK:
        """Return the ``PyJWK`` for *kid*, refreshing the cache as needed.

        Strategy:
          1. If cache is valid, look up *kid* in the cached keyset.
          2. On cache miss (kid not found or cache stale), force one
             synchronous refresh, then look up again.
          3. On second miss, raise ``JwksFetchError(JWKS-KID-MISS)``
             with the kid, URL, and present kids named.

        Raises:
            JwksFetchError:      JWKS-KID-MISS / JWKS-FETCH-FAIL / JWKS-EMPTY.
            JwksPinMismatchError: Document hash does not match configured pin.
        """
        # Ensure we have a live keyset (initial or refreshed).
        if not self._cache_is_valid():
            await self._do_fetch_and_update()

        # First attempt.
        key = self._lookup_kid(kid)
        if key is not None:
            return key

        # kid miss — force one synchronous refresh.
        _LOG.debug(
            "JWKS kid miss for kid=%r; forcing synchronous refresh from %s",
            kid,
            self._jwks_url,
        )
        await self._do_fetch_and_update()

        # Second attempt.
        key = self._lookup_kid(kid)
        if key is not None:
            return key

        # Still not found after refresh — fail closed.
        present_kids = self._present_kids()
        raise JwksFetchError(
            "JWKS-KID-MISS",
            f"JWKS-KID-MISS: key id {kid!r} not found in JWKS at {self._jwks_url!r} "
            f"after forced refresh. Present kids: {present_kids!r}. "
            "Check that the issuer's JWKS includes the key used to sign this token, "
            "or that the kid in the JWT header matches a key at the JWKS endpoint.",
        )

    async def aclose(self) -> None:
        """Cancel the background refresh task and release the HTTP client.

        Must be called before discarding the resolver to avoid task leaks.
        """
        self._closed = True
        if self._refresh_task is not None and not self._refresh_task.done():
            self._refresh_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._refresh_task
        self._refresh_task = None

        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _cache_is_valid(self) -> bool:
        return self._keyset is not None and time.monotonic() < self._expires_at

    def _lookup_kid(self, kid: str) -> jwt.PyJWK | None:
        if self._keyset is None:
            return None
        try:
            return self._keyset[kid]
        except KeyError:
            return None

    def _present_kids(self) -> list[str | None]:
        if self._keyset is None:
            return []
        return [k.key_id for k in self._keyset.keys]

    def _get_or_create_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(verify=True)
        return self._client

    async def _do_fetch_and_update(self) -> None:
        """Fetch the JWKS document and update the cache.

        On success: updates ``_keyset``, ``_expires_at``, ``_effective_ttl``,
        and schedules the background refresh task.

        On failure: raises ``JwksFetchError`` or ``JwksPinMismatchError``.
        Does NOT update the cache on failure so stale data remains usable
        until expiry (JWKS-FETCH-FAIL spec requirement).
        """
        raw_body, cache_control = await self._http_fetch()

        # Document-hash pin check (every fetch, not just first).
        if self._pin is not None:
            served_hash = hashlib.sha256(raw_body).hexdigest().lower()
            _LOG.debug(
                "JWKS pin check for %s: computed=%s expected=%s",
                self._jwks_url,
                served_hash,
                self._pin,
            )
            if served_hash != self._pin:
                raise JwksPinMismatchError(
                    f"JWKS-PIN-MISMATCH: JWKS document from {self._jwks_url!r} "
                    f"does not match the configured document-hash pin. "
                    f"Expected SHA-256: {self._pin}. "
                    "If the JWKS was legitimately rotated, update the pin with "
                    "'fone peers edit'. Otherwise this may be a MITM attack — "
                    "do not proceed."
                )

        # Parse the JWKS.
        try:
            parsed: dict[str, Any] = __import__("json").loads(raw_body)
        except Exception as exc:
            raise JwksFetchError(
                "JWKS-FETCH-FAIL",
                f"JWKS-FETCH-FAIL: Failed to parse JSON from {self._jwks_url!r}: {exc}. "
                "Check that the endpoint returns valid JSON.",
            ) from exc

        keys_list: list[Any] = parsed.get("keys", [])
        if not keys_list:
            raise JwksFetchError(
                "JWKS-EMPTY",
                f"JWKS-EMPTY: JWKS endpoint {self._jwks_url!r} returned a 200 response "
                "with an empty 'keys' list. "
                "The issuer's JWKS must contain at least one key. "
                "Check the JWKS URL and verify the issuer has published its keys.",
            )

        try:
            keyset = jwt.PyJWKSet.from_dict(parsed)
        except jwt.exceptions.PyJWKSetError as exc:
            raise JwksFetchError(
                "JWKS-EMPTY",
                f"JWKS-EMPTY: JWKS endpoint {self._jwks_url!r} returned no usable keys: {exc}. "
                "Ensure the 'cryptography' package is installed and the JWKS contains "
                "at least one key with a supported algorithm.",
            ) from exc

        # Determine effective TTL from Cache-Control header.
        effective_ttl = self._parse_ttl_from_cache_control(cache_control)

        # Commit the new keyset.
        self._keyset = keyset
        self._effective_ttl = effective_ttl
        self._expires_at = time.monotonic() + effective_ttl

        # Schedule background refresh at ~80% of effective TTL.
        self._schedule_background_refresh(effective_ttl)

    async def _http_fetch(self) -> tuple[bytes, str]:
        """Perform the HTTP GET and return (raw_body_bytes, cache_control_header).

        Raises ``JwksFetchError(JWKS-FETCH-FAIL)`` on network errors or
        non-200 responses. The existing keyset is NOT invalidated by this
        method; the caller decides whether to update based on outcome.
        """
        client = self._get_or_create_client()
        try:
            resp = await client.get(self._jwks_url)
        except httpx.HTTPError as exc:
            raise JwksFetchError(
                "JWKS-FETCH-FAIL",
                f"JWKS-FETCH-FAIL: Network error fetching JWKS from {self._jwks_url!r}: {exc}. "
                "Check connectivity and that the JWKS URL in the manifest is reachable.",
            ) from exc

        if resp.status_code != 200:
            raise JwksFetchError(
                "JWKS-FETCH-FAIL",
                f"JWKS-FETCH-FAIL: JWKS endpoint {self._jwks_url!r} returned HTTP "
                f"{resp.status_code}. "
                "Check the JWKS URL and that the issuer's JWKS endpoint is healthy.",
            )

        return resp.content, resp.headers.get("cache-control", "")

    def _parse_ttl_from_cache_control(self, cache_control: str) -> float:
        """Derive an effective TTL (seconds) from a Cache-Control header value.

        Rules:
          - ``no-store`` or ``no-cache``: return 0.0 (forces re-fetch every call).
          - ``max-age=N``: return min(configured_ttl, N).
          - Anything else (including absent): return configured_ttl.

        ``no-store`` / ``no-cache`` on a JWKS endpoint is unusual (most
        issuers want aggressive caching). We comply: cache lifetime is 0,
        meaning every ``get_key`` call triggers a fresh fetch. This behaviour
        is documented in the module docstring.
        """
        if not cache_control:
            return float(self._configured_ttl)

        cc_lower = cache_control.lower()

        if "no-store" in cc_lower or "no-cache" in cc_lower:
            return 0.0

        for part in cc_lower.split(","):
            part = part.strip()
            if part.startswith("max-age="):
                try:
                    max_age = int(part[8:])
                    return float(min(self._configured_ttl, max_age))
                except ValueError:
                    pass

        return float(self._configured_ttl)

    def _schedule_background_refresh(self, effective_ttl: float) -> None:
        """Cancel any existing background refresh and schedule a new one at ~80% of TTL.

        When ``effective_ttl`` is 0 (no-store/no-cache), no background task
        is scheduled — the caller will always fetch synchronously.
        """
        if self._closed:
            return

        # Cancel old task before creating a new one.
        if self._refresh_task is not None and not self._refresh_task.done():
            self._refresh_task.cancel()

        if effective_ttl <= 0:
            self._refresh_task = None
            return

        refresh_delay = effective_ttl * 0.8
        self._refresh_task = asyncio.create_task(
            self._background_refresh(refresh_delay),
            name=f"jwks-refresh-{self._jwks_url}",
        )

    async def _background_refresh(self, delay: float) -> None:
        """Sleep for *delay* seconds, then fetch the JWKS in the background.

        Errors during background refresh are logged but do not propagate —
        the old keyset remains valid until its TTL expires, at which point
        the next ``get_key`` call triggers a synchronous refresh.
        """
        try:
            await asyncio.sleep(delay)
        except asyncio.CancelledError:
            return

        if self._closed:
            return

        _LOG.debug("JWKS background refresh triggered for %s", self._jwks_url)
        try:
            await self._do_fetch_and_update()
        except (JwksFetchError, JwksPinMismatchError) as exc:
            _LOG.warning(
                "JWKS background refresh failed for %s: %s — "
                "existing keyset remains valid until TTL expiry.",
                self._jwks_url,
                exc,
            )
        except Exception as exc:  # noqa: BLE001
            _LOG.warning(
                "JWKS background refresh unexpected error for %s: %s",
                self._jwks_url,
                exc,
            )
