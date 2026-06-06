"""JWKS publishing endpoint for the OpenAPI channel adapter (Phase 13, item 5).

# Plan: plan/phase-13-asymmetric-keys.md §"Server-side — JWKS publishing endpoint"

Serves ``GET /.well-known/jwks.json`` per-channel, containing all ``active``
and ``retiring`` keys for that channel's key store.  The endpoint is
unauthenticated (it serves only public material) and is subject to the same
per-source-IP rate limit Phase 12 added on the unauthenticated auth path.

## Filtering rules

Keys are included by status:
  - ``active``   — included always.
  - ``retiring`` — included always (peers may still hold signatures made with
                    this key and need to verify them during the rotation window).
  - ``pending``  — excluded (not yet promoted; premature publication would
                    allow attackers to target a key that is not yet in use).
  - ``retired``  — excluded (rotation completed; peers have had time to refresh).
  - ``revoked``  — excluded (emergency revocation; must not be published).

## JWK shape

Each entry in the ``keys`` array:

  {
    "kty": "OKP",
    "crv": "Ed25519",
    "x":   "<base64url-no-pad of raw 32-byte public key>",
    "kid": "<ULID>",
    "alg": "EdDSA",
    "use": "sig"
  }

``x`` is the raw 32-byte public key encoded as base64url without padding,
per RFC 8037 §2 (OKP keys).

## Cache-Control

``Cache-Control: max-age=<N>`` where N is:
  ``manifest.security.outbound.jwks_max_age_seconds`` (default 600).

## Route mounting logic

The route is mounted in ``build_openapi_app`` only when
``outbound.jwks_publish is True`` OR when the key store has at least one
``active`` or ``retiring`` key for the channel.  When ``jwks_publish`` is
explicitly True but no keys exist, the endpoint returns ``{"keys": []}``.

The check for key store state is deferred to request time (the store is
consulted on every request) so that a newly generated key appears immediately
without a server restart.

## Independence from inbound auth mode

The JWKS endpoint is published regardless of ``security.inbound.mode``.  A
``mode = none`` server still publishes its own keys — they are how its outbound
signed assertions get verified by peers.

Spec: specs/05-security.md §5 Principal-Scoped Access Token.
Plan: plan/phase-13-asymmetric-keys.md §"Implementation" item 5.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
from fastapi import Request, Response
from fastapi.responses import JSONResponse

from p3394.logging import AUTH, get_logger

if TYPE_CHECKING:
    from p3394.manifest import AgentManifest

__all__ = [
    "build_jwks_document",
    "jwks_route_handler",
    "should_mount_jwks_route",
]

_LOG = get_logger(AUTH)

# Statuses included in the published JWKS (active + retiring only).
_PUBLISHED_STATUSES: frozenset[str] = frozenset({"active", "retiring"})


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _channel_outbound_config(
    manifest: AgentManifest,
) -> tuple[bool, int]:
    """Return (jwks_publish, jwks_max_age_seconds) from the manifest's first OpenAPI channel.

    Falls back to (False, 600) when no outbound security config exists.
    """
    for ch in manifest.channels:
        if str(ch.channel) == "openapi":
            if ch.security and ch.security.outbound:
                outbound = ch.security.outbound
                return outbound.jwks_publish, outbound.jwks_max_age_seconds
            break
    return False, 600


def _read_public_keys_for_channel(channel_id: str) -> list[dict[str, str]]:
    """Read all active/retiring keys for *channel_id* from the key store.

    Returns a list of JWK dicts.  Returns an empty list when no key store
    exists for the channel (not an error — the endpoint still responds 200
    with ``{"keys": []}``) or when keys exist but none are active/retiring.

    Uses the store module's directory resolution so ``P3394_KEYS_DIR`` is
    honoured transparently.
    """
    from p3394.keys.errors import KeysChannelNotFoundError, KeysIndexCorruptError
    from p3394.keys.store import channel_dir, keys_root, load_index

    root = keys_root()
    channel_path = root / channel_id
    if not channel_path.exists():
        _LOG.debug(
            "JWKS publish: no key directory for channel %r — serving empty keys list",
            channel_id,
        )
        return []

    try:
        index = load_index(channel_id)
    except (KeysChannelNotFoundError, KeysIndexCorruptError) as exc:
        _LOG.warning(
            "JWKS publish: failed to load key index for channel %r: %s — serving empty keys list",
            channel_id,
            exc,
        )
        return []

    cdir = channel_dir(channel_id)
    jwk_list: list[dict[str, str]] = []

    for record in index.keys:
        if record.status not in _PUBLISHED_STATUSES:
            continue

        pub_file = cdir / record.public_pem_path
        if not pub_file.exists():
            _LOG.warning(
                "JWKS publish: public key file missing for kid=%r channel=%r path=%s — skipped",
                record.kid,
                channel_id,
                pub_file,
            )
            continue

        try:
            pem_bytes = pub_file.read_bytes()
            pub_key = load_pem_public_key(pem_bytes)
        except Exception as exc:  # noqa: BLE001
            _LOG.warning(
                "JWKS publish: failed to load public key for kid=%r channel=%r: %s — skipped",
                record.kid,
                channel_id,
                exc,
            )
            continue

        if not isinstance(pub_key, Ed25519PublicKey):
            _LOG.warning(
                "JWKS publish: key at kid=%r channel=%r is not Ed25519 — skipped",
                record.kid,
                channel_id,
            )
            continue

        raw_public = pub_key.public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
        x_b64 = base64.urlsafe_b64encode(raw_public).rstrip(b"=").decode("ascii")
        jwk_list.append(
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": x_b64,
                "kid": record.kid,
                "alg": "EdDSA",
                "use": "sig",
            }
        )

    _LOG.debug(
        "JWKS publish: channel=%r serving %d key(s) (active+retiring)",
        channel_id,
        len(jwk_list),
    )
    return jwk_list


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def build_jwks_document(channel_id: str) -> dict[str, list[dict[str, str]]]:
    """Build the JWKS document for *channel_id*.

    Returns a dict ``{"keys": [...]}`` with all ``active`` and ``retiring``
    keys for the channel.  Returns ``{"keys": []}`` when no keys exist.

    Args:
        channel_id: The manifest channel id whose keys to include.

    Returns:
        JWKS document dict ready for JSON serialisation.
    """
    return {"keys": _read_public_keys_for_channel(channel_id)}


def should_mount_jwks_route(manifest: AgentManifest) -> bool:
    """Return True when the JWKS route should be mounted on this app.

    Mount when:
      1. ``outbound.jwks_publish`` is True (operator explicit declaration), OR
      2. The key store has at least one active or retiring key for the channel.

    This allows the route to be available even when the manifest predates
    Phase 13 (no ``jwks_publish`` field set), as long as keys exist.

    Args:
        manifest: The agent manifest for this channel.

    Returns:
        True if the ``/.well-known/jwks.json`` route should be added.
    """
    jwks_publish, _ = _channel_outbound_config(manifest)
    if jwks_publish:
        return True

    # Check whether the key store has any publishable keys for any OpenAPI channel.
    for ch in manifest.channels:
        if str(ch.channel) == "openapi":
            keys = _read_public_keys_for_channel(ch.id)
            if keys:
                return True

    return False


def jwks_route_handler(
    manifest: AgentManifest,
) -> Callable[..., Any]:
    """Return an async FastAPI route handler for ``GET /.well-known/jwks.json``.

    The returned handler is a closure over *manifest*.  It reads keys from
    the store on every request (no in-handler caching) so that newly generated
    keys appear without a server restart.

    Args:
        manifest: The agent manifest (provides channel-id and max-age config).

    Returns:
        An async callable suitable for ``app.get(path)(handler)``.
    """
    _, max_age = _channel_outbound_config(manifest)

    # Resolve the channel_id for the first OpenAPI channel.
    channel_id: str | None = None
    for ch in manifest.channels:
        if str(ch.channel) == "openapi":
            channel_id = ch.id
            break

    async def _handler(request: Request) -> Response:
        """GET /.well-known/jwks.json — unauthenticated JWKS publishing endpoint.

        Returns ``{"keys": [...]}`` with all ``active`` + ``retiring`` keys for
        this channel.  Sets ``Cache-Control: max-age=<N>`` from manifest config.

        # pragma: security-review — unauthenticated by design (Phase 13 §5).
        # Only public key material is served; the endpoint is rate-limited by
        # _AuthRateLimitMiddleware before any key store access.
        """
        del request  # unused; request is for FastAPI route signature

        if channel_id is None:
            document: dict[str, list[dict[str, str]]] = {"keys": []}
        else:
            document = build_jwks_document(channel_id)

        return JSONResponse(
            content=document,
            status_code=200,
            headers={"Cache-Control": f"max-age={max_age}"},
        )

    return _handler
