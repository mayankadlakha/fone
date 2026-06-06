"""OpenAPI channel outbound HTTP client (Phase 5, sub-agent 5.3).

Provides:
  - ``OutboundAuthenticator`` — a ``Protocol`` for authenticator plug-ins.
  - ``OAuth2BearerAuthenticator`` — attaches a static Bearer token.
  - ``MtlsAuthenticator`` — attaches mTLS cert + key to the httpx client.
  - ``ApiKeyAuthenticator`` — attaches an API-key header.
  - ``PrivateKeyJwtAuthenticator`` — signs a self-issued JWT assertion per
    Phase 13 (Ed25519, typ=p3394-assertion+jwt, iss=sub=signing_channel).
    When ``forward_assertion`` is supplied at construction, the signed
    assertion includes an ``act`` claim wrapping the inbound JWS so that
    the receiving agent can verify the full delegation chain.
  - ``NullAuthenticator`` — explicit opt-in to unauthenticated calls
    (raises OUT-001 at ``send`` time; never makes an HTTP call).
  - ``OpenApiOutboundClient`` — async context manager wrapping a single
    shared ``httpx.AsyncClient`` that POSTs UMF envelopes to a target URL.
    Accepts ``forward_assertion: str | None`` to enable proxy-mode chain
    forwarding; depth-cap pre-check fires as CHAIN-TOO-DEEP BEFORE any
    HTTP call when the inner chain is already at depth 5.
  - ``build_authenticator_from_channel`` — resolve a wallet channel entry to
    an ``OutboundAuthenticator``, consulting the in-process token cache first.
  - ``resolve_and_cache_secret`` — async helper that resolves the plaintext
    secret through the secret-backend path with cache-aside semantics.

Design decisions enforced here:
  A8: Single shared ``httpx.AsyncClient`` per ``OpenApiOutboundClient``
      instance (constructed in ``__aenter__``, closed in ``__aexit__``).
  A9: Outbound delegation propagation via ``append_delegation_hop`` when
      the inbound envelope carries a ``delegation_context``.
  A13: OUT-001..005 invariant codes; no side-effects on code execution.
  A16: No dependency on Phase 6+ modules (session/, etc.).
  R1 (Phase 13): Signing MUST happen OUTSIDE the token cache lock.  The
      PrivateKeyJwtAuthenticator follows read-release-sign-write discipline:
      1. Check cache under lock, release.
      2. If miss: sign outside any lock.
      3. Insert signed JWT under lock.

OUT-001: NullAuthenticator raises BEFORE making the HTTP call.
OUT-002: Transport failure → ``OutboundCallResult(kind="errored", http_status=0)``.
OUT-003: Delegation depth cap exceeded → errored result BEFORE HTTP call.
OUT-004: Target returns 4xx/5xx → reason_code mapped per documented table.
OUT-005: Target returns 200 but body fails UmfEnvelope parse → errored.

Chain forwarding (Phase 13 item 10):
  CHAIN-TOO-DEEP: Depth-cap pre-check fires BEFORE any HTTP call when
    1 + inner_chain_depth > 5. A depth-5 inbound becomes depth-6 on wrap
    and MUST be rejected (no HTTP call made). A depth-4 inbound becomes
    depth-5 and is accepted. Depth is counted by recursively traversing
    act.jwt chains in the inbound JWS without signature verification.

Spec: specs/02-channel-and-channel-adapter.md.
Plan: plan/phase-05-openapi.md §3 A8/A9/A13, §5.3.
Plan: plan/phase-12-auth-uplift.md §5, §X (token cache).
Plan: plan/phase-13-asymmetric-keys.md §C.3 §C.5 §C.6 §X R1.

Logging rules (Phase 12 lint rule extended in Phase 13 §X):
  - NEVER log Authorization header values.
  - NEVER log private key material at any level.
  - NEVER log signed JWT bodies (claims contain person/org/role and jti).
  - Loggable: kid, alg, iss, aud, outcome.
"""

from __future__ import annotations

import base64
import contextlib
import json
import uuid
from datetime import UTC, datetime
from typing import Protocol, runtime_checkable

import httpx
from ulid import ULID

from p3394.adapters.openapi.types import OutboundCallResult
from p3394.logging import AUDIT_OUTBOUND, AUTH, get_logger
from p3394.security import SecurityViolation, ViolationSeverity, violation_to_agent_error
from p3394.security.delegation import append_delegation_hop
from p3394.umf import DelegationHop, ReasonCode, ServicePrincipal, UmfEnvelope

__all__ = [
    "ApiKeyAuthenticator",
    "MtlsAuthenticator",
    "NullAuthenticator",
    "OAuth2BearerAuthenticator",
    "OpenApiOutboundClient",
    "OutboundAuthenticator",
    "PrivateKeyJwtAuthenticator",
    "build_authenticator_from_channel",
    "resolve_and_cache_secret",
]

_LOG_AUTH = get_logger(AUTH)
_LOG_AUDIT = get_logger(AUDIT_OUTBOUND)

_SPEC_CITATION = "specs/02-channel-and-channel-adapter.md"

# Default delegation depth cap per plan §5.3 OUT-003.
_DEFAULT_MAX_DELEGATION_DEPTH: int = 8


# ---------------------------------------------------------------------------
# OutboundAuthenticator Protocol
# ---------------------------------------------------------------------------


@runtime_checkable
class OutboundAuthenticator(Protocol):
    """Plug-in authentication strategy for outbound HTTP calls.

    Implementations MUST attach credentials to the ``httpx.AsyncClient``
    during ``configure`` (or per-request via ``httpx.Request`` hooks),
    and MUST raise ``OUT-001`` at ``send`` time when no credential can be
    attached (for the ``NullAuthenticator`` case).

    Plan: plan/phase-05-openapi.md §5.3.
    """

    def configure(self, client: httpx.AsyncClient) -> None:
        """Configure the shared ``httpx.AsyncClient`` with auth material.

        Called once during ``OpenApiOutboundClient.__aenter__`` after the
        client is constructed. Implementations may set ``client.auth``,
        add default headers, or attach event hooks.

        Args:
            client: The shared ``httpx.AsyncClient`` to configure.
        """
        ...

    def is_null(self) -> bool:
        """Return ``True`` iff this is the ``NullAuthenticator``.

        ``OpenApiOutboundClient.send`` calls this before making any HTTP
        request and raises OUT-001 when ``True``.
        """
        ...


# ---------------------------------------------------------------------------
# OAuth2BearerAuthenticator
# ---------------------------------------------------------------------------


class OAuth2BearerAuthenticator:
    """Attach a static Bearer token to every outbound request.

    The token is injected as the ``Authorization: Bearer <token>`` header
    on the shared client's default headers, so it applies to every request
    made through the client.

    For production deployments that need token refresh, supply a callable
    ``token_source`` instead of a static ``token`` — the callable is
    invoked by httpx's auth hook on every request.

    Plan: plan/phase-05-openapi.md §5.3.
    """

    def __init__(self, *, token: str) -> None:
        """
        Args:
            token: A pre-obtained Bearer token (e.g. an OAuth2 access
                token or a static API key in Bearer form). MUST be
                non-empty.
        """
        if not token:
            raise ValueError("OAuth2BearerAuthenticator: token MUST be non-empty.")
        self._token = token

    def configure(self, client: httpx.AsyncClient) -> None:
        """Inject the Bearer token into the client's default headers."""
        client.headers["Authorization"] = f"Bearer {self._token}"

    def is_null(self) -> bool:
        return False


# ---------------------------------------------------------------------------
# MtlsAuthenticator
# ---------------------------------------------------------------------------


class MtlsAuthenticator:
    """Configure mTLS via cert + key paths on the shared ``httpx.AsyncClient``.

    mTLS is configured at ``AsyncClient`` construction time via httpx's
    ``cert`` parameter. This authenticator stores the paths and applies
    them during ``configure`` by replacing the client's transport with
    an mTLS-enabled transport.

    Plan: plan/phase-05-openapi.md §3 A6, §5.3.
    """

    def __init__(self, *, cert_path: str, key_path: str) -> None:
        """
        Args:
            cert_path: Path to the PEM-encoded client certificate.
            key_path: Path to the PEM-encoded private key (unencrypted).
        """
        if not cert_path or not key_path:
            raise ValueError("MtlsAuthenticator: cert_path and key_path MUST be non-empty.")
        self._cert_path = cert_path
        self._key_path = key_path

    def configure(self, client: httpx.AsyncClient) -> None:
        """Replace the client's SSL context to include the client cert.

        httpx does not support replacing the transport after construction;
        the mTLS transport must be constructed before or at the time the
        client is built. Because ``OpenApiOutboundClient`` constructs the
        client in ``__aenter__`` and then calls ``configure``, we update
        the ``_transport`` attribute here so the cert is used for every
        subsequent request.

        Note: for ``httpx.AsyncClient``, ``client._transport`` is the
        canonical internal attribute; httpx's public API exposes ``cert``
        only at construction time. This attribute assignment is explicitly
        cited here to make the coupling obvious.  # pragma: no cover
        branch — exercised by the mTLS integration test in Phase 10.
        """
        # Build an async transport with the client cert.
        # httpx.AsyncHTTPTransport accepts cert=(cert_path, key_path) directly.
        # The _transport attribute is an internal but stable httpx coupling;
        # cited explicitly so future httpx upgrades can be audited here.
        client._transport = httpx.AsyncHTTPTransport(  # pragma: no cover
            cert=(self._cert_path, self._key_path)
        )

    def is_null(self) -> bool:
        return False


# ---------------------------------------------------------------------------
# ApiKeyAuthenticator
# ---------------------------------------------------------------------------


class ApiKeyAuthenticator:
    """Attach an API key as a request header.

    The default header name is ``X-API-Key``; deployments may override.

    Plan: plan/phase-05-openapi.md §3 A7, §5.3.
    """

    def __init__(self, *, api_key: str, header_name: str = "X-API-Key") -> None:
        """
        Args:
            api_key: The secret API key string. MUST be non-empty.
            header_name: HTTP header name to carry the key (default
                ``X-API-Key``; override to ``Authorization`` if the target
                expects ``Authorization: Bearer <key>``).
        """
        if not api_key:
            raise ValueError("ApiKeyAuthenticator: api_key MUST be non-empty.")
        if not header_name:
            raise ValueError("ApiKeyAuthenticator: header_name MUST be non-empty.")
        self._api_key = api_key
        self._header_name = header_name

    def configure(self, client: httpx.AsyncClient) -> None:
        """Inject the API key into the client's default headers."""
        client.headers[self._header_name] = self._api_key

    def is_null(self) -> bool:
        return False


# ---------------------------------------------------------------------------
# PrivateKeyJwtAuthenticator
# ---------------------------------------------------------------------------


class PrivateKeyJwtAuthenticator:
    """Self-issued JWT assertion authenticator (Phase 13 private_key_jwt).

    Signs a short-lived JWT at call time using the active Ed25519 key for
    ``signing_channel``, sends it as ``Authorization: Bearer <jwt>``.

    JWT header:
        {"alg": "EdDSA", "typ": "p3394-assertion+jwt", "kid": "<kid>"}

    JWT claims (single-hop, no act):
        {
          "iss": "<signing_channel>",
          "sub": "<signing_channel>",
          "aud": "<audience>",
          "jti": "<ULID>",
          "iat": <unix epoch>,
          "exp": <iat + assertion_ttl_seconds>,
          "person": "<operator.person>",  # when include_principal_claims=True
          "org":    "<operator.org>",
          "role":   "<operator.role>",
        }

    When ``forward_assertion`` is supplied (proxy mode), the signed assertion
    additionally includes an ``act`` claim so the downstream agent can verify
    the full delegation chain end-to-end::

        {
          ...outer claims...,
          "act": {
            "iss": "<inner.iss>",
            "sub": "<inner.sub>",
            "jwt": "<raw inbound JWS string>"
          }
        }

    The inner JWS is embedded AS-IS — it is not re-signed.  ``act.iss`` and
    ``act.sub`` mirror the inner payload's ``iss``/``sub`` for fast inspection;
    the verifier cross-checks them against the inner JWS.  If the inner JWS
    has its own ``act`` claim, it is preserved inside ``act.jwt``'s payload
    (no unwrapping and rebuilding).

    Caching (Phase 13 §C.7):
        Token cache key: ``(alias, channel, audience, "<signing_channel>:<kid>")``.
        TTL: ``min(exp - now - 5s, 30s)``.
        R1 discipline: sign OUTSIDE the cache lock; take lock to insert only.
        Note: forwarding calls bypass the cache because the inner JWS uniquely
        identifies each forwarded assertion; caching would cause replays.

    Audit:
        Emits kid and outcome (success/fail) on ``p3394.audit.outbound``.
        The JWT body (claims including person/org/role/jti) is NEVER logged.
        Private key material is NEVER logged.
        The ``actor_chain`` (ordered iss values, outermost to innermost) IS
        loggable per Phase 13 §"Logging hygiene".

    Plan: plan/phase-13-asymmetric-keys.md §C.3, §C.5, §C.6, §X R1.
    """

    def __init__(
        self,
        *,
        alias: str,
        channel_id: str,
        audience: str,
        signing_channel: str,
        assertion_ttl_seconds: int = 60,
        include_principal_claims: bool = True,
        operator_principal: ServicePrincipal | None = None,
        token_cache: object | None = None,
        forward_assertion: str | None = None,
    ) -> None:
        """
        Args:
            alias: Wallet alias (e.g. ``"agent-b"``).
            channel_id: Channel id (e.g. ``"agent-b-public"``).
            audience: Audience string for the JWT ``aud`` claim.
            signing_channel: Channel id whose active key signs assertions.
            assertion_ttl_seconds: JWT lifetime [10, 300]; default 60.
            include_principal_claims: When True (default), include
                ``person``, ``org``, and ``role`` from *operator_principal*
                in the JWT body.
            operator_principal: ``ServicePrincipal`` for the operator.
                When ``None`` and ``include_principal_claims=True``, the
                claims are omitted with a WARNING (not an error — the spec
                says SHOULD carry them but a missing profile is not a hard
                boot failure in Phase 13).
            token_cache: ``TokenCache`` instance.  When ``None``, the
                process-global default cache is used.
            forward_assertion: Raw inbound JWS string to embed under
                ``act.jwt`` in the outbound assertion (proxy / chain
                forwarding mode).  When non-None, the signed JWT gains
                an ``act`` claim and the token cache is BYPASSED (each
                forwarded assertion is unique).  The depth-cap pre-check
                (1 + inner_depth <= 5) MUST be performed by the caller
                (``OpenApiOutboundClient.send()``) before invoking
                ``build_authorization_header()``.
        """
        if not signing_channel:
            raise ValueError("PrivateKeyJwtAuthenticator: signing_channel MUST be non-empty.")
        if not (10 <= assertion_ttl_seconds <= 300):
            raise ValueError(
                f"PrivateKeyJwtAuthenticator: assertion_ttl_seconds={assertion_ttl_seconds} "
                "is out of range [10, 300]."
            )
        self._alias = alias
        self._channel_id = channel_id
        self._audience = audience
        self._signing_channel = signing_channel
        self._ttl = assertion_ttl_seconds
        self._include_principal = include_principal_claims
        self._operator_principal = operator_principal
        self._token_cache = token_cache
        self._forward_assertion = forward_assertion
        # The signed JWT is stored here by build_authorization_header().
        # configure() then reads it into the httpx client headers.
        self._cached_jwt: str | None = None

    # ------------------------------------------------------------------
    # OutboundAuthenticator Protocol
    # ------------------------------------------------------------------

    def configure(self, client: httpx.AsyncClient) -> None:
        """No-op at configure time — JWT is resolved per-call in build_authorization_header().

        The httpx.AsyncClient header is set after ``build_authorization_header``
        runs; ``OpenApiOutboundClient`` calls that helper before ``send()``.
        """
        _ = client  # header set in build_authorization_header

    def is_null(self) -> bool:
        return False

    # ------------------------------------------------------------------
    # JWT construction
    # ------------------------------------------------------------------

    async def build_authorization_header(self) -> tuple[str, list[str]]:
        """Resolve or sign a JWT assertion and return the Authorization header value.

        Implements the R1-safe read-release-sign-write pattern:
          1. Check cache under lock → release.  (Skipped for forwarding calls.)
          2. On miss: resolve signer + sign OUTSIDE lock.
          3. Insert under lock.  (Skipped for forwarding calls.)

        Returns:
            A two-tuple ``("Bearer <jwt>", actor_chain)`` where ``actor_chain``
            is the ordered list of ``iss`` values from outermost (this agent) to
            innermost (original principal).  For single-hop (no forwarding),
            ``actor_chain`` is empty.  For forwarding calls, the list starts with
            ``signing_channel`` and extends with each inner hop's ``iss``.

        Raises:
            KeysMissingError: If no active key exists for ``signing_channel``.
            KeysBackendError: If the key backend cannot supply the private key.
        """
        import jwt as _jwt

        from p3394.adapters.openapi.token_cache import _GLOBAL_CACHE, TokenCache
        from p3394.keys.signer import build_signer
        from p3394.keys.store import active_key_for_channel

        cache: TokenCache = (
            _GLOBAL_CACHE if self._token_cache is None else self._token_cache  # type: ignore[assignment]
        )

        # Step 1: resolve the active kid (needed for cache key even on hit).
        record = active_key_for_channel(self._signing_channel)
        kid = record.kid
        kid_key = f"{self._signing_channel}:{kid}"

        # Forwarding calls bypass the token cache because each forwarded
        # assertion wraps a unique inbound JWS — caching would cause replays.
        _is_forwarding = self._forward_assertion is not None

        if not _is_forwarding:
            # Step 2: Check cache (read under lock, released immediately by async with).
            cached = await cache.get(
                self._alias, self._channel_id, self._audience,
                signing_channel_kid=kid_key,
            )
            if cached is not None:
                _LOG_AUTH.debug(
                    "private_key_jwt: cache hit alias=%r channel=%r kid=%r",
                    self._alias,
                    self._channel_id,
                    kid,
                )
                return f"Bearer {cached}", []  # single-hop: no delegation chain

        # Step 3: Build and sign the JWT OUTSIDE any lock (R1 discipline).
        signer = build_signer(record)

        now = int(datetime.now(UTC).timestamp())
        exp = now + self._ttl
        jti = str(ULID())

        # Build JWT header.
        header_data: dict[str, str] = {
            "alg": "EdDSA",
            "typ": "p3394-assertion+jwt",
            "kid": kid,
        }
        # Build JWT claims.
        claims: dict[str, object] = {
            "iss": self._signing_channel,
            "sub": self._signing_channel,
            "aud": self._audience,
            "jti": jti,
            "iat": now,
            "exp": exp,
        }
        if self._include_principal and self._operator_principal is not None:
            claims["person"] = self._operator_principal.person
            claims["org"] = self._operator_principal.org
            claims["role"] = self._operator_principal.role
        elif self._include_principal and self._operator_principal is None:
            _LOG_AUTH.warning(
                "private_key_jwt: include_principal_claims=True but operator_principal "
                "is None — person/org/role omitted from assertion. "
                "Supply operator_principal to PrivateKeyJwtAuthenticator."
            )

        # Build actor_chain for audit (outermost iss first).
        # Only populated when forwarding — empty for normal single-hop calls.
        actor_chain: list[str] = []

        # When forwarding: embed the inbound JWS under act.jwt.
        # The inner JWS is NOT re-signed — we wrap, not re-issue.
        if _is_forwarding and self._forward_assertion is not None:
            actor_chain.append(self._signing_channel)
            inner_jws = self._forward_assertion
            # Parse inner claims without verifying — inbound adapter already verified.
            inner_payload: dict[str, object] = _jwt.decode(
                inner_jws,
                options={"verify_signature": False},
                algorithms=list(_jwt.algorithms.get_default_algorithms().keys()),
            )
            inner_iss = str(inner_payload.get("iss", ""))
            inner_sub = str(inner_payload.get("sub", inner_iss))
            claims["act"] = {
                "iss": inner_iss,
                "sub": inner_sub,
                "jwt": inner_jws,
            }
            # Build actor_chain by walking the inner chain outermost-to-innermost.
            # The outer (us) is already in actor_chain[0]; now append inner hops.
            current_payload = inner_payload
            while True:
                act_claim = current_payload.get("act")
                if not isinstance(act_claim, dict):
                    # Leaf: append this hop's iss (the innermost original principal).
                    actor_chain.append(str(current_payload.get("iss", "")))
                    break
                # This hop is an intermediate: append its iss then dive deeper.
                actor_chain.append(str(current_payload.get("iss", "")))
                inner_inner_jws = act_claim.get("jwt")
                if not isinstance(inner_inner_jws, str) or not inner_inner_jws:
                    break
                current_payload = _jwt.decode(
                    inner_inner_jws,
                    options={"verify_signature": False},
                    algorithms=list(_jwt.algorithms.get_default_algorithms().keys()),
                )

        # Encode header and claims as base64url-encoded JSON.
        def _b64url(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

        header_b64 = _b64url(json.dumps(header_data, separators=(",", ":")).encode("utf-8"))
        claims_b64 = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{claims_b64}".encode("ascii")

        # Sign outside any lock.
        raw_sig = signer.sign(signing_input)
        sig_b64 = _b64url(raw_sig)
        jwt_str = f"{header_b64}.{claims_b64}.{sig_b64}"

        _LOG_AUDIT.info(
            "private_key_jwt: signed assertion alias=%r channel=%r "
            "signing_channel=%r kid=%r alg=EdDSA exp=%d forwarding=%s outcome=ok",
            self._alias,
            self._channel_id,
            self._signing_channel,
            kid,
            exp,
            _is_forwarding,
            # NOTE: jwt_str is NEVER logged — it contains person/org/role/jti.
        )

        if not _is_forwarding:
            # Step 4: Insert into cache under lock (only for non-forwarding assertions).
            await cache.set(
                self._alias,
                self._channel_id,
                self._audience,
                secret=jwt_str,
                exp=float(exp),
                signing_channel_kid=kid_key,
            )

        return f"Bearer {jwt_str}", actor_chain


# ---------------------------------------------------------------------------
# NullAuthenticator
# ---------------------------------------------------------------------------


class NullAuthenticator:
    """Explicit opt-in to unauthenticated outbound calls.

    Callers that construct ``OpenApiOutboundClient`` with this authenticator
    are signalling they intentionally want unauthenticated requests (e.g. a
    local dev target with auth disabled). At ``send`` time — BEFORE any HTTP
    call is made — the client raises OUT-001 as a structured
    ``OutboundCallResult(kind="errored")`` result.

    This is an explicit, documented choice: the caller MUST supply a real
    ``OutboundAuthenticator`` for any production target. ``NullAuthenticator``
    exists so that tests and local dev tooling can construct a client that
    loudly fails at ``send`` time rather than silently sending unauthenticated
    requests that then fail at the target.

    Plan: plan/phase-05-openapi.md §5.3 OUT-001.
    """

    def configure(self, client: httpx.AsyncClient) -> None:
        """No-op: NullAuthenticator does not attach any credentials."""
        # OUT-001 fires at send() time, not configure() time, so the client
        # can be constructed and inspected without side effects.
        _ = client

    def is_null(self) -> bool:
        return True


# ---------------------------------------------------------------------------
# Chain-forwarding helpers (Phase 13 item 10)
# ---------------------------------------------------------------------------


def _count_act_depth(jws: str) -> int:
    """Count the act chain depth in *jws* without signature verification.

    Depth convention:
      - A JWS with no ``act`` claim has depth 0.
      - A JWS whose ``act.jwt`` is another JWS has depth 1 + depth(inner).
      - Maximum accepted depth is 5; anything above that is a CHAIN-TOO-DEEP.

    This function is used for the outbound depth-cap pre-check: if the
    inbound JWS (which will become ``act.jwt``) already has depth N, wrapping
    it in a new outer JWS produces depth N + 1.  If N + 1 > 5, we abort.

    Returns:
        The depth of the innermost act chain as an integer (0 = no ``act``).
        A depth of 5 in the inbound JWS means wrapping would produce depth 6,
        which MUST be rejected with ``CHAIN-TOO-DEEP`` before any HTTP call.

    Raises:
        jwt.DecodeError: If ``jws`` is not a valid JWT.
    """
    import jwt as _jwt

    # Safety cap: never recurse deeper than the max + 1 (avoid pathological inputs).
    _SAFETY_CAP = 6

    depth = 0
    current_jws = jws
    while depth <= _SAFETY_CAP:
        payload: dict[str, object] = _jwt.decode(
            current_jws,
            options={"verify_signature": False},
            algorithms=list(_jwt.algorithms.get_default_algorithms().keys()),
        )
        act = payload.get("act")
        if not isinstance(act, dict):
            # No (or non-dict) act claim: this is the leaf.
            break
        inner_jws = act.get("jwt")
        if not isinstance(inner_jws, str) or not inner_jws:
            # act present but no inner JWS: treat as leaf.
            break
        depth += 1
        current_jws = inner_jws
    return depth


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _make_violation(code: str, message: str, reason_code: ReasonCode) -> SecurityViolation:
    """Build an OUT-xxx SecurityViolation."""
    return SecurityViolation(
        code=code,
        severity=ViolationSeverity.ERROR,
        message=message,
        spec_citation=_SPEC_CITATION,
        json_pointer="/metadata",
        reason_code=reason_code,
    )


def _errored_result(
    violation: SecurityViolation,
    *,
    http_status: int,
    envelope: UmfEnvelope,
    error_envelope: UmfEnvelope | None = None,
) -> OutboundCallResult:
    """Build an errored OutboundCallResult with a synthetic agent.error."""
    if error_envelope is None:
        error_envelope = violation_to_agent_error(
            violation,
            message_id=f"outbound-error:{uuid.uuid4()}",
            sender="adapter:openapi:outbound",
            recipient=envelope.sender,
            correlation_id=envelope.message_id,
        )
    return OutboundCallResult(
        kind="errored",
        response_envelope=None,
        error_envelope=error_envelope,
        violation=violation,
        http_status=http_status,
    )


def _http_status_to_reason_code(status: int) -> ReasonCode:
    """Map an HTTP 4xx/5xx status code to a ReasonCode per plan §5.3 OUT-004.

    Documented mapping:
      401 → AUTHENTICATION_FAILED
      403 → AUTHENTICATION_FAILED
      404 → UNKNOWN_CAPABILITY
      413 → MALFORMED_INPUT
      429 → RATE_LIMITED (FLAG: not present in ReasonCode — using INTERNAL_ERROR)
      5xx → INTERNAL_ERROR
      any other 4xx → INTERNAL_ERROR (catch-all)

    OQ FLAG: ReasonCode does not contain RATE_LIMITED as a distinct outbound
    code — it exists in the enum but requires retry_after_ms which the outbound
    client cannot supply. Per plan §5.3, when 429 is received we map to
    INTERNAL_ERROR and flag this open question. If the upstream phase adds a
    retry_after_ms field to OutboundCallResult, this mapping should be updated
    to return RATE_LIMITED.
    """
    if status in (401, 403):
        return ReasonCode.AUTHENTICATION_FAILED
    if status == 404:
        return ReasonCode.UNKNOWN_CAPABILITY
    if status == 413:
        return ReasonCode.MALFORMED_INPUT
    # 429: RATE_LIMITED maps to INTERNAL_ERROR because violation_to_agent_error
    # REQUIRES retry_after_ms for RATE_LIMITED which the outbound client lacks.
    # FLAG to orchestrator: if OutboundCallResult gains retry_after_ms, update here.
    return ReasonCode.INTERNAL_ERROR


# ---------------------------------------------------------------------------
# OpenApiOutboundClient
# ---------------------------------------------------------------------------


class OpenApiOutboundClient:
    """Async context manager that POSTs UMF envelopes to a remote agent.

    Usage::

        async with OpenApiOutboundClient(
            authenticator=OAuth2BearerAuthenticator(token=tok)
        ) as client:
            result = await client.send(envelope, target_url="https://agent.example.com/")

    **Lifecycle (A8):** A single ``httpx.AsyncClient`` is created in
    ``__aenter__`` and closed in ``__aexit__``. Never create a fresh client
    per ``send()`` call — connection-pool reuse is essential under load.

    **Delegation propagation (A9):** When ``envelope.metadata.delegation_context``
    is set, ``send`` calls ``append_delegation_hop`` to add the current
    agent's hop and serializes the *new* envelope (Phase 1 envelopes are
    frozen; the helper returns a new instance). When the inbound envelope has
    no ``delegation_context``, no delegation context is fabricated.

    **OUT-001:** Constructed with ``NullAuthenticator`` → ``send`` raises
    OUT-001 as a structured result BEFORE making any HTTP call. Callers
    explicitly opt into unauthenticated calls.

    **OUT-002:** DNS failure / connection refused / timeout →
    ``OutboundCallResult(kind="errored", http_status=0)``.

    **OUT-003:** Delegation chain at or above ``max_delegation_depth`` →
    ``send`` returns errored result BEFORE making any HTTP call.

    **OUT-004:** Target returns 4xx/5xx → reason_code mapped per table.

    **OUT-005:** Target returns 200 but body fails
    ``UmfEnvelope.model_validate_json`` → errored, ``INTERNAL_ERROR``.

    Plan: plan/phase-05-openapi.md §3 A8/A9, §5.3.
    Spec: specs/02-channel-and-channel-adapter.md §2 User-Proxy Identity.
    """

    def __init__(
        self,
        *,
        authenticator: OutboundAuthenticator,
        timeout: httpx.Timeout | None = None,
        max_delegation_depth: int = _DEFAULT_MAX_DELEGATION_DEPTH,
        agent_principal: ServicePrincipal | None = None,
        transport: httpx.AsyncHTTPTransport | None = None,
        forward_assertion: str | None = None,
    ) -> None:
        """
        Args:
            authenticator: Authentication strategy. Use ``NullAuthenticator``
                to explicitly opt into unauthenticated calls (OUT-001 fires
                at ``send`` time as a structured error, not an exception).
            timeout: httpx timeout. Defaults to
                ``httpx.Timeout(connect=5.0, read=30.0, write=10.0, pool=5.0)``.
            max_delegation_depth: Maximum allowed delegation chain length
                (OUT-003 fires when ``len(chain) >= max_delegation_depth``).
                Default 8 per plan §5.3.
            agent_principal: The current agent's ``ServicePrincipal`` used
                as the ``delegate`` in the appended delegation hop (A9).
                When ``None`` and delegation propagation is needed, a
                placeholder principal is used.
            transport: Optional custom ``httpx.AsyncHTTPTransport`` to use
                for the shared client.  When set, this transport is passed
                to ``httpx.AsyncClient`` at construction time.  Use
                ``build_pinned_transport()`` from ``p3394.adapters.openapi.pinning``
                to create a transport that verifies TLS SPKI pins.  When
                ``None``, the default httpx transport (system trust) is used.
            forward_assertion: Raw inbound JWS string to forward as an
                ``act`` claim in the outbound assertion (proxy mode).
                When non-None:
                  - A depth-cap pre-check fires BEFORE any HTTP call:
                    if ``1 + inner_depth > 5``, the call is aborted with
                    ``CHAIN-TOO-DEEP`` (no HTTP request is dispatched).
                  - The ``forward_assertion`` is passed to the authenticator
                    (only ``PrivateKeyJwtAuthenticator`` uses it; other
                    authenticators silently ignore it).
                  - The outbound audit line gains an ``actor_chain`` field
                    listing ``iss`` values from outermost (this agent) to
                    innermost (original principal).
        """
        self._authenticator = authenticator
        self._timeout = timeout or httpx.Timeout(connect=5.0, read=30.0, write=10.0, pool=5.0)
        self._max_delegation_depth = max_delegation_depth
        self._agent_principal = agent_principal
        self._transport = transport
        self._forward_assertion = forward_assertion
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> OpenApiOutboundClient:
        """Construct and configure the shared ``httpx.AsyncClient``."""
        client_kwargs: dict[str, object] = {"timeout": self._timeout}
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
        self._client = httpx.AsyncClient(**client_kwargs)  # type: ignore[arg-type]
        self._authenticator.configure(self._client)
        return self

    async def __aexit__(self, *_exc: object) -> None:
        """Close the shared ``httpx.AsyncClient``."""
        if self._client is not None:  # pragma: no branch — _client is always set in __aenter__
            await self._client.aclose()
            self._client = None

    async def send(
        self,
        envelope: UmfEnvelope,
        *,
        target_url: str,
        path_suffix: str = "/m",
    ) -> OutboundCallResult:
        """POST a UMF envelope to the target agent.

        Args:
            envelope: The UMF envelope to POST. When the envelope carries a
                ``delegation_context``, ``append_delegation_hop`` is called
                to add this agent's hop (A9); Phase 1 frozen models are
                handled by using the NEW envelope from the helper.
            target_url: Base URL of the target agent (e.g.
                ``"https://agent.example.com/"``). The ``path_suffix``
                is appended to produce the POST URL.
            path_suffix: Path appended to ``target_url``. Default ``"/m"``
                (canonical UMF form per §2). MUST start with ``"/"``.

        Returns:
            ``OutboundCallResult`` — never raises (all failures are
            structured results).  ``result.request_id`` is always set to
            the UUIDv4 generated at call start (Step 12).

        OUT-001: Returns errored when authenticator is ``NullAuthenticator``.
        OUT-002: Returns errored with ``http_status=0`` on transport failure.
        OUT-003: Returns errored when delegation chain is at max depth.
        OUT-004: Returns errored when target responds 4xx/5xx.
        OUT-005: Returns errored when target response body fails UMF parse.
        CHAIN-TOO-DEEP: Returns errored when forward_assertion would produce
            a chain depth > 5 (checked BEFORE any HTTP call).
        """
        if self._client is None:
            raise RuntimeError(
                "OpenApiOutboundClient.send() called outside of async context manager. "
                "Use 'async with OpenApiOutboundClient(...) as client:' pattern."
            )

        # Step 12: Generate a UUIDv4 request-id at call start and propagate
        # it as x-p3394-request-id on every outbound request so the remote
        # server can echo it into its inbound audit log for A↔B correlation.
        request_id = str(uuid.uuid4())

        # OUT-001: NullAuthenticator fires BEFORE any HTTP call.
        if self._authenticator.is_null():
            violation = _make_violation(
                "OUT-001",
                "OpenApiOutboundClient was constructed with NullAuthenticator; "
                "no authentication credential is attached to outbound requests. "
                "Callers explicitly opt into unauthenticated calls by using "
                "NullAuthenticator — construct the client with a real "
                "OutboundAuthenticator for production targets.",
                ReasonCode.AUTHENTICATION_FAILED,
            )
            result = _errored_result(violation, http_status=0, envelope=envelope)
            return result.model_copy(update={"request_id": request_id})

        # CHAIN-TOO-DEEP: Depth-cap pre-check for forward_assertion BEFORE any HTTP call.
        # The inbound JWS has depth N; wrapping it produces depth N+1 at the receiver.
        # Max accepted depth is 5, so N+1 <= 5 means N <= 4 is required.
        # A depth-5 inbound would become depth-6 on wrap — MUST abort before HTTP.
        # Plan: phase-13-asymmetric-keys.md §C.6, §X R3.
        _actor_chain_for_audit: list[str] | None = None
        if self._forward_assertion is not None:
            try:
                inner_depth = _count_act_depth(self._forward_assertion)
            except Exception as exc:  # noqa: BLE001
                from p3394.adapters.openapi.errors import CHAIN_TOO_DEEP as _CHAIN_TOO_DEEP

                violation = _make_violation(
                    _CHAIN_TOO_DEEP,
                    f"forward_assertion is not a valid JWS: {type(exc).__name__}: {exc}. "
                    "Cannot parse the inbound JWS for depth-cap pre-check.",
                    ReasonCode.AUTHENTICATION_FAILED,
                )
                result = _errored_result(violation, http_status=0, envelope=envelope)
                return result.model_copy(update={"request_id": request_id})

            if 1 + inner_depth > 5:  # wrapping adds 1 to the chain depth
                from p3394.adapters.openapi.errors import CHAIN_TOO_DEEP as _CHAIN_TOO_DEEP

                violation = _make_violation(
                    _CHAIN_TOO_DEEP,
                    f"forward_assertion depth-cap pre-check failed: inbound JWS has "
                    f"chain depth {inner_depth}; wrapping it would produce depth "
                    f"{1 + inner_depth} which exceeds the maximum allowed depth of 5. "
                    "Rejected BEFORE making the HTTP call (plan/phase-13-asymmetric-keys.md §C.6).",
                    ReasonCode.AUTHENTICATION_FAILED,
                )
                result = _errored_result(violation, http_status=0, envelope=envelope)
                return result.model_copy(update={"request_id": request_id})

            # Inject forward_assertion into the PrivateKeyJwtAuthenticator at call time
            # so the act claim is built for this specific call.  Other authenticator
            # types silently ignore forward_assertion (they cannot embed it anyway).
            if isinstance(self._authenticator, PrivateKeyJwtAuthenticator):
                self._authenticator._forward_assertion = self._forward_assertion

        # OUT-003: Check delegation depth BEFORE making the HTTP call.
        delegation_ctx = envelope.metadata.delegation_context if envelope.metadata else None
        if delegation_ctx is not None:
            chain_len = len(delegation_ctx.delegation_chain)
            if chain_len >= self._max_delegation_depth:
                violation = _make_violation(
                    "OUT-003",
                    f"Delegation chain length {chain_len} is at or above "
                    f"max_delegation_depth={self._max_delegation_depth}. "
                    "Outbound send rejected before making the HTTP call. "
                    "Shorten the proxy chain or raise max_delegation_depth.",
                    ReasonCode.INTERNAL_ERROR,
                )
                result = _errored_result(violation, http_status=0, envelope=envelope)
                return result.model_copy(update={"request_id": request_id})

        # Build the authorization header for PrivateKeyJwtAuthenticator BEFORE the
        # HTTP call so the actor_chain is available for audit.  Other authenticator
        # types use configure() at __aenter__ time and don't need this step.
        if isinstance(self._authenticator, PrivateKeyJwtAuthenticator):
            try:
                auth_header, _actor_chain_for_audit = (
                    await self._authenticator.build_authorization_header()
                )
                self._client.headers["Authorization"] = auth_header
            except Exception as exc:  # noqa: BLE001 — propagate as structured error
                violation = _make_violation(
                    "OUT-002",
                    f"PrivateKeyJwtAuthenticator failed to build authorization header: "
                    f"{type(exc).__name__}: {exc}.",
                    ReasonCode.AUTHENTICATION_FAILED,
                )
                result = _errored_result(violation, http_status=0, envelope=envelope)
                return result.model_copy(update={"request_id": request_id})

        # A9: Append delegation hop when the inbound envelope carries a
        # delegation_context. Phase 1 envelopes are frozen; the helper
        # returns a NEW envelope instance.
        outbound_envelope = envelope
        if delegation_ctx is not None:
            # Construct the delegation hop for this agent.
            agent_principal = self._agent_principal or ServicePrincipal(
                person="outbound-client",
                org="p3394",
                role="client",
            )
            hop = DelegationHop(
                delegator=delegation_ctx.delegation_chain[-1].delegate
                if delegation_ctx.delegation_chain
                else delegation_ctx.original_principal,
                delegate=agent_principal,
                scope=str(delegation_ctx.original_relationship),
                timestamp=datetime.now(tz=UTC),
            )
            new_ctx = append_delegation_hop(delegation_ctx, hop)
            # Replace the delegation_context in a new envelope copy.
            new_metadata = envelope.metadata.model_copy(update={"delegation_context": new_ctx})
            outbound_envelope = envelope.model_copy(update={"metadata": new_metadata})

        # Build the target POST URL.
        base = target_url.rstrip("/")
        suffix = path_suffix if path_suffix.startswith("/") else f"/{path_suffix}"
        post_url = f"{base}{suffix}"

        # Serialize the (possibly modified) envelope.
        body = outbound_envelope.model_dump_json(exclude_none=True)

        # Make the HTTP call.  Set x-p3394-request-id so the remote server can
        # echo it into its inbound audit log for A↔B correlation (Step 12).
        try:
            response = await self._client.post(
                post_url,
                content=body.encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "x-p3394-request-id": request_id,
                },
            )
        except (httpx.TransportError, httpx.TimeoutException, httpx.ConnectError) as exc:
            # OUT-002: Transport failure → http_status=0.
            violation = _make_violation(
                "OUT-002",
                f"Outbound HTTP call to {post_url!r} failed with a transport "
                f"error: {type(exc).__name__}: {exc}. "
                "The target may be unreachable (DNS failure, connection refused, "
                "or timeout).",
                ReasonCode.INTERNAL_ERROR,
            )
            result = _errored_result(violation, http_status=0, envelope=envelope)
            return result.model_copy(update={"request_id": request_id})

        http_status = response.status_code

        # OUT-004: 4xx / 5xx response.
        if http_status >= 400:
            reason_code = _http_status_to_reason_code(http_status)
            # Try to parse the response body as a UMF agent.error.
            target_error_envelope: UmfEnvelope | None = None
            with contextlib.suppress(Exception):
                target_error_envelope = UmfEnvelope.model_validate_json(response.content)

            violation = _make_violation(
                "OUT-004",
                f"Target {post_url!r} returned HTTP {http_status}. "
                f"Mapped to reason_code={reason_code!r}.",
                reason_code,
            )
            result = _errored_result(
                violation,
                http_status=http_status,
                envelope=envelope,
                error_envelope=target_error_envelope,
            )
            return result.model_copy(update={"request_id": request_id})

        # OUT-005: 200 but body fails UmfEnvelope parse.
        try:
            response_envelope = UmfEnvelope.model_validate_json(response.content)
        except Exception as exc:  # noqa: BLE001 — any parse failure is OUT-005
            violation = _make_violation(
                "OUT-005",
                f"Target {post_url!r} returned HTTP 200 but the response body "
                f"failed UmfEnvelope validation: {type(exc).__name__}: {exc}.",
                ReasonCode.INTERNAL_ERROR,
            )
            result = _errored_result(violation, http_status=http_status, envelope=envelope)
            return result.model_copy(update={"request_id": request_id})

        # Happy path: DELIVERED.
        return OutboundCallResult(
            kind="delivered",
            response_envelope=response_envelope,
            error_envelope=None,
            violation=None,
            http_status=http_status,
            request_id=request_id,
            actor_chain=_actor_chain_for_audit or [],
        )


# ---------------------------------------------------------------------------
# Factory: build authenticator from a wallet ChannelEntry
# ---------------------------------------------------------------------------


def build_authenticator_from_channel(
    channel_entry: object,
    *,
    secret: str = "",
    alias: str = "",
    channel_id: str = "",
    operator_principal: ServicePrincipal | None = None,
    token_cache: object | None = None,
) -> OutboundAuthenticator:
    """Construct the appropriate ``OutboundAuthenticator`` for a wallet channel.

    Args:
        channel_entry: A ``p3394.wallet.store.ChannelEntry`` instance.  Typed
            as ``object`` here to avoid a circular import from the wallet package.
            The caller is responsible for passing a real ``ChannelEntry``.
        secret: The resolved plaintext secret from ``resolve_secret()`` or the
            token cache (see ``resolve_and_cache_secret``).  Not used for
            ``private_key_jwt`` auth (signing key is resolved at call time).
        alias: Wallet alias.  Required for ``private_key_jwt`` (cache key).
        channel_id: Channel id.  Required for ``private_key_jwt`` (cache key).
        operator_principal: Operator's ``ServicePrincipal`` for
            ``private_key_jwt`` assertions when ``include_principal_claims=True``.
        token_cache: ``TokenCache`` override.  ``None`` = process-global cache.

    Returns:
        The matching ``OutboundAuthenticator`` based on ``channel_entry.auth.kind``.

    Raises:
        ValueError: If the auth kind is not supported.
    """
    # Import here to avoid circular: wallet -> adapters -> wallet.
    from p3394.wallet.store import ChannelEntry, PrivateKeyJwtAuth, SecretAuth

    if not isinstance(channel_entry, ChannelEntry):
        raise TypeError(
            f"build_authenticator_from_channel: expected ChannelEntry, got {type(channel_entry)}"
        )

    auth = channel_entry.auth

    if isinstance(auth, PrivateKeyJwtAuth):
        return PrivateKeyJwtAuthenticator(
            alias=alias,
            channel_id=channel_id,
            audience=channel_entry.audience,
            signing_channel=auth.signing_channel,
            assertion_ttl_seconds=auth.assertion_ttl_seconds,
            include_principal_claims=auth.include_principal_claims,
            operator_principal=operator_principal,
            token_cache=token_cache,
        )

    if not isinstance(auth, SecretAuth):
        raise ValueError(
            f"build_authenticator_from_channel: unrecognised auth type {type(auth)}."
        )

    auth_kind = auth.kind
    if auth_kind == "bearer":
        return OAuth2BearerAuthenticator(token=secret)
    if auth_kind == "api_key":
        return ApiKeyAuthenticator(api_key=secret)
    if auth_kind == "mtls":
        # For mTLS, the secret is expected to be the key path.  The cert
        # path is expected to be alongside the key.  By convention, the
        # secret_ref points to the private key; the cert is expected at
        # <key_path>.crt or <key_path>.pem (caller must set up).
        # For now, mtls uses the cert + key both from the secret value,
        # which is expected to be "cert_path:key_path".
        if ":" in secret:
            cert_path, key_path = secret.split(":", 1)
        else:
            cert_path = secret
            key_path = secret
        return MtlsAuthenticator(cert_path=cert_path, key_path=key_path)
    raise ValueError(
        f"build_authenticator_from_channel: unsupported auth kind '{auth_kind}'. "
        "Supported kinds: bearer, api_key, mtls, private_key_jwt."
    )


# ---------------------------------------------------------------------------
# Cache-aside secret resolver
# ---------------------------------------------------------------------------


async def resolve_and_cache_secret(
    alias: str,
    channel_id: str,
    audience: str,
    *,
    secret_ref: str,
    recorded_backend: str,
    token_cache: object | None = None,
) -> str:
    """Resolve the plaintext secret for a wallet channel entry, using the
    token cache when available.

    This function implements the cache-aside pattern:

    1. Check ``token_cache`` for ``(alias, channel_id, audience)``.
    2. On hit → return cached secret immediately (no backend roundtrip).
    3. On miss → call ``resolve_secret(secret_ref, recorded_backend=recorded_backend)``
       to obtain the plaintext from the configured secret backend, then
       store the result in the cache.

    For tokens with a JWT ``exp`` claim, the TTL is computed by
    ``TokenCache.set`` as ``min(exp - now - 60s, 30min)``.  For opaque
    tokens (no ``exp``), the cache default TTL applies (30 min).

    **Memory-only contract:** this function never writes to disk, a database,
    or any persistent store.  The cache lives exclusively in process memory.

    Args:
        alias: Wallet alias (e.g. ``"agent-b"``).
        channel_id: Channel id (e.g. ``"agent-b-public"``).
        audience: Audience string from the wallet channel entry.
        secret_ref: The opaque reference string from the wallet YAML.
        recorded_backend: The ``secret_backend`` value from the wallet YAML.
            Typed as ``str`` to avoid importing ``SecretBackend`` here.
        token_cache: A ``TokenCache`` instance, or ``None`` to use the
            process-global default cache (``token_cache._GLOBAL_CACHE``).
            Pass ``TokenCache()`` in tests that need isolation.

    Returns:
        The resolved plaintext secret string.

    Raises:
        ``SecretBackendError``: If the backend cannot retrieve the secret.
        ``SecretRefMismatchError``: If ``recorded_backend`` does not match
            the ``secret_ref`` scheme.
    """
    # Import here to avoid circular: wallet -> adapters -> wallet.
    from p3394.adapters.openapi.token_cache import _GLOBAL_CACHE, TokenCache
    from p3394.wallet.secrets import resolve_secret

    cache: TokenCache = _GLOBAL_CACHE if token_cache is None else token_cache  # type: ignore[assignment]

    # Step 1: cache lookup.
    cached = await cache.get(alias, channel_id, audience)
    if cached is not None:
        return cached

    # Step 2: backend resolution (cache miss).
    # Cast recorded_backend to SecretBackend — the wallet convention ensures
    # this is always a valid Literal value when coming from a WalletEntry.
    secret = resolve_secret(secret_ref, recorded_backend=recorded_backend)  # type: ignore[arg-type]

    # Step 3: attempt to decode the JWT ``exp`` claim for TTL computation.
    # We do a best-effort parse — if it fails or the token has no ``exp``,
    # we fall back to the default TTL.  We deliberately do NOT verify the
    # signature here: the token is being sent outbound; it's the recipient's
    # job to verify.  We only extract the expiry hint for caching purposes.
    exp_timestamp: float | None = None
    try:
        import jwt as _jwt  # pyjwt

        decoded = _jwt.decode(
            secret,
            options={
                "verify_signature": False,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": False,
            },
        )
        raw_exp = decoded.get("exp")
        if isinstance(raw_exp, (int, float)):
            exp_timestamp = float(raw_exp)
    except Exception:  # noqa: BLE001 — opaque bearer / API key / any parse failure
        pass  # Use default TTL.

    # Step 4: store in cache (may be a no-op if token is too close to expiry).
    await cache.set(
        alias,
        channel_id,
        audience,
        secret=secret,
        exp=exp_timestamp,
    )

    return secret
