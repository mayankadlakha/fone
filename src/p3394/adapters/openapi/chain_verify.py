"""act chain verification for inbound federated JWT assertions.

# Spec: specs/05-security.md §5 Principal-Scoped Access Token
# Spec: specs/05-security.md §"Federated trust via principal-registry extension"
# Plan: plan/phase-13-asymmetric-keys.md §"Federated trust" + item 9

Implements ``verify_act_chain``: a recursive, depth-capped verifier for
nested-JWS delegation chains (the ``act`` claim convention used by Phase 13
federated ``private_key_jwt`` auth).

## Chain model

An inbound JWT may carry an ``act`` claim whose value is::

    {
      "iss": "<inner-issuer>",
      "sub": "<inner-subject>",
      "jwt": "<fully-signed inner JWS string>"
    }

The outer JWT was signed by an intermediate agent (the proxy); the inner
JWS (``act.jwt``) was signed by the *original* principal.  Each hop in the
chain is independently verified against that hop's pinned JWKS.

**Depth convention** — outermost JWS is depth 0; its ``act.jwt`` is depth 1;
and so on.  At depth 5 the hop is accepted (exactly at the cap).  Depth 6 is
rejected with ``CHAIN-TOO-DEEP``.

**Same-target invariant** — every hop's ``aud`` MUST equal the receiving
channel's id.  The receiving server has pinned JWKS for each ``iss`` in its
principal registry; a hop whose ``aud`` addresses a different channel would
mean the key material comes from a registry entry not associated with *this*
server.  Cross-target chains are out of scope (Phase 13 §"Out of scope").

**Non-escalation** — the resolved principal in ``ChainVerificationResult``
is always the innermost (the original principal).  Intermediate hops are
recorded in ``actor_chain`` for audit only; they do not affect relationship
resolution.

## Error codes emitted

  CHAIN-TOO-DEEP         depth > 5
  CHAIN-ENVELOPE-MISMATCH  act.iss/sub do not match inner JWS claims
  CHAIN-UNKNOWN-ISS      a hop's iss is not in the principal registry
  FEDERATED-UNKNOWN-ISS  outer issuer not in the registry (no chain case)
  FEDERATED-WRONG-AUDIENCE  aud not in the accepted_audiences list
  JTI-REPLAY             jti already seen in the per-iss replay cache
  PIN-MISMATCH           JWKS document hash differs from the configured pin
  JWT-ALG-NONE-FORBIDDEN  alg=none rejected unconditionally
  JWT-EXPIRED            exp claim in the past beyond clock skew
  JWT-NOT-YET-VALID      iat claim in the future beyond clock skew

## Logging hygiene

JWT bodies (claims) are NEVER logged.  The following fields ARE safe to log:
kid, alg, iss, aud, jti, outcome, depth.  This matches the Phase 13 §"Logging
hygiene" rule: "forbid logging signed JWT bodies (kid, alg, iss, aud, outcome
are loggable; full claims are not)".

Imports flow downstream only:
  - stdlib: dataclasses, time, typing
  - jwt (PyJWT[crypto])
  - p3394.adapters.openapi.errors (Phase 13 error codes)
  - p3394.adapters.openapi.jwks (JwksKeyResolver, JwksFetchError, JwksPinMismatchError)
  - p3394.adapters.openapi.replay_cache (JtiReplayCache)
  - p3394.security.principal_store (PrincipalEntry, get_entry)
  - p3394.umf (ServicePrincipal)
  - p3394.logging (AUTH, get_logger)

Never imports from app.py, outbound.py, extractors.py, or document.py.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import jwt

from p3394.adapters.openapi.errors import (
    CHAIN_ENVELOPE_MISMATCH,
    CHAIN_TOO_DEEP,
    CHAIN_UNKNOWN_ISS,
    FEDERATED_UNKNOWN_ISS,
    FEDERATED_WRONG_AUDIENCE,
    JTI_REPLAY,
    PIN_MISMATCH,
)
from p3394.adapters.openapi.jwks import JwksFetchError, JwksPinMismatchError
from p3394.adapters.openapi.replay_cache import JtiReplayCache
from p3394.logging import AUTH, get_logger
from p3394.security.principal_store import FederatedTrust, PrincipalEntry
from p3394.umf import ServicePrincipal

__all__ = [
    "ChainHop",
    "ChainVerificationResult",
    "JwksResolver",
    "JwksResolverFactory",
    "PrincipalLookup",
    "verify_act_chain",
]

_LOG = get_logger(AUTH)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Maximum allowed depth (depth-5 is accepted; depth-6 is rejected).
_MAX_DEPTH: int = 5

# Required typ header value for Phase 13 federated assertions.
_REQUIRED_TYP: str = "p3394-assertion+jwt"

# Default clock-skew tolerance in seconds.
_DEFAULT_CLOCK_SKEW: int = 30

# ---------------------------------------------------------------------------
# Protocols / type aliases
# ---------------------------------------------------------------------------


class PrincipalLookup(Protocol):
    """Callable that resolves a channel_unique_id to a PrincipalEntry or None.

    In production this is ``get_entry`` from ``p3394.security.principal_store``
    (partially applied with ``path=<path>``).  In tests it is a plain dict
    lookup.
    """

    def __call__(self, channel_unique_id: str) -> PrincipalEntry | None:
        """Return the entry for *channel_unique_id*, or None if not found."""
        ...


class JwksResolver(Protocol):
    """Protocol for any object that can resolve a JWT signing key by kid.

    Compatible with ``JwksKeyResolver.get_key``.  Tests may supply any
    object implementing this single method.
    """

    async def get_key(self, kid: str) -> jwt.PyJWK:
        """Return the ``PyJWK`` for *kid*.

        Raises:
            JwksFetchError:      On network or key-miss errors.
            JwksPinMismatchError: On document-hash pin mismatch.
        """
        ...


class JwksResolverFactory(Protocol):
    """Callable that constructs (or retrieves) a JWKS key resolver by URL.

    The factory is invoked once per distinct ``jwks_url`` encountered during
    chain verification.  Implementations may return a cached resolver for
    URLs seen previously.

    The returned object MUST implement an ``async get_key(kid: str) -> jwt.PyJWK``
    method (compatible with ``JwksKeyResolver.get_key``).

    Args:
        jwks_url:        HTTPS URL of the peer's JWKS endpoint.
        jwks_pin_sha256: Expected document-hash pin (lowercase hex).
                         ``None`` means no pin check — not recommended for
                         production but allowed for tests.

    Returns:
        A ``JwksResolver``-compatible object.
    """

    def __call__(self, jwks_url: str, jwks_pin_sha256: str | None) -> JwksResolver:
        """Return a resolver for *jwks_url*."""
        ...


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainHop:
    """Metadata for a single verified hop in the delegation chain.

    Populated from outermost to innermost.  The audit log records these in
    order; the final ``actor_chain`` in ``ChainVerificationResult`` is the
    full list.

    Fields are deliberately narrow — no JWT claims, no key material, no
    signatures (logging hygiene: Phase 13 §"Logging hygiene").
    """

    iss: str
    """The hop's JWT ``iss`` claim."""

    sub: str
    """The hop's JWT ``sub`` claim."""

    depth: int
    """Depth at which this hop was verified (0 = outermost)."""


@dataclass
class ChainVerificationResult:
    """Result of ``verify_act_chain``.

    On success:
        ``ok = True``, ``principal`` is the innermost resolved
        ``ServicePrincipal``, ``actor_chain`` lists all hops
        outermost-to-innermost.

    On failure:
        ``ok = False``, ``error_code`` names the rejection code, ``message``
        is a self-describing operator-facing string.  ``principal`` and
        ``actor_chain`` may be partial (populated up to the failing hop).
    """

    ok: bool = False
    """True iff the full chain verified without error."""

    principal: ServicePrincipal | None = None
    """Resolved service principal from the innermost hop (non-escalation)."""

    actor_chain: list[ChainHop] = field(default_factory=list)
    """Hops from outermost (depth 0) to innermost, in order."""

    error_code: str | None = None
    """Machine-readable rejection code on failure."""

    message: str | None = None
    """Self-describing operator-facing description of the failure."""


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _fail(code: str, msg: str) -> ChainVerificationResult:
    """Shorthand: return a failed result with *code* and *msg*."""
    _LOG.warning(
        "chain-verify: rejection code=%s message=%s",
        code,
        msg,
    )
    return ChainVerificationResult(ok=False, error_code=code, message=msg)


def _decode_unverified(jws: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Decode a JWS without signature verification.

    Returns ``(header_dict, payload_dict)``.

    Raises:
        jwt.DecodeError: on malformed token.
    """
    header = jwt.get_unverified_header(jws)
    payload: dict[str, Any] = jwt.decode(
        jws,
        options={"verify_signature": False},
        algorithms=jwt.algorithms.get_default_algorithms().keys(),  # type: ignore[arg-type]
    )
    return header, payload


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


async def verify_act_chain(
    jws: str,
    *,
    recipient_channel_id: str,
    jwks_resolver_factory: JwksResolverFactory,
    replay_cache: JtiReplayCache,
    principal_lookup: PrincipalLookup,
    depth: int = 0,
    clock_skew: int = _DEFAULT_CLOCK_SKEW,
    _actor_chain: list[ChainHop] | None = None,
) -> ChainVerificationResult:
    """Verify a nested-JWS act chain recursively.

    Args:
        jws: The JWS string to verify at this depth.
        recipient_channel_id: The receiving channel's id — every hop's ``aud``
            MUST equal this string (same-target invariant).
        jwks_resolver_factory: Callable ``(jwks_url, jwks_pin_sha256) -> JwksKeyResolver``
            (or equivalent async resolver with a ``get_key(kid)`` method).
            Called once per unique ``jwks_url``; the caller is responsible for
            resolver lifecycle (aclose at server shutdown).
        replay_cache: Per-process JTI replay-protection cache.  The ``(iss, jti)``
            key ensures per-issuer scoping.
        principal_lookup: Callable ``(channel_unique_id) -> PrincipalEntry | None``.
            Used to resolve each hop's ``iss`` to a ``PrincipalEntry`` which
            carries the ``federated_trust`` block (JWKS URL, pin, allowed algs,
            accepted audiences).
        depth: Current recursion depth (0 = outermost call).  Callers must
            not set this; it is managed by the recursive calls internally.
        clock_skew: Clock-skew tolerance in seconds (default 30).
        _actor_chain: Internal — accumulates hops across recursion.  Do not set.

    Returns:
        ``ChainVerificationResult`` — see the dataclass for fields.

    Depth convention:
        ``depth=0`` is the outermost JWS.  ``depth=5`` is accepted (at the
        cap).  ``depth=6`` is rejected with ``CHAIN-TOO-DEEP`` before any
        verification is attempted.  Callers outside of recursion never set
        ``depth``; it is incremented by this function before recursing into
        ``act.jwt``.
    """
    if _actor_chain is None:
        _actor_chain = []

    # ------------------------------------------------------------------
    # Guard: depth cap
    # ------------------------------------------------------------------
    # depth-5 is accepted; depth-6 is the first to be rejected.
    if depth > _MAX_DEPTH:
        return _fail(
            CHAIN_TOO_DEEP,
            f"{CHAIN_TOO_DEEP}: act chain depth {depth} exceeds the maximum of "
            f"{_MAX_DEPTH}.  A delegation chain may be at most {_MAX_DEPTH} hops "
            "(depth 0 = outermost, depth 5 = deepest accepted).  "
            "Reject the chain — excessive depth indicates misconfiguration or abuse.",
        )

    # ------------------------------------------------------------------
    # Step 1: Decode the outer JWS without verifying the signature.
    # ------------------------------------------------------------------
    try:
        header, payload = _decode_unverified(jws)
    except jwt.DecodeError as exc:
        return _fail(
            CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS,
            f"chain-verify: malformed JWS at depth={depth}: {exc}.  "
            "The token is not a valid JWT.",
        )

    iss: str = str(payload.get("iss", ""))
    sub: str = str(payload.get("sub", ""))
    aud_raw: Any = payload.get("aud", "")
    jti: str = str(payload.get("jti", ""))
    exp_val: Any = payload.get("exp")
    iat_val: Any = payload.get("iat")
    typ: str = str(header.get("typ", ""))
    alg: str = str(header.get("alg", ""))
    kid: str = str(header.get("kid", ""))

    # ------------------------------------------------------------------
    # Step 2: typ check — must be p3394-assertion+jwt
    # ------------------------------------------------------------------
    if typ.lower() != _REQUIRED_TYP.lower():
        code = CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS
        return _fail(
            code,
            f"chain-verify: depth={depth} iss={iss!r}: JWT 'typ' header is "
            f"{typ!r}; expected {_REQUIRED_TYP!r}.  Cross-protocol token confusion "
            "is rejected unconditionally.",
        )

    # ------------------------------------------------------------------
    # Step 3: alg=none check (defense in depth — also caught by PyJWT)
    # ------------------------------------------------------------------
    if alg.lower() == "none":
        code = CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS
        return _fail(
            code,
            f"chain-verify: depth={depth} iss={iss!r}: JWT 'alg' is 'none'.  "
            "The 'none' algorithm bypasses signature verification and is "
            "unconditionally rejected.",
        )

    # ------------------------------------------------------------------
    # Step 4: Resolve the issuer from the principal registry.
    # ------------------------------------------------------------------
    entry: PrincipalEntry | None = principal_lookup(iss)
    if entry is None:
        unknown_code = CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS
        return _fail(
            unknown_code,
            f"{unknown_code}: depth={depth} iss={iss!r} is not registered in the "
            "principal registry.  Every hop in a delegation chain must resolve to a "
            "known principal entry.  Add the peer via 'fone principals add --federated'.",
        )

    federated: FederatedTrust | None = entry.federated_trust
    if federated is None:
        unknown_code = CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS
        return _fail(
            unknown_code,
            f"{unknown_code}: depth={depth} iss={iss!r} has a principal entry but no "
            "'federated_trust' block.  A federated_trust block with jwks_url and "
            "jwks_pin_sha256 is required to accept self-signed assertions from this peer.",
        )

    # ------------------------------------------------------------------
    # Step 5: Audience check (same-target invariant).
    # ------------------------------------------------------------------
    aud: str = (aud_raw[0] if aud_raw else "") if isinstance(aud_raw, list) else str(aud_raw)
    if aud != recipient_channel_id:
        return _fail(
            FEDERATED_WRONG_AUDIENCE,
            f"{FEDERATED_WRONG_AUDIENCE}: depth={depth} iss={iss!r}: JWT 'aud'={aud!r} "
            f"does not match the receiving channel id {recipient_channel_id!r} "
            "(same-target invariant — every hop must address the same recipient channel).  "
            "Cross-target delegation chains are not supported in Phase 13.",
        )

    # Check aud is in the peer's accepted_audiences list.
    if recipient_channel_id not in federated.accepted_audiences:
        return _fail(
            FEDERATED_WRONG_AUDIENCE,
            f"{FEDERATED_WRONG_AUDIENCE}: depth={depth} iss={iss!r}: receiving channel "
            f"{recipient_channel_id!r} is not in the peer's accepted_audiences list "
            f"{federated.accepted_audiences!r}.  Update the peer's principal entry to "
            "include this channel in accepted_audiences.",
        )

    # ------------------------------------------------------------------
    # Step 6: alg allowlist check (per-peer algorithm restriction).
    # ------------------------------------------------------------------
    effective_issuer = federated.effective_issuer(entry.channel_unique_id)
    allowed_algs = [a for a in federated.allowed_algorithms if a.lower() != "none"]
    if alg and alg not in allowed_algs:
        code = CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS
        return _fail(
            code,
            f"chain-verify: depth={depth} iss={iss!r}: JWT 'alg'={alg!r} is not in "
            f"the per-peer algorithm allowlist {allowed_algs!r} for issuer "
            f"{effective_issuer!r}.  Re-issue the token with an allowed algorithm.",
        )

    # ------------------------------------------------------------------
    # Step 7: JWKS resolution + signature verification.
    # ------------------------------------------------------------------
    resolver = jwks_resolver_factory(federated.jwks_url, federated.jwks_pin_sha256)
    try:
        signing_key = await resolver.get_key(kid)
    except JwksPinMismatchError as exc:
        return _fail(
            PIN_MISMATCH,
            f"{PIN_MISMATCH}: depth={depth} iss={iss!r}: {exc}.  "
            "The JWKS document hash differs from the configured pin.  "
            "If the peer legitimately rotated its keys, update the pin via "
            "'fone principals edit'.",
        )
    except JwksFetchError as exc:
        return _fail(
            CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS,
            f"chain-verify: depth={depth} iss={iss!r}: JWKS resolution failed "
            f"({exc.code}): {exc}.  Cannot verify the token signature.",
        )

    # Verify the JWT signature.
    now = int(time.time())
    try:
        verified_claims: dict[str, Any] = jwt.decode(
            jws,
            signing_key,
            algorithms=allowed_algs,
            # Disable PyJWT's aud check — we enforce it manually above to
            # produce a precise error code (FEDERATED-WRONG-AUDIENCE).
            options={
                "verify_aud": False,
                # Do NOT disable exp/iat — we check them ourselves below.
                "verify_exp": False,
                "verify_iat": False,
            },
            leeway=clock_skew,
        )
    except jwt.InvalidSignatureError:
        code = CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS
        return _fail(
            code,
            f"chain-verify: depth={depth} iss={iss!r}: JWT signature verification "
            "failed.  The token was not signed with the key at the peer's JWKS URL.",
        )
    except jwt.exceptions.DecodeError as exc:
        code = CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS
        return _fail(
            code,
            f"chain-verify: depth={depth} iss={iss!r}: JWT decode failed: {exc}.",
        )
    except jwt.PyJWTError as exc:
        code = CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS
        return _fail(
            code,
            f"chain-verify: depth={depth} iss={iss!r}: JWT error: {exc}.",
        )

    # Use claims from the verified decode going forward (they are authoritative).
    iss = str(verified_claims.get("iss", iss))
    sub = str(verified_claims.get("sub", sub))
    jti = str(verified_claims.get("jti", jti))
    exp_val = verified_claims.get("exp")
    iat_val = verified_claims.get("iat")

    # ------------------------------------------------------------------
    # Step 8: Manual exp / iat checks.
    # ------------------------------------------------------------------
    if exp_val is None:
        code = CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS
        return _fail(
            code,
            f"chain-verify: depth={depth} iss={iss!r}: JWT is missing 'exp' claim.  "
            "All Phase 13 assertions must include an explicit expiry.",
        )
    try:
        exp_int = int(exp_val)
    except (TypeError, ValueError):
        code = CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS
        return _fail(
            code,
            f"chain-verify: depth={depth} iss={iss!r}: JWT 'exp' is not an integer: "
            f"{exp_val!r}.",
        )
    if exp_int < now - clock_skew:
        code = CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS
        return _fail(
            code,
            f"chain-verify: depth={depth} iss={iss!r}: JWT has expired "
            f"(exp={exp_int}, now={now}, skew={clock_skew}).  "
            "The token is no longer valid.  Re-authenticate and retry.",
        )

    if iat_val is not None:
        try:
            iat_int = int(iat_val)
        except (TypeError, ValueError):
            iat_int = None
        if iat_int is not None and iat_int > now + clock_skew:
            code = CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS
            return _fail(
                code,
                f"chain-verify: depth={depth} iss={iss!r}: JWT 'iat' is in the future "
                f"(iat={iat_int}, now={now}, skew={clock_skew}).  "
                "Check clock synchronisation on the issuer's host.",
            )

    # ------------------------------------------------------------------
    # Step 9: JTI replay check (per-iss scoped).
    # ------------------------------------------------------------------
    if not jti:
        code = CHAIN_UNKNOWN_ISS if depth > 0 else FEDERATED_UNKNOWN_ISS
        return _fail(
            code,
            f"chain-verify: depth={depth} iss={iss!r}: JWT is missing 'jti' claim.  "
            "All Phase 13 assertions must include a unique token id for replay protection.",
        )

    fresh = await replay_cache.check_and_record(iss=iss, jti=jti, exp=exp_int)
    if not fresh:
        return _fail(
            JTI_REPLAY,
            f"{JTI_REPLAY}: depth={depth} iss={iss!r} jti={jti!r}: token jti has "
            "already been seen.  This is a replay — reject the request.  "
            "Each assertion must carry a unique jti.",
        )

    # ------------------------------------------------------------------
    # Step 10: Record this hop.
    # ------------------------------------------------------------------
    _LOG.debug(
        "chain-verify: depth=%d iss=%r sub=%r jti=%r: hop verified",
        depth,
        iss,
        sub,
        jti,
    )
    _actor_chain.append(ChainHop(iss=iss, sub=sub, depth=depth))

    # ------------------------------------------------------------------
    # Step 11: Recurse into act.jwt if present.
    # ------------------------------------------------------------------
    act_claim: dict[str, Any] | None = verified_claims.get("act")
    if act_claim is not None:
        # Cross-check act.iss/sub against the inner JWS's actual claims BEFORE
        # we verify the inner JWS — if the outer envelope lies about the inner
        # identity, we reject with CHAIN-ENVELOPE-MISMATCH.
        act_iss_outer: str = str(act_claim.get("iss", ""))
        act_sub_outer: str = str(act_claim.get("sub", ""))
        inner_jws: str = str(act_claim.get("jwt", ""))

        if not inner_jws:
            return _fail(
                CHAIN_ENVELOPE_MISMATCH,
                f"{CHAIN_ENVELOPE_MISMATCH}: depth={depth} iss={iss!r}: 'act' claim "
                "is present but 'act.jwt' is missing or empty.  The inner JWS string "
                "is required for nested-JWS delegation.",
            )

        # Decode inner JWS without verification to get inner claims for cross-check.
        try:
            _inner_header, inner_payload = _decode_unverified(inner_jws)
        except jwt.DecodeError as exc:
            return _fail(
                CHAIN_ENVELOPE_MISMATCH,
                f"{CHAIN_ENVELOPE_MISMATCH}: depth={depth} iss={iss!r}: 'act.jwt' "
                f"is not a valid JWT: {exc}.",
            )

        inner_iss: str = str(inner_payload.get("iss", ""))
        inner_sub: str = str(inner_payload.get("sub", ""))

        if act_iss_outer != inner_iss:
            return _fail(
                CHAIN_ENVELOPE_MISMATCH,
                f"{CHAIN_ENVELOPE_MISMATCH}: depth={depth} iss={iss!r}: "
                f"outer 'act.iss'={act_iss_outer!r} does not match inner JWS "
                f"'iss'={inner_iss!r}.  The outer envelope claims a delegation chain "
                "that the inner signature does not support.  Reject the chain.",
            )

        if act_sub_outer != inner_sub:
            return _fail(
                CHAIN_ENVELOPE_MISMATCH,
                f"{CHAIN_ENVELOPE_MISMATCH}: depth={depth} iss={iss!r}: "
                f"outer 'act.sub'={act_sub_outer!r} does not match inner JWS "
                f"'sub'={inner_sub!r}.  The outer envelope claims a delegation chain "
                "that the inner signature does not support.  Reject the chain.",
            )

        # Recurse into the inner JWS at depth+1.
        inner_result = await verify_act_chain(
            inner_jws,
            recipient_channel_id=recipient_channel_id,
            jwks_resolver_factory=jwks_resolver_factory,
            replay_cache=replay_cache,
            principal_lookup=principal_lookup,
            depth=depth + 1,
            clock_skew=clock_skew,
            _actor_chain=_actor_chain,
        )
        if not inner_result.ok:
            return inner_result

        # Non-escalation: the original principal is the innermost; propagate it up.
        return ChainVerificationResult(
            ok=True,
            principal=inner_result.principal,
            actor_chain=_actor_chain,
        )

    # ------------------------------------------------------------------
    # Step 12: No act claim — this is the innermost (original) principal.
    # ------------------------------------------------------------------
    # Resolve the ServicePrincipal from the principal entry.
    original_principal: ServicePrincipal = entry.principal

    return ChainVerificationResult(
        ok=True,
        principal=original_principal,
        actor_chain=_actor_chain,
    )
