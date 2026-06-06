"""Token extractor stack for the Phase 5 OpenAPI channel adapter.

Sub-agent 5.4 deliverable per plan/phase-05-openapi.md §5.4.
JWKS wiring added in Phase M §4 (OQ-20 closure).
Inbound auth hardening added in Phase M §7 (Step 7).
mTLS header-fallback hardening added in Phase M §8 (Step 8).

Provides four concrete ``TokenExtractor`` implementations:

  - ``OAuth2TokenExtractor``: JWT-based OAuth2 bearer token extraction. Per
    A5: explicit algorithms, no ``"none"``, signature verification REQUIRED.
    Step 7 hardening: algorithm allowlist enforcement (JWT-ALG-NONE-FORBIDDEN,
    JWT-ALG-NOT-ALLOWED), clock skew (leeway), required claims
    (JWT-MISSING-CLAIM), static key resolver for issuers without JWKS,
    jwks_pin_sha256 wired to JwksKeyResolver.

  - ``MtlsSubjectExtractor``: mTLS client certificate extraction from the
    ASGI ``scope["client_cert"]`` (primary, A6) or an optional HTTP header
    fallback (``accept_header_fallback=True``; off by default, OQ-21).
    Step 8 hardening: when ``accept_header_fallback=True``, the immediate
    connection peer IP is checked against ``trusted_proxy_cidr``; requests
    from outside the CIDR are rejected with MTLS-HEADER-FROM-UNTRUSTED-PROXY
    even if the header is present.  When ``accept_header_fallback=False``, the
    header is never read (ignored at source — not "checked and discarded").
    Subject DN is read from ``mtls_subject_dn_header`` (default:
    ``X-Client-Cert-Subject``) and optionally normalised by
    ``dn_normalization_pattern`` (regex/<replacement>).
    EXT-005 / MTLS-CERT-MISSING fires when no cert is available.

  - ``ApiKeyExtractor``: HTTP header-based API key extraction. Step 7
    hardening: when an ``api_key_registry`` is provided, verification uses
    ``hmac.compare_digest`` against each entry's resolved secret; the full
    registry is iterated to prevent timing leaks (API-KEY-INVALID on no
    match). Without a registry the extractor retains legacy behaviour
    (header presence only; downstream registry resolves principal).

  - ``CompositeTokenExtractor``: dispatches by the manifest's openapi channel
    tuple's ``security.inbound.mode`` at construction time. Supports all five
    inbound modes: ``oauth2``, ``bearer_token``, ``mtls``, ``api_key``,
    ``none``.

After constructing the typed token, every extractor runs Phase 3
``validate_token_claims`` + ``check_token_channel_binding`` (EXT-007).

Subject DN format (mTLS header fallback mode):
  The header value is expected to be either:
    - A plain DN string: ``CN=alice,O=acme-corp``
    - A JSON-encoded dict: ``{"subject_dn": "CN=alice,O=acme-corp"}``
  After extraction, whitespace is trimmed.  If ``dn_normalization_pattern``
  is set (format: ``<regex>/<replacement>``, e.g. ``/CN=([^,]+).*/\\1``),
  ``re.sub(pattern, replacement, dn)`` is applied to produce the canonical
  form used for principal mapping.

Imports flow downstream only:
  - ``p3394.adapters.openapi.types`` (shared Pydantic models)
  - ``p3394.adapters.openapi.jwks`` (JwksKeyResolver — Phase M §4)
  - ``p3394.adapters.openapi.errors`` (JWT-/API-KEY-/INBOUND-/MTLS- codes)
  - ``p3394.umf`` (ReasonCode, etc.)
  - ``p3394.manifest`` (AgentManifest, SecurityInboundMode, ChannelSecurityInbound)
  - ``p3394.security.tokens`` (OAuth2Token, MtlsSubject, ApiKey, etc.)
  - ``p3394.wallet.secrets`` (resolve_secret — for HMAC/static key resolution)
  - stdlib (ipaddress, re), jwt (PyJWT), starlette, cryptography, hmac

Never imports from ``app.py``, ``outbound.py``, or ``document.py``.

Spec: specs/05-security.md §5 Principal-Scoped Access Token.
Plan: plan/phase-05-openapi.md §3 A5/A6/A7, §5.4.
Plan: plan/phase-m-auth-uplift.md §4 (JWKS fetcher, OQ-20).
Plan: plan/phase-m-auth-uplift.md §7 (inbound auth hardening, Step 7).
Plan: plan/phase-m-auth-uplift.md §8 (mTLS header-fallback hardening, Step 8).
"""

from __future__ import annotations

import hmac as _hmac
import ipaddress
import re
import warnings
from typing import TYPE_CHECKING, Any

import jwt
from starlette.requests import Request

from p3394.adapters.openapi.errors import (
    API_KEY_INVALID,
    INBOUND_JWT_STATIC_AND_JWKS_BOTH_SET,
    JWT_ALG_NONE_FORBIDDEN,
    JWT_ALG_NOT_ALLOWED,
    JWT_AUD_MISMATCH,
    JWT_EXPIRED,
    JWT_ISS_MISMATCH,
    JWT_MISSING_CLAIM,
    JWT_NOT_YET_VALID,
    MTLS_CERT_MISSING,
    MTLS_HEADER_FROM_UNTRUSTED_PROXY,
)
from p3394.adapters.openapi.jwks import JwksFetchError, JwksKeyResolver, JwksPinMismatchError
from p3394.adapters.openapi.types import JwtVerificationKey, TokenExtractionResult
from p3394.logging import AUTH, get_logger
from p3394.security import SecurityViolation, ViolationSeverity
from p3394.security.tokens import (
    ApiKey,
    MtlsSubject,
    OAuth2Token,
    check_token_channel_binding,
    validate_token_claims,
)
from p3394.umf import ReasonCode

if TYPE_CHECKING:
    from p3394.adapters.openapi.chain_verify import (
        ChainVerificationResult,
        JwksResolverFactory,
        PrincipalLookup,
    )
    from p3394.adapters.openapi.replay_cache import JtiReplayCache
    from p3394.manifest import AgentManifest
    from p3394.manifest.models import ApiKeyEntry, ChannelSecurityInbound, StaticInboundKey

__all__ = [
    "ApiKeyExtractor",
    "CompositeTokenExtractor",
    "FederatedJwtExtractor",
    "MtlsSubjectExtractor",
    "OAuth2TokenExtractor",
]

logger = get_logger(AUTH)

# ---------------------------------------------------------------------------
# Spec citation
# ---------------------------------------------------------------------------

_SPEC_CITATION = "specs/05-security.md §5 Principal-Scoped Access Token"


# ---------------------------------------------------------------------------
# Internal violation builder
# ---------------------------------------------------------------------------


def _ext_violation(
    code: str,
    message: str,
    *,
    json_pointer: str,
    reason_code: ReasonCode = ReasonCode.AUTHENTICATION_FAILED,
) -> SecurityViolation:
    """Construct a SecurityViolation for an EXT- area invariant."""
    return SecurityViolation(
        code=code,
        severity=ViolationSeverity.ERROR,
        message=message,
        spec_citation=_SPEC_CITATION,
        json_pointer=json_pointer,
        reason_code=reason_code,
    )


# ---------------------------------------------------------------------------
# Static key resolver helper — for issuers without JWKS (Step 7 Deliverable B)
# ---------------------------------------------------------------------------


def _resolve_static_key_material(
    static_key: StaticInboundKey,
) -> str | bytes:
    """Resolve a StaticInboundKey to PyJWT-compatible key material.

    For ``key_pem``: returns the PEM string directly.
    For ``hmac_secret_ref``: resolves via the wallet secret backend
    (``resolve_secret`` requires ``recorded_backend`` but the inbound config
    does not record a backend — we infer from the ref scheme).

    Raises:
        ValueError: If neither key_pem nor hmac_secret_ref is set (should be
            impossible due to Pydantic validator, but defensive).
        p3394.wallet.secrets.SecretBackendError: If the backend cannot resolve.
    """
    if static_key.key_pem is not None:
        return static_key.key_pem

    if static_key.hmac_secret_ref is not None:
        from p3394.wallet.secrets import SecretBackendError, resolve_secret

        ref = static_key.hmac_secret_ref
        # Infer backend from ref scheme (wallet convention).
        if ref.startswith("keyring://"):
            backend: str = "keyring"
        elif ref.startswith("sealed-file:"):
            backend = "sealed-file"
        elif ref.startswith("env:"):
            backend = "env"
        else:
            raise SecretBackendError(
                f"StaticInboundKey.hmac_secret_ref uses unrecognised scheme: '{ref}'. "
                "Supported: keyring://, sealed-file:, env:."
            )
        return resolve_secret(ref, recorded_backend=backend).encode("utf-8")  # type: ignore[arg-type]

    raise ValueError(  # pragma: no cover — Pydantic validator prevents this
        "StaticInboundKey has neither key_pem nor hmac_secret_ref set."
    )


# ---------------------------------------------------------------------------
# OAuth2TokenExtractor — EXT-001..004 + EXT-007 + Step 7 hardening
# ---------------------------------------------------------------------------


class OAuth2TokenExtractor:
    """JWT-based OAuth2 bearer token extractor.

    Per A5: ``algorithms`` is explicit; ``"none"`` is forbidden. The
    ``JwtVerificationKey`` constructor already enforces this at construction
    time (defensive layer); the runtime ``jwt.decode`` call also rejects any
    incoming token whose header claims ``alg: none`` because the configured
    ``algorithms`` list excludes it (runtime layer / EXT-002).

    Step 7 hardening (Phase M §7 Deliverable B):
      - ``inbound_config``: when provided, overrides allowed_algorithms,
        clock_skew_seconds, required_claims, jwks_pin_sha256, and static_keys.
        The ``JwtVerificationKey`` remains the primary key-material carrier;
        ``inbound_config`` extends the verification policy.
      - Algorithm allowlist: ``alg=none`` is rejected unconditionally even if
        mistakenly in the allowlist (JWT-ALG-NONE-FORBIDDEN). Any alg not in
        the allowlist raises JWT-ALG-NOT-ALLOWED.
      - Required claims: after decoding, each claim in ``required_claims`` is
        checked; missing claim → JWT-MISSING-CLAIM.
      - nbf: PyJWT enforces this via ``leeway``; when the token is not yet
        valid, JWT-NOT-YET-VALID is returned instead of re-using EXT-003.
      - Static keys: for issuers without JWKS, a static key list resolved by
        ``kid`` (or ``alg`` when kid is absent). If both jwks_url and
        static_keys are set, JWKS takes precedence and
        INBOUND-JWT-STATIC-AND-JWKS-BOTH-SET is logged at WARNING.

    When ``JwtVerificationKey.jwks_url`` is set, the extractor uses a
    ``JwksKeyResolver`` to fetch the signing key by ``kid`` on each request.
    Provide an explicit ``jwks_resolver`` for lifecycle control (recommended
    for servers — construct one resolver per URL, share it, call
    ``aclose()`` at shutdown). If ``jwks_resolver`` is ``None`` and
    ``jwks_url`` is set, one is constructed lazily and owned by this extractor;
    call ``aclose()`` on the extractor to release it.

    Invariants:
      EXT-001  Invalid JWT signature        → AUTHENTICATION_FAILED.
      EXT-002  JWT ``alg`` == ``none``      → AUTHENTICATION_FAILED.
      EXT-003  JWT ``exp`` in the past      → AUTHENTICATION_FAILED (legacy).
      EXT-004  ``aud`` mismatch             → AUTHENTICATION_FAILED (legacy).
      EXT-007  Channel-binding check        → AUTHENTICATION_FAILED.
      JWT-ALG-NONE-FORBIDDEN  alg=none      → AUTHENTICATION_FAILED.
      JWT-ALG-NOT-ALLOWED     alg rejected  → AUTHENTICATION_FAILED.
      JWT-EXPIRED             exp past      → AUTHENTICATION_FAILED.
      JWT-NOT-YET-VALID       nbf future    → AUTHENTICATION_FAILED.
      JWT-AUD-MISMATCH        aud mismatch  → AUTHENTICATION_FAILED.
      JWT-ISS-MISMATCH        iss mismatch  → AUTHENTICATION_FAILED.
      JWT-MISSING-CLAIM       claim absent  → AUTHENTICATION_FAILED.

    JWKS-specific errors surfaced as EXT-001:
      JWKS-FETCH-FAIL  Network error / non-200 on synchronous refresh.
      JWKS-KID-MISS    kid not found after forced re-fetch.
      JWKS-PIN-MISMATCH  Document hash != configured pin.
      JWKS-EMPTY       200 with empty keys list.

    Spec: specs/05-security.md §5 Principal-Scoped Access Token.
    Plan: plan/phase-05-openapi.md §3 A5, §5.4.
    Plan: plan/phase-m-auth-uplift.md §4 (JWKS wiring, OQ-20).
    Plan: plan/phase-m-auth-uplift.md §7 (inbound auth hardening, Step 7).
    """

    def __init__(
        self,
        verification_key: JwtVerificationKey,
        *,
        header: str = "Authorization",
        jwks_resolver: JwksKeyResolver | None = None,
        inbound_config: ChannelSecurityInbound | None = None,
    ) -> None:
        """Initialise the extractor.

        Args:
            verification_key: Configured JWT verification material. A5: the
                ``JwtVerificationKey`` constructor already rejects ``"none"``
                in ``algorithms``; this constructor propagates that defence.
            header: HTTP header name carrying the bearer token (default
                ``Authorization``). The extractor strips the ``Bearer `` prefix.
            jwks_resolver: Optional pre-constructed ``JwksKeyResolver`` for
                JWKS-URL-based verification. When ``None`` and ``jwks_url``
                is set, a resolver is created lazily (the extractor owns it
                and ``aclose()`` releases it). For server deployments, pass
                a shared resolver so lifecycle is controlled at the server
                level rather than per-extractor.
            inbound_config: Optional ``ChannelSecurityInbound`` from the
                manifest. When present, its ``allowed_algorithms``,
                ``clock_skew_seconds``, ``required_claims``,
                ``jwks_pin_sha256``, and ``static_keys`` fields are used for
                Step 7 hardening. When None, the extractor falls back to the
                ``verification_key`` settings only (legacy behaviour).
        """
        self._key = verification_key
        self._header = header
        self._jwks_resolver = jwks_resolver
        self._owns_resolver = False  # True when we created the resolver ourselves
        self._inbound_config = inbound_config

        # Warn when both jwks_url (from key or config) and static_keys are set.
        _has_jwks = self._key.jwks_url is not None or (
            inbound_config is not None and inbound_config.jwks_url is not None
        )
        _has_static = (
            inbound_config is not None
            and inbound_config.static_keys is not None
            and len(inbound_config.static_keys) > 0
        )
        if _has_jwks and _has_static:
            logger.warning(
                "%s: both jwks_url and static_keys are configured; "
                "JWKS takes precedence. Remove static_keys to suppress this warning.",
                INBOUND_JWT_STATIC_AND_JWKS_BOTH_SET,
            )

    async def aclose(self) -> None:
        """Release any owned ``JwksKeyResolver`` (cancel background task + HTTP client)."""
        if self._owns_resolver and self._jwks_resolver is not None:
            await self._jwks_resolver.aclose()
            self._jwks_resolver = None
            self._owns_resolver = False

    def _get_or_create_resolver(self) -> JwksKeyResolver:
        """Return the configured resolver or lazily create one from ``jwks_url``."""
        if self._jwks_resolver is None:
            # Prefer the jwks_url from inbound_config if set; fall back to key.
            jwks_url: str | None = None
            pin: str | None = None
            if self._inbound_config is not None and self._inbound_config.jwks_url is not None:
                jwks_url = str(self._inbound_config.jwks_url)
                pin = self._inbound_config.jwks_pin_sha256
            elif self._key.jwks_url is not None:
                jwks_url = str(self._key.jwks_url)
            if jwks_url is None:
                raise RuntimeError(  # pragma: no cover
                    "OAuth2TokenExtractor: no jwks_url to create resolver from."
                )
            self._jwks_resolver = JwksKeyResolver(jwks_url, jwks_pin_sha256=pin)
            self._owns_resolver = True
        return self._jwks_resolver

    def _effective_allowed_algorithms(self) -> list[str]:
        """Return the effective algorithm allowlist.

        Precedence: inbound_config.allowed_algorithms > verification_key.algorithms.
        'none' is stripped unconditionally (defense in depth).
        """
        if self._inbound_config is not None:
            algs = [a for a in self._inbound_config.allowed_algorithms if a.lower() != "none"]
        else:
            algs = [a for a in self._key.algorithms if a.lower() != "none"]
        return algs

    def _effective_leeway(self) -> int:
        """Return the effective clock-skew leeway in seconds."""
        if self._inbound_config is not None:
            return self._inbound_config.clock_skew_seconds
        return self._key.leeway_seconds

    def _effective_required_claims(self) -> list[str]:
        """Return the effective required-claims list."""
        if self._inbound_config is not None:
            return list(self._inbound_config.required_claims)
        return ["sub", "iss"]

    def _find_static_key(
        self,
        kid: str | None,
        alg: str,
    ) -> str | bytes | None:
        """Find static key material by kid (or by alg if kid is absent).

        Returns the resolved key material, or None if not found.
        """
        if self._inbound_config is None or not self._inbound_config.static_keys:
            return None
        # Try kid match first.
        if kid:
            for sk in self._inbound_config.static_keys:
                if sk.kid == kid:
                    try:
                        return _resolve_static_key_material(sk)
                    except Exception as exc:  # noqa: BLE001
                        logger.warning("Static key kid=%r resolution failed: %s", sk.kid, exc)
                        return None
        # Fall back to alg match (only when kid is absent).
        for sk in self._inbound_config.static_keys:
            if sk.alg.upper() == alg.upper():
                try:
                    return _resolve_static_key_material(sk)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Static key alg=%r resolution failed: %s", sk.alg, exc)
                    return None
        return None

    async def extract(
        self,
        request: Request,
        *,
        channel_kind: str,
    ) -> TokenExtractionResult:
        """Extract and verify a JWT bearer token from the request.

        Steps:
          1. Read the configured header; strip ``Bearer `` prefix.
          2. Parse the unverified JWT header; check alg against the allowlist
             (JWT-ALG-NONE-FORBIDDEN, JWT-ALG-NOT-ALLOWED). This is a
             pre-decode check so an attacker cannot bypass signature verification
             by claiming an alg that we don't explicitly handle.
          3. Resolve key material: JWKS > static_keys > pem > hmac.
          4. Call ``jwt.decode`` with the configured key material and
             algorithms — PyJWT enforces signature, exp, aud, iss as
             requested. Never passes
             ``options={"verify_signature": False}`` (A5 mandatory).
          5. Post-decode: check each required claim is present
             (JWT-MISSING-CLAIM).
          6. Construct an ``OAuth2Token`` from the decoded claims.
          7. Run Phase 3 ``validate_token_claims`` + EXT-007
             ``check_token_channel_binding``.
          8. Return ``TokenExtractionResult``.
        """
        raw_header = request.headers.get(self._header, "")
        if not raw_header:
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-001",
                    f"Missing or empty {self._header!r} header; cannot extract JWT. "
                    "The header MUST be present with a Bearer token (EXT-001).",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        # Strip "Bearer " prefix (case-sensitive per RFC 6750).
        token_str = raw_header
        if token_str.lower().startswith("bearer "):
            token_str = token_str[7:]
        token_str = token_str.strip()

        if not token_str:
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-001",
                    f"Empty bearer token in {self._header!r} header (EXT-001).",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        # Step 7: Pre-decode alg check.
        # Parse the unverified header to get the algorithm before calling
        # jwt.decode, so we can apply the allowlist and unconditionally
        # reject alg=none even if it were mistakenly in the allowlist.
        try:
            unverified_header = jwt.get_unverified_header(token_str)
        except jwt.exceptions.DecodeError as exc:
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-002",
                    f"JWT decode failure reading header (EXT-002): {exc}. "
                    "Check that the token is well-formed.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        token_alg: str = str(unverified_header.get("alg", ""))
        token_kid: str | None = unverified_header.get("kid")

        # Unconditionally reject alg=none (defense in depth).
        if token_alg.lower() == "none":
            return TokenExtractionResult(
                violation=_ext_violation(
                    JWT_ALG_NONE_FORBIDDEN,
                    f"{JWT_ALG_NONE_FORBIDDEN}: JWT header claims alg='none'. "
                    "The 'none' algorithm bypasses signature verification and is "
                    "unconditionally rejected regardless of the server configuration.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        allowed_algs = self._effective_allowed_algorithms()
        if token_alg and token_alg not in allowed_algs:
            return TokenExtractionResult(
                violation=_ext_violation(
                    JWT_ALG_NOT_ALLOWED,
                    f"{JWT_ALG_NOT_ALLOWED}: JWT header claims alg={token_alg!r} which "
                    f"is not in the configured allowlist {allowed_algs!r}. "
                    "Update the manifest's security.inbound.allowed_algorithms to include "
                    "this algorithm, or re-issue the token with a supported algorithm.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        # Build decode kwargs: key material (one of pem/hmac/jwks_url/static) + algorithms.
        leeway = self._effective_leeway()
        jwt_options: dict[str, Any]
        if self._key.aud is not None:
            jwt_options = {"require": ["sub", "iss"]}
        else:
            # When aud is not configured, disable audience verification so
            # PyJWT does not reject tokens that carry an aud claim.
            jwt_options = {"require": ["sub", "iss"], "verify_aud": False}

        decode_kwargs: dict[str, Any] = {
            "algorithms": allowed_algs,
            "leeway": leeway,
            "options": jwt_options,
        }
        if self._key.aud is not None:
            decode_kwargs["audience"] = self._key.aud
        if self._key.iss is not None:
            decode_kwargs["issuer"] = self._key.iss

        # Determine key material source: JWKS > static_keys > pem > hmac.
        _use_jwks = self._key.jwks_url is not None or (
            self._inbound_config is not None and self._inbound_config.jwks_url is not None
        )

        key_material_for_decode: str | bytes | jwt.PyJWK

        if _use_jwks:
            # JWKS path: resolve the signing key by kid from the token header.
            kid = token_kid or ""
            resolver = self._get_or_create_resolver()
            try:
                signing_key = await resolver.get_key(kid)
            except JwksPinMismatchError as exc:
                return TokenExtractionResult(
                    violation=_ext_violation(
                        "EXT-001",
                        f"JWKS pin mismatch during key resolution (EXT-001): {exc}",
                        json_pointer="/security/inbound/jwks_url",
                    )
                )
            except JwksFetchError as exc:
                return TokenExtractionResult(
                    violation=_ext_violation(
                        "EXT-001",
                        f"JWKS key resolution failed (EXT-001 / {exc.code}): {exc}",
                        json_pointer="/security/inbound/jwks_url",
                    )
                )
            key_material_for_decode = signing_key

        else:
            # Try static keys first (Step 7).
            static_material = self._find_static_key(token_kid, token_alg)
            if static_material is not None:
                key_material_for_decode = static_material
            elif self._key.public_key_pem is not None:
                key_material_for_decode = self._key.public_key_pem
            elif self._key.hmac_secret is not None:
                key_material_for_decode = self._key.hmac_secret
            else:  # pragma: no cover — _exactly_one_key_material validator prevents this
                return TokenExtractionResult(  # pragma: no cover
                    violation=_ext_violation(
                        "EXT-001",
                        "No key material configured for JWT verification (EXT-001). "
                        "Configure public_key_pem, hmac_secret, jwks_url, or static_keys.",
                        json_pointer="/security/inbound/jwt_key",
                    )
                )

        try:
            claims: dict[str, Any] = jwt.decode(
                token_str,
                key_material_for_decode,
                **decode_kwargs,
            )
        except jwt.InvalidSignatureError:
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-001",
                    "JWT signature verification failed (EXT-001). "
                    "The token was not signed with the configured key.",
                    json_pointer=f"/headers/{self._header}",
                )
            )
        except jwt.ExpiredSignatureError:
            return TokenExtractionResult(
                violation=_ext_violation(
                    JWT_EXPIRED,
                    f"{JWT_EXPIRED}: JWT has expired. "
                    "The token's exp claim is in the past (beyond clock_skew_seconds leeway).",
                    json_pointer=f"/headers/{self._header}",
                )
            )
        except jwt.ImmatureSignatureError:
            return TokenExtractionResult(
                violation=_ext_violation(
                    JWT_NOT_YET_VALID,
                    f"{JWT_NOT_YET_VALID}: JWT nbf claim is in the future. "
                    "The token is not yet valid.",
                    json_pointer=f"/headers/{self._header}",
                )
            )
        except jwt.InvalidAudienceError:
            return TokenExtractionResult(
                violation=_ext_violation(
                    JWT_AUD_MISMATCH,
                    f"{JWT_AUD_MISMATCH}: JWT audience mismatch. "
                    "The token's aud claim does not match the configured audience.",
                    json_pointer=f"/headers/{self._header}",
                )
            )
        except jwt.InvalidIssuerError:
            return TokenExtractionResult(
                violation=_ext_violation(
                    JWT_ISS_MISMATCH,
                    f"{JWT_ISS_MISMATCH}: JWT issuer mismatch. "
                    "The token's iss claim does not match the configured issuer.",
                    json_pointer=f"/headers/{self._header}",
                )
            )
        except jwt.exceptions.DecodeError as exc:
            # Catches InvalidAlgorithmError (alg: none — defense in depth),
            # MissingRequiredClaimError, and other decode-layer failures.
            # EXT-002 is the alg: none case.
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-002",
                    f"JWT decode failure (EXT-002): {exc}. "
                    "Check that the algorithm is not 'none' and the token is well-formed.",
                    json_pointer=f"/headers/{self._header}",
                )
            )
        except jwt.PyJWTError as exc:
            # Catch-all for any other PyJWT error not matched above.
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-001",
                    f"JWT validation error (EXT-001): {exc}.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        # Step 7: Post-decode required-claims check.
        for required_claim in self._effective_required_claims():
            if required_claim not in claims:
                return TokenExtractionResult(
                    violation=_ext_violation(
                        JWT_MISSING_CLAIM,
                        f"{JWT_MISSING_CLAIM}: Required JWT claim {required_claim!r} "
                        "is absent from the decoded token. "
                        "Ensure the issuer includes all required claims: "
                        f"{self._effective_required_claims()!r}.",
                        json_pointer=f"/headers/{self._header}",
                    )
                )

        # Build structured OAuth2Token from claims.
        sub = str(claims.get("sub", ""))
        iss = str(claims.get("iss", ""))
        aud_raw = claims.get("aud", "")
        # aud may be a list (RFC 7519 §4.1.3); flatten to str for Phase 3 model.
        aud: str = (aud_raw[0] if aud_raw else "") if isinstance(aud_raw, list) else str(aud_raw)

        try:
            token = OAuth2Token(
                sub=sub,
                iss=iss,
                aud=aud,
                org=str(claims["org"]) if "org" in claims else None,
                role=str(claims["role"]) if "role" in claims else None,
                act=claims.get("act"),
                scope=str(claims["scope"]) if "scope" in claims else None,
                exp=int(str(claims["exp"])) if "exp" in claims else None,
            )
        except Exception as exc:  # noqa: BLE001  # pragma: no cover — pre-empted by jwt.decode validations
            return TokenExtractionResult(  # pragma: no cover
                violation=_ext_violation(
                    "EXT-001",
                    f"JWT claims failed OAuth2Token validation (EXT-001): {exc}.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        # Phase 3 claim-level + channel-binding checks (EXT-007).
        # validate_token_claims: TOK-002 is pre-empted by OAuth2Token.sub field_validator.
        violation = validate_token_claims(token)
        if violation is not None:  # pragma: no cover — pre-empted by Pydantic field_validator
            return TokenExtractionResult(violation=violation)  # pragma: no cover

        # check_token_channel_binding: OAuth2Token never triggers TOK-004;
        # only ImplicitOsUser on non-cli channels does (Phase 3 contract).
        binding_violation = check_token_channel_binding(token, channel_kind)
        if binding_violation is not None:  # pragma: no cover — OAuth2Token never triggers TOK-004
            return TokenExtractionResult(  # pragma: no cover
                violation=SecurityViolation(
                    code="EXT-007",
                    severity=ViolationSeverity.ERROR,
                    message=(
                        f"Token channel-binding violation on channel_kind={channel_kind!r} "
                        f"(EXT-007 / TOK-004): {binding_violation.message}"
                    ),
                    spec_citation=_SPEC_CITATION,
                    json_pointer="/token/kind",
                    reason_code=ReasonCode.AUTHENTICATION_FAILED,
                )
            )

        return TokenExtractionResult(token=token, violation=None)


# ---------------------------------------------------------------------------
# MtlsSubjectExtractor — EXT-005 + EXT-007
# ---------------------------------------------------------------------------


class MtlsSubjectExtractor:
    """mTLS client certificate extractor.

    Primary path: ``request.scope["client_cert"]`` (Starlette/ASGI populated
    by the upstream TLS-terminating proxy, A6).

    Fallback path (``accept_header_fallback=True``): read the configured
    header (default ``X-Client-Cert-Subject``). OFF by default (OQ-21 security
    concern).  Step 8 hardening:

      - When ``accept_header_fallback=False``: the header is NEVER read — not
        even checked.  If the header happens to be present, it is silently
        ignored (logged at DEBUG).  Only the ASGI scope cert is considered.
      - When ``accept_header_fallback=True``:
          1. The immediate connection peer IP (``request.client.host``) is
             checked against ``trusted_proxy_cidr``.
          2. If the IP is outside all configured CIDRs, the request is
             rejected with ``MTLS-HEADER-FROM-UNTRUSTED-PROXY`` even if the
             header is present.
          3. If the IP is trusted, the subject DN is read from
             ``mtls_subject_dn_header``, whitespace-trimmed, and optionally
             normalised by ``dn_normalization_pattern``.
          4. An OAS-100-W WARNING is emitted for operational hygiene (A6).

    Invariants:
      EXT-005 / MTLS-CERT-MISSING
               No cert in scope AND (fallback disabled OR fallback header
               absent)  → AUTHENTICATION_FAILED.
      MTLS-HEADER-FROM-UNTRUSTED-PROXY
               Fallback enabled but source IP not in trusted_proxy_cidr
               → AUTHENTICATION_FAILED.
      EXT-007  Channel-binding check on the resulting ``MtlsSubject``.

    Subject DN format (header fallback):
      The ``mtls_subject_dn_header`` value is expected to be either:
        - A plain DN string: ``CN=alice,O=acme-corp``
        - A JSON-encoded dict: ``{"subject_dn": "CN=alice,O=acme-corp"}``
      After extraction, whitespace is trimmed.  If ``dn_normalization_pattern``
      is set (format: ``<regex>/<replacement>``), ``re.sub`` is applied.

    Spec: specs/05-security.md §5 Principal-Scoped Access Token.
    Plan: plan/phase-05-openapi.md §3 A6, §5.4.
    Plan: plan/phase-m-auth-uplift.md §8 (Step 8: trusted-proxy CIDR enforcement).
    """

    def __init__(
        self,
        *,
        accept_header_fallback: bool = False,
        fallback_header: str = "X-Client-Cert-Subject",
        trusted_proxy_cidr: list[str] | None = None,
        dn_normalization_pattern: str | None = None,
    ) -> None:
        """Initialise the extractor.

        Args:
            accept_header_fallback: When ``True``, fall back to reading the
                mTLS subject from the configured HTTP header when the ASGI
                scope has no client cert.  OFF by default (OQ-21 / A6).
                When ``True``, ``trusted_proxy_cidr`` MUST be non-empty;
                otherwise every header-path request is rejected.
            fallback_header: Header name for the DN fallback (default
                ``X-Client-Cert-Subject``).  Only meaningful when
                ``accept_header_fallback=True``.
            trusted_proxy_cidr: List of CIDR strings (e.g. ``["10.0.0.0/8"]``)
                identifying trusted upstream proxies.  Required when
                ``accept_header_fallback=True``.  Requests from outside these
                CIDRs are rejected with MTLS-HEADER-FROM-UNTRUSTED-PROXY.
            dn_normalization_pattern: Optional ``<regex>/<replacement>`` string
                for subject-DN normalisation via ``re.sub``.  When ``None``,
                the DN is passed through verbatim after whitespace trimming.
        """
        self._accept_header_fallback = accept_header_fallback
        self._fallback_header = fallback_header
        self._trusted_proxy_cidr = trusted_proxy_cidr or []
        self._dn_normalization_pattern = dn_normalization_pattern
        # Pre-parse CIDR networks once at construction time for efficiency.
        self._trusted_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for cidr in self._trusted_proxy_cidr:
            try:
                self._trusted_networks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                logger.warning(
                    "MtlsSubjectExtractor: could not parse trusted_proxy_cidr entry %r — "
                    "skipping.",
                    cidr,
                )

    def _is_trusted_ip(self, host: str) -> bool:
        """Return True when *host* falls within any configured trusted proxy CIDR."""
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            # Not a valid IP literal — treat as untrusted (safe default).
            return False
        return any(addr in net for net in self._trusted_networks)

    def _normalize_dn(self, dn: str) -> str:
        """Apply whitespace trimming and optional regex normalisation to *dn*."""
        dn = dn.strip()
        if self._dn_normalization_pattern:
            # Pattern format: "<regex>/<replacement>" (first "/" separates them).
            sep_idx = self._dn_normalization_pattern.find("/")
            if sep_idx != -1:
                pattern = self._dn_normalization_pattern[:sep_idx]
                replacement = self._dn_normalization_pattern[sep_idx + 1 :]
                try:
                    dn = re.sub(pattern, replacement, dn)
                except re.error as exc:
                    logger.warning(
                        "MtlsSubjectExtractor: dn_normalization_pattern %r is invalid: %s — "
                        "using raw DN.",
                        self._dn_normalization_pattern,
                        exc,
                    )
        return dn

    async def extract(
        self,
        request: Request,
        *,
        channel_kind: str,
    ) -> TokenExtractionResult:
        """Extract an mTLS subject from the ASGI scope or header fallback.

        When ``accept_header_fallback=False`` (the default): only the ASGI
        scope's ``client_cert`` is considered.  Any header carrying a subject
        DN is silently ignored (logged at DEBUG).

        When ``accept_header_fallback=True``: the source IP is checked against
        ``trusted_proxy_cidr`` first; a request from an untrusted IP is
        rejected with MTLS-HEADER-FROM-UNTRUSTED-PROXY regardless of whether
        the header is present.  If the IP is trusted, the subject DN is read
        from the configured ``fallback_header``.

        ``request.scope["client_cert"]`` value may be a ``dict`` with a
        ``subject_dn`` key (test path / some ASGI servers) or a PEM-encoded
        bytes/str (production path — parsed via the ``cryptography`` package).
        """
        subject_dn: str | None = None
        san_uris: tuple[str, ...] = ()
        used_fallback = False

        # --- Primary path: ASGI scope["client_cert"] ---
        client_cert = request.scope.get("client_cert")
        if client_cert is not None:
            subject_dn, san_uris = self._parse_cert_value(client_cert)

        # --- Fallback path (Step 8: CIDR-gated) ---
        if subject_dn is None:
            if self._accept_header_fallback:
                # Step 8: check source IP before reading the header.
                client_host: str = request.client.host if request.client is not None else ""
                if not self._is_trusted_ip(client_host):
                    return TokenExtractionResult(
                        violation=_ext_violation(
                            MTLS_HEADER_FROM_UNTRUSTED_PROXY,
                            f"{MTLS_HEADER_FROM_UNTRUSTED_PROXY}: request from "
                            f"{client_host!r} is not in the configured "
                            "trusted_proxy_cidr allowlist. "
                            "The mTLS header-fallback mode only accepts the "
                            "client-certificate subject DN from requests "
                            "originating from a trusted upstream proxy. "
                            "Configure trusted_proxy_cidr or disable "
                            "accept_header_fallback (Step 8).",
                            json_pointer="/client/host",
                        )
                    )
                # IP is trusted — read the header.
                # The header carries the subject DN directly (a plain string
                # or a JSON-encoded dict with a ``subject_dn`` key).
                # Plain strings are treated as the subject DN verbatim after
                # whitespace trimming; JSON dicts are parsed via _parse_cert_value.
                header_val = request.headers.get(self._fallback_header)
                if header_val:
                    stripped = header_val.strip()
                    if stripped.startswith("{"):
                        # JSON-encoded dict path.
                        raw_dn, san_uris = self._parse_cert_value(stripped)
                    else:
                        # Plain DN string path (primary Step 8 header format).
                        raw_dn = stripped if stripped else None
                    if raw_dn is not None:
                        subject_dn = self._normalize_dn(raw_dn)
                        used_fallback = True
            else:
                # Fallback is disabled.  Log at DEBUG if the header is present
                # so operators can diagnose misconfiguration without exposing
                # the behaviour to callers.
                if request.headers.get(self._fallback_header):
                    logger.debug(
                        "MtlsSubjectExtractor: header %r is present but "
                        "accept_header_fallback=False — header ignored (Step 8).",
                        self._fallback_header,
                    )

        if subject_dn is None:
            return TokenExtractionResult(
                violation=_ext_violation(
                    MTLS_CERT_MISSING,
                    "No mTLS client certificate found in ASGI scope "
                    "(request.scope['client_cert']) "
                    + (
                        f"or the configured fallback header {self._fallback_header!r}"
                        if self._accept_header_fallback
                        else "(header fallback is disabled — OQ-21 / Step 8)"
                    )
                    + f" ({MTLS_CERT_MISSING}). "
                    "Ensure the ASGI server is configured to populate the cert scope.",
                    json_pointer="/scope/client_cert",
                )
            )

        if used_fallback:
            # OAS-100-W: emit WARNING for operational hygiene (A6).
            # stacklevel=1 — emitted from inside an async method; the
            # warning-filter machinery captures it at the call site in
            # tests via warnings.catch_warnings.
            warnings.warn(
                f"OAS-100-W: mTLS subject extracted from header {self._fallback_header!r} "
                "rather than ASGI scope['client_cert']. Ensure the upstream proxy "
                "is correctly forwarding the client certificate (A6 / OQ-21 / Step 8).",
                stacklevel=1,
            )

        try:
            token = MtlsSubject(subject_dn=subject_dn, san_uris=san_uris)
        except Exception as exc:  # noqa: BLE001  # pragma: no cover — subject_dn is verified non-empty above
            return TokenExtractionResult(  # pragma: no cover
                violation=_ext_violation(
                    MTLS_CERT_MISSING,
                    f"Failed to construct MtlsSubject ({MTLS_CERT_MISSING}): {exc}.",
                    json_pointer="/scope/client_cert",
                )
            )

        # Phase 3 claim-level + channel-binding checks (EXT-007).
        # TOK-003 pre-empted by subject_dn non-empty check above;
        # MtlsSubject never triggers TOK-004 (only ImplicitOsUser does).
        violation = validate_token_claims(token)
        if violation is not None:  # pragma: no cover — pre-empted by subject_dn check above
            return TokenExtractionResult(violation=violation)  # pragma: no cover

        binding_violation = check_token_channel_binding(token, channel_kind)
        if binding_violation is not None:  # pragma: no cover — MtlsSubject never triggers TOK-004
            return TokenExtractionResult(  # pragma: no cover
                violation=SecurityViolation(
                    code="EXT-007",
                    severity=ViolationSeverity.ERROR,
                    message=(
                        f"Token channel-binding violation on channel_kind={channel_kind!r} "
                        f"(EXT-007 / TOK-004): {binding_violation.message}"
                    ),
                    spec_citation=_SPEC_CITATION,
                    json_pointer="/token/kind",
                    reason_code=ReasonCode.AUTHENTICATION_FAILED,
                )
            )

        return TokenExtractionResult(token=token, violation=None)

    @staticmethod
    def _parse_cert_value(
        cert_value: object,
    ) -> tuple[str | None, tuple[str, ...]]:
        """Parse a cert value from the ASGI scope or header.

        Accepts:
          - A ``dict`` with a ``subject_dn`` key and optional ``san_uris``
            key (test path / ASGI servers that pre-parse).
          - A PEM-encoded ``str`` or ``bytes`` (production path — parsed
            via the ``cryptography`` library).

        Returns:
          A ``(subject_dn, san_uris)`` tuple. ``subject_dn`` is ``None``
          when parsing fails.
        """
        if isinstance(cert_value, dict):
            dn = cert_value.get("subject_dn")
            if dn and isinstance(dn, str):
                raw_sans = cert_value.get("san_uris", ())
                san_uris: tuple[str, ...] = (
                    tuple(raw_sans) if isinstance(raw_sans, (list, tuple)) else ()
                )
                return dn, san_uris
            return None, ()

        # JSON string (header fallback path where the value is a serialised dict).
        if isinstance(cert_value, str):
            stripped = cert_value.strip()
            if stripped.startswith("{"):
                import json as _json

                try:
                    parsed = _json.loads(stripped)
                    if isinstance(parsed, dict):
                        return MtlsSubjectExtractor._parse_cert_value(parsed)
                except Exception:  # noqa: BLE001
                    pass
                return None, ()

        # PEM-encoded cert (str or bytes).
        pem_bytes: bytes
        if isinstance(cert_value, str):
            pem_bytes = cert_value.encode("ascii", errors="replace")
        elif isinstance(cert_value, bytes):
            pem_bytes = cert_value
        else:
            return None, ()

        try:
            from cryptography import x509
            from cryptography.x509.extensions import SubjectAlternativeName
            from cryptography.x509.oid import ExtensionOID

            cert_obj = x509.load_pem_x509_certificate(pem_bytes)
            # Build subject DN string from the certificate subject.
            # Use the dotted-string OID representation as the attribute name;
            # the OID's `dotted_string` is the normative, public attribute.
            dn_parts = []
            for attr in cert_obj.subject:
                val = attr.value
                dn_parts.append(f"{attr.oid.dotted_string}={val!s}")
            subject_dn_str = ",".join(dn_parts) if dn_parts else None
            if not subject_dn_str:
                return None, ()

            # Extract SAN URIs if present.
            sans: list[str] = []
            try:
                san_ext = cert_obj.extensions.get_extension_for_oid(
                    ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                )
                san_value = san_ext.value
                if isinstance(san_value, SubjectAlternativeName):
                    for uri in san_value.get_values_for_type(x509.UniformResourceIdentifier):
                        sans.append(uri)
            except x509.extensions.ExtensionNotFound:
                pass

            return subject_dn_str, tuple(sans)
        except Exception:  # noqa: BLE001  # pragma: no cover — cryptography-internal
            return None, ()


# ---------------------------------------------------------------------------
# ApiKeyExtractor — EXT-006 + EXT-007 + Step 7 hardening
# ---------------------------------------------------------------------------


class ApiKeyExtractor:
    """HTTP header-based API key extractor.

    Without an ``api_key_registry``: reads the configured header; the value
    IS the ``principal_mapping_key`` that the downstream
    principal-mapping registry uses to resolve the service principal. This
    extractor is solely responsible for confirming the header is present and
    non-empty (EXT-006); unknown-key resolution is downstream
    (``_resolve_service_principal``).

    With an ``api_key_registry`` (Step 7 / Phase M §7 Deliverable C): the
    presented header value is compared against each entry's resolved secret
    using ``hmac.compare_digest`` for constant-time comparison. The full
    registry is iterated to prevent timing leaks — no early exit on length or
    prefix mismatch (API-KEY-INVALID on no match). On match the
    ``principal_channel_unique_id`` is placed into ``ApiKey.principal_mapping_key``
    so the downstream principal registry lookup finds the right principal.

    Per plan §5.4: for ``bearer_token`` mode (opaque token, presumed already
    trusted by an upstream gateway), the bearer value maps to an ``ApiKey``
    shape with ``principal_mapping_key=<header_value>``. The mode distinguishes
    the wire format; the Phase 3 token shape stays ``ApiKey`` for both cases.

    Timing-safety design:
      - All registry entries are iterated every time (no early exit on mismatch).
      - ``hmac.compare_digest`` provides constant-time byte comparison.
      - A dummy comparison is always run to prevent the "no entries" path from
        being measurably shorter than the "all entries mismatch" path.
      - ``API-KEY-INVALID`` is the only external error code; "wrong key" and
        "wrong header" produce identical user-facing output (per plan §7 C.4).

    Invariants:
      EXT-006  Header absent or empty value     → AUTHENTICATION_FAILED.
      API-KEY-INVALID  Key not in registry      → AUTHENTICATION_FAILED.
      EXT-007  Channel-binding check on result  → AUTHENTICATION_FAILED.

    Spec: specs/05-security.md §5 Principal-Scoped Access Token.
    Plan: plan/phase-05-openapi.md §3 A7, §5.4.
    Plan: plan/phase-m-auth-uplift.md §7 (Step 7 Deliverable C).
    """

    def __init__(
        self,
        *,
        header: str = "X-API-Key",
        api_key_registry: list[ApiKeyEntry] | None = None,
    ) -> None:
        """Initialise the extractor.

        Args:
            header: HTTP header name carrying the API key (default
                ``X-API-Key``). For ``bearer_token`` mode use
                ``Authorization`` and strip the ``Bearer `` prefix in the
                caller (``CompositeTokenExtractor`` handles this).
            api_key_registry: Optional list of ``ApiKeyEntry`` from the
                manifest's ``security.inbound.api_key_registry``. When
                present, each entry's secret is resolved at extraction time
                and compared with ``hmac.compare_digest``. When absent,
                the extractor falls back to legacy header-presence-only
                behaviour (downstream registry resolves principal).
        """
        self._header = header
        self._api_key_registry = api_key_registry

    def _verify_with_registry(
        self,
        presented_key: str,
    ) -> str | None:
        """Constant-time key verification against the registry.

        Iterates ALL entries (never short-circuits on mismatch). Returns the
        ``principal_channel_unique_id`` of the matching entry, or ``None``
        if no entry matches.

        A dummy comparison is always executed so that an empty registry
        does not produce a measurably shorter code path than a non-empty
        registry that finds no match.

        Secret resolution failures are logged at DEBUG and treated as non-match
        (the entry is skipped, but the full loop still runs).
        """
        from p3394.wallet.secrets import SecretBackendError

        matched_principal_id: str | None = None
        presented_bytes = presented_key.encode("utf-8")

        registry = self._api_key_registry or []
        for entry in registry:
            try:
                expected = entry.secret_ref
                # Infer backend from the ref scheme.
                if expected.startswith("keyring://"):
                    backend_str: str = "keyring"
                elif expected.startswith("sealed-file:"):
                    backend_str = "sealed-file"
                elif expected.startswith("env:"):
                    backend_str = "env"
                else:
                    logger.debug(
                        "API-key registry entry key_id=%r has unrecognised "
                        "secret_ref scheme — skipping.",
                        entry.key_id,
                    )
                    # Still run a dummy compare to keep timing consistent.
                    _hmac.compare_digest(b"__dummy__", presented_bytes)
                    continue

                from p3394.wallet.secrets import resolve_secret as _resolve_secret

                resolved = _resolve_secret(expected, recorded_backend=backend_str)  # type: ignore[arg-type]
                expected_bytes = resolved.encode("utf-8")
            except SecretBackendError as exc:
                logger.debug(
                    "API-key registry entry key_id=%r secret resolution failed: %s — "
                    "treating as non-match.",
                    entry.key_id,
                    exc,
                )
                # Dummy compare to keep timing consistent.
                _hmac.compare_digest(b"__dummy__", presented_bytes)
                continue

            # Constant-time comparison — never short-circuit.
            match = _hmac.compare_digest(expected_bytes, presented_bytes)
            # Do NOT break immediately — iterate remaining entries to
            # prevent timing oracle on match position.
            if match and matched_principal_id is None:
                matched_principal_id = entry.principal_channel_unique_id

        # Dummy compare when registry is empty (prevents measurably shorter path).
        if not registry:
            _hmac.compare_digest(b"__dummy__", presented_bytes)

        return matched_principal_id

    async def extract(
        self,
        request: Request,
        *,
        channel_kind: str,
    ) -> TokenExtractionResult:
        """Extract an API key from the configured header.

        EXT-006 fires when the header is absent or carries an empty string.

        When ``api_key_registry`` is configured (Step 7):
          - The presented key is verified with ``hmac.compare_digest`` against
            each entry. On match, ``ApiKey.principal_mapping_key`` is set to
            the matched entry's ``principal_channel_unique_id``.
          - On no match: API-KEY-INVALID (generic, no distinction between
            wrong key and wrong header externally).

        Without ``api_key_registry``:
          - The extracted value is placed into ``ApiKey.principal_mapping_key``
            verbatim for downstream registry lookup (legacy behaviour).
        """
        raw_value = request.headers.get(self._header, "")

        if not raw_value or not raw_value.strip():
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-006",
                    f"API key header {self._header!r} is absent or empty (EXT-006). "
                    "The header MUST be present and carry a non-empty value.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        presented_key = raw_value.strip()

        # Step 7: Registry-based verification with hmac.compare_digest.
        if self._api_key_registry is not None:
            principal_id = self._verify_with_registry(presented_key)
            if principal_id is None:
                logger.debug(
                    "API-KEY-INVALID: presented key did not match any registry entry "
                    "(header=%r). Returning generic error.",
                    self._header,
                )
                return TokenExtractionResult(
                    violation=_ext_violation(
                        API_KEY_INVALID,
                        f"{API_KEY_INVALID}: The API key presented in header "
                        f"{self._header!r} is not valid. "
                        "Check that the correct key is being used.",
                        json_pointer=f"/headers/{self._header}",
                    )
                )
            # Verified — use principal_id as the mapping key.
            mapping_key = principal_id
        else:
            # Legacy path: header value is the mapping key.
            mapping_key = presented_key

        try:
            token = ApiKey(
                key_id=presented_key,
                principal_mapping_key=mapping_key,
            )
        except Exception as exc:  # noqa: BLE001  # pragma: no cover — mapping_key verified non-empty above
            return TokenExtractionResult(  # pragma: no cover
                violation=_ext_violation(
                    "EXT-006",
                    f"Failed to construct ApiKey token (EXT-006): {exc}.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        # Phase 3 claim-level + channel-binding checks (EXT-007).
        # TOK-005 pre-empted by non-empty mapping_key check above;
        # ApiKey never triggers TOK-004 (only ImplicitOsUser does).
        violation = validate_token_claims(token)
        if violation is not None:  # pragma: no cover — pre-empted by non-empty check above
            return TokenExtractionResult(violation=violation)  # pragma: no cover

        binding_violation = check_token_channel_binding(token, channel_kind)
        if binding_violation is not None:  # pragma: no cover — ApiKey never triggers TOK-004
            return TokenExtractionResult(  # pragma: no cover
                violation=SecurityViolation(
                    code="EXT-007",
                    severity=ViolationSeverity.ERROR,
                    message=(
                        f"Token channel-binding violation on channel_kind={channel_kind!r} "
                        f"(EXT-007 / TOK-004): {binding_violation.message}"
                    ),
                    spec_citation=_SPEC_CITATION,
                    json_pointer="/token/kind",
                    reason_code=ReasonCode.AUTHENTICATION_FAILED,
                )
            )

        return TokenExtractionResult(token=token, violation=None)


# ---------------------------------------------------------------------------
# BearerTokenExtractor — thin wrapper for opaque bearer tokens (bearer_token mode)
# ---------------------------------------------------------------------------


class _BearerTokenExtractor:
    """Thin wrapper for opaque bearer-token mode (A7).

    Reads the ``Authorization`` header, strips the ``Bearer `` prefix, and
    maps the opaque token value to an ``ApiKey`` shape with
    ``principal_mapping_key=<value>``. The manifest's
    ``security.inbound.mode == "bearer_token"`` distinguishes the wire format
    from ``api_key`` mode; the Phase 3 token shape remains ``ApiKey`` for
    both (per plan §5.4 ``bearer_token`` note).

    Composed by ``CompositeTokenExtractor`` when the manifest declares
    ``mode: bearer_token``.
    """

    def __init__(self, *, header: str = "Authorization") -> None:
        self._header = header

    async def extract(
        self,
        request: Request,
        *,
        channel_kind: str,
    ) -> TokenExtractionResult:
        """Strip Bearer prefix and map to ApiKey shape.

        Extracts the opaque bearer value directly — no delegation to
        ``ApiKeyExtractor`` (avoids constructing a synthetic Request object
        that wouldn't satisfy mypy's ``Request[State]`` type).
        """
        raw = request.headers.get(self._header, "")

        mapping_key = raw[7:].strip() if raw.lower().startswith("bearer ") else raw.strip()

        if not mapping_key:
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-006",
                    f"Bearer token in {self._header!r} is absent or empty after "
                    "stripping the 'Bearer ' prefix (EXT-006). "
                    "The header MUST be present with a non-empty opaque token.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        try:
            token = ApiKey(
                key_id=mapping_key,
                principal_mapping_key=mapping_key,
            )
        except Exception as exc:  # noqa: BLE001  # pragma: no cover — mapping_key verified non-empty above
            return TokenExtractionResult(  # pragma: no cover
                violation=_ext_violation(
                    "EXT-006",
                    f"Failed to construct ApiKey from bearer token (EXT-006): {exc}.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        # Phase 3 claim-level + channel-binding checks (EXT-007).
        # Same defensive rationale as ApiKeyExtractor: ApiKey never triggers TOK-004.
        violation = validate_token_claims(token)
        if violation is not None:  # pragma: no cover — pre-empted by non-empty check above
            return TokenExtractionResult(violation=violation)  # pragma: no cover

        binding_violation = check_token_channel_binding(token, channel_kind)
        if binding_violation is not None:  # pragma: no cover — ApiKey never triggers TOK-004
            return TokenExtractionResult(  # pragma: no cover
                violation=SecurityViolation(
                    code="EXT-007",
                    severity=ViolationSeverity.ERROR,
                    message=(
                        f"Token channel-binding violation on channel_kind={channel_kind!r} "
                        f"(EXT-007 / TOK-004): {binding_violation.message}"
                    ),
                    spec_citation=_SPEC_CITATION,
                    json_pointer="/token/kind",
                    reason_code=ReasonCode.AUTHENTICATION_FAILED,
                )
            )

        return TokenExtractionResult(token=token, violation=None)


# ---------------------------------------------------------------------------
# FederatedJwtExtractor — Phase 13 act chain verification (item 9)
# ---------------------------------------------------------------------------

_FEDERATED_TYP = "p3394-assertion+jwt"


class FederatedJwtExtractor:
    """Verifies inbound federated JWT assertions (``typ = p3394-assertion+jwt``).

    Handles the Phase 13 ``private_key_jwt`` auth path.  When a bearer token
    is presented with ``typ = p3394-assertion+jwt`` in the JWT header, this
    extractor:

      1. Reads the ``Authorization: Bearer <jws>`` header.
      2. Inspects the unverified JWT header for ``typ`` and ``alg``.
      3. Rejects ``alg=none`` unconditionally.
      4. Dispatches to ``verify_act_chain``, which:
           - Verifies each hop's signature via the pinned JWKS.
           - Checks ``aud == recipient_channel_id`` at every hop.
           - Checks ``jti`` against the per-issuer replay cache.
           - Validates the ``act.iss/sub`` cross-check (CHAIN-ENVELOPE-MISMATCH).
           - Respects the depth cap of 5 (CHAIN-TOO-DEEP).
      5. Resolves the ``original_principal`` from the innermost hop.
      6. Returns a ``TokenExtractionResult`` with the chain result attached
         (``chain_result`` and ``original_principal`` fields).

    **Non-escalation**: the token's ``sub`` is set to the innermost ``iss/sub``
    (the original principal).  Intermediate hops are in ``actor_chain`` for
    audit only and do NOT affect relationship resolution.

    **Logging hygiene**: JWT bodies (claims) are never logged.  Only kid,
    alg, iss, jti, depth, and outcome appear in log output.

    Spec: specs/05-security.md §"Federated trust via principal-registry extension".
    Plan: plan/phase-13-asymmetric-keys.md §"act chain verification" item 9.
    """

    def __init__(
        self,
        *,
        recipient_channel_id: str,
        jwks_resolver_factory: JwksResolverFactory,
        replay_cache: JtiReplayCache,
        principal_lookup: PrincipalLookup,
        header: str = "Authorization",
        clock_skew: int = 30,
    ) -> None:
        """Initialise the extractor.

        Args:
            recipient_channel_id: The receiving channel's id (e.g.
                ``"agent-a-public"``).  Every hop's ``aud`` is checked
                against this value (same-target invariant).
            jwks_resolver_factory: Callable
                ``(jwks_url: str, pin: str | None) -> JwksKeyResolver``.
                One resolver per distinct URL; the caller controls lifecycle
                (call ``aclose()`` on each resolver at server shutdown).
            replay_cache: Per-process JTI replay-protection cache.
            principal_lookup: Callable
                ``(channel_unique_id: str) -> PrincipalEntry | None``.
                Resolves a hop's ``iss`` to a ``PrincipalEntry`` which
                carries the ``federated_trust`` block.
            header: HTTP header name carrying the bearer token (default
                ``Authorization``).  The extractor strips the
                ``Bearer `` prefix.
            clock_skew: Clock-skew tolerance in seconds (default 30;
                capped at 120 per Phase 13 §"Cryptographic decisions").
        """
        self._recipient_channel_id = recipient_channel_id
        self._jwks_resolver_factory = jwks_resolver_factory
        self._replay_cache = replay_cache
        self._principal_lookup = principal_lookup
        self._header = header
        self._clock_skew = min(clock_skew, 120)

    async def extract(
        self,
        request: Request,
        *,
        channel_kind: str,
    ) -> TokenExtractionResult:
        """Extract and verify a Phase 13 federated JWT assertion.

        When the bearer token's ``typ`` header is NOT ``p3394-assertion+jwt``,
        this extractor returns a violation with EXT-001 (the caller should
        not route non-federated tokens to this extractor).  Use
        ``CompositeTokenExtractor`` or explicit dispatch to route correctly.

        Steps:
          1. Read and strip the Authorization Bearer header.
          2. Check ``typ`` — must be ``p3394-assertion+jwt``.
          3. Check ``alg`` — must not be ``none``.
          4. Dispatch to ``verify_act_chain`` for full nested-JWS verification.
          5. On success: build an ``OAuth2Token`` from the original principal's
             claims (innermost hop) and attach ``chain_result``.
          6. On failure: return ``TokenExtractionResult(violation=...)`` with
             the appropriate error code.
        """
        raw_header = request.headers.get(self._header, "")
        if not raw_header:
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-001",
                    f"Missing or empty {self._header!r} header; cannot extract "
                    "federated JWT assertion (EXT-001).",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        token_str = raw_header
        if token_str.lower().startswith("bearer "):
            token_str = token_str[7:]
        token_str = token_str.strip()

        if not token_str:
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-001",
                    f"Empty bearer token in {self._header!r} header (EXT-001).",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        # Pre-decode header to check typ and alg before dispatching.
        try:
            unverified_header = jwt.get_unverified_header(token_str)
        except jwt.exceptions.DecodeError as exc:
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-002",
                    f"JWT decode failure reading header (EXT-002): {exc}.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        typ: str = str(unverified_header.get("typ", ""))
        token_alg: str = str(unverified_header.get("alg", ""))

        # typ check — must be exactly p3394-assertion+jwt.
        if typ.lower() != _FEDERATED_TYP.lower():
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-001",
                    f"EXT-001: JWT 'typ' header is {typ!r}; expected "
                    f"{_FEDERATED_TYP!r}.  This extractor only handles "
                    "federated Phase 13 assertions.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        # alg=none check (defense in depth).
        if token_alg.lower() == "none":
            return TokenExtractionResult(
                violation=_ext_violation(
                    JWT_ALG_NONE_FORBIDDEN,
                    f"{JWT_ALG_NONE_FORBIDDEN}: JWT header claims alg='none'. "
                    "The 'none' algorithm bypasses signature verification and is "
                    "unconditionally rejected.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        # Dispatch to chain verification.
        from p3394.adapters.openapi.chain_verify import verify_act_chain

        chain_result: ChainVerificationResult = await verify_act_chain(
            token_str,
            recipient_channel_id=self._recipient_channel_id,
            jwks_resolver_factory=self._jwks_resolver_factory,
            replay_cache=self._replay_cache,
            principal_lookup=self._principal_lookup,
            clock_skew=self._clock_skew,
        )

        if not chain_result.ok:
            # Map the chain error code to an EXT-001 violation for consistency
            # with the existing extractor contract.
            error_code = chain_result.error_code or "EXT-001"
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-001",
                    f"Federated JWT chain verification failed ({error_code}): "
                    f"{chain_result.message}",
                    json_pointer=f"/headers/{self._header}",
                    reason_code=ReasonCode.AUTHENTICATION_FAILED,
                )
            )

        # Non-escalation: original principal is from the innermost hop.
        original = chain_result.principal
        if original is None:
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-001",
                    "EXT-001: chain verified but no original principal resolved.  "
                    "Internal error — ensure the innermost hop's iss resolves to a "
                    "principal entry with a non-None principal.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        # The innermost hop is the original principal.  For Phase 3 token model
        # compatibility, build an OAuth2Token with sub = innermost iss.
        # person/org/role from original.principal carry over as custom claims.
        innermost_hop = chain_result.actor_chain[-1] if chain_result.actor_chain else None
        if innermost_hop is None:
            return TokenExtractionResult(  # pragma: no cover — should not happen
                violation=_ext_violation(
                    "EXT-001",
                    "EXT-001: chain actor_chain is empty after successful verification.  "
                    "Internal error.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        try:
            token = OAuth2Token(
                sub=innermost_hop.sub,
                iss=innermost_hop.iss,
                aud=self._recipient_channel_id,
                org=original.org,
                role=original.role,
                act=None,  # act chains are represented in chain_result.actor_chain
            )
        except Exception as exc:  # noqa: BLE001
            return TokenExtractionResult(
                violation=_ext_violation(
                    "EXT-001",
                    f"EXT-001: failed to build OAuth2Token from verified chain: {exc}.",
                    json_pointer=f"/headers/{self._header}",
                )
            )

        logger.debug(
            "federated-jwt-extractor: chain verified ok; "
            "original principal iss=%r sub=%r depth=%d hops=%d",
            innermost_hop.iss,
            innermost_hop.sub,
            innermost_hop.depth,
            len(chain_result.actor_chain),
        )

        # Phase 13 item 14: stash the chain result on request.state so
        # _InboundAuditMiddleware can populate actor_chain + original_principal
        # without re-reading or re-verifying the chain.  The stash is
        # best-effort — if request.state is unavailable (e.g. in unit tests
        # that pass a bare Request without state), we silently skip.
        #
        # Phase 13 item 10: also stash the raw inbound JWS string under
        # ``p3394_inbound_jws`` so proxy handlers can pass it to
        # ``OpenApiOutboundClient(forward_assertion=...)`` without needing
        # to re-read the Authorization header.  Same best-effort contract.
        try:
            request.state.p3394_chain_result = chain_result
            request.state.p3394_original_principal = original
            # raw verified JWS; passed as forward_assertion in proxy calls.
            request.state.p3394_inbound_jws = token_str
        except Exception:  # noqa: BLE001 — observability only; never break request path
            pass

        return TokenExtractionResult(
            token=token,
            violation=None,
            chain_result=chain_result,
            original_principal=original,
        )


# ---------------------------------------------------------------------------
# CompositeTokenExtractor — dispatches by manifest mode
# ---------------------------------------------------------------------------


class _NullExtractor:
    """Null extractor for ``mode=none`` (Step 6a).

    In ``mode=none`` all requests are accepted without credential extraction.
    The adapter wires a synthetic principal upstream; this extractor is never
    called for actual verification — it exists only so ``CompositeTokenExtractor``
    can hold a valid ``_extractor`` reference for mode=none.

    Returns a violation (EXT-001) if somehow called while a JWT is presented,
    so that ``alg=none`` JWTs are still rejected even in mode=none (plan §7
    "mode=none does not weaken the JWT verifier when JWTs are presented").
    """

    async def extract(
        self,
        request: Request,
        *,
        channel_kind: str,
    ) -> TokenExtractionResult:
        """In mode=none, no credential extraction is performed.

        If an Authorization header IS present, the presented JWT is still
        inspected for alg=none and rejected unconditionally to ensure that
        mode=none does not weaken JWT security (plan §7).
        """
        auth = request.headers.get("Authorization", "")
        if auth:
            # A JWT was presented despite mode=none.  Reject alg=none
            # unconditionally (defense in depth).
            token_str = auth[7:].strip() if auth.lower().startswith("bearer ") else auth.strip()
            if token_str:
                try:
                    unverified_header = jwt.get_unverified_header(token_str)
                    token_alg = str(unverified_header.get("alg", ""))
                    if token_alg.lower() == "none":
                        return TokenExtractionResult(
                            violation=_ext_violation(
                                JWT_ALG_NONE_FORBIDDEN,
                                f"{JWT_ALG_NONE_FORBIDDEN}: JWT with alg='none' presented "
                                "to a mode=none server. "
                                "The 'none' algorithm is unconditionally rejected "
                                "regardless of the server's authentication mode.",
                                json_pointer="/headers/Authorization",
                            )
                        )
                except jwt.exceptions.DecodeError:
                    pass  # malformed JWT — treat as no token in mode=none

        # No credential needed in mode=none — return a synthetic token indicator.
        # The upstream adapter resolves the anonymous principal independently.
        # We return an empty result (token=None, violation=None) as a sentinel;
        # the adapter checks auth_mode_none before calling extract().
        return TokenExtractionResult(token=None, violation=None)


class CompositeTokenExtractor:
    """Dispatches to one of the five concrete extractors based on the
    manifest's openapi channel tuple's ``security.inbound.mode``.

    The dispatch is resolved once at construction time (``__init__``);
    subsequent ``extract`` calls delegate to the cached underlying extractor.

    Supported modes:
      ``oauth2``        → ``OAuth2TokenExtractor`` (requires ``oauth2_key``).
                          Step 7: inbound_config wired for hardened verification.
      ``bearer_token``  → ``_BearerTokenExtractor`` / ``ApiKey`` shape (A7).
      ``mtls``          → ``MtlsSubjectExtractor``.
      ``api_key``       → ``ApiKeyExtractor``.
                          Step 7: registry from inbound_config.api_key_registry;
                          header from inbound_config.api_key_header.
      ``none``          → ``_NullExtractor`` (Step 6a unauthenticated mode).

    Spec: specs/02-channel-and-channel-adapter.md §2 Optional Elements
          security.inbound.mode.
    Plan: plan/phase-05-openapi.md §5.4 CompositeTokenExtractor.__init__.
    Plan: plan/phase-m-auth-uplift.md §7 (Step 7: inbound_config wiring).
    """

    def __init__(
        self,
        manifest: AgentManifest,
        *,
        oauth2_key: JwtVerificationKey | None = None,
        mtls_accept_header_fallback: bool = False,
        mtls_fallback_header: str = "X-Client-Cert-Subject",
        mtls_trusted_proxy_cidr: list[str] | None = None,
        mtls_dn_normalization_pattern: str | None = None,
        api_key_header: str = "X-API-Key",
        bearer_token_header: str = "Authorization",
        jwks_resolver: JwksKeyResolver | None = None,
    ) -> None:
        """Resolve the inbound mode from the manifest's openapi channel tuple.

        Iterates ``manifest.channels``, finds the first tuple with
        ``channel == "openapi"``, reads ``security.inbound.mode``, and
        constructs the matching concrete extractor.

        Step 7: the inbound_config (ChannelSecurityInbound) is read from the
        manifest's openapi channel tuple and passed to ``OAuth2TokenExtractor``
        and ``ApiKeyExtractor`` for hardened verification.

        Step 8: mTLS settings are read from ``inbound_config`` when present;
        constructor arguments are overridden by the manifest values.  The
        precedence for each mTLS setting is:
          manifest inbound_config (if explicitly set) > constructor argument.

        Args:
            manifest: The agent manifest (must contain at least one openapi
                channel tuple; construction-time invariant enforced by
                ``OpenApiChannelAdapter`` before this is called).
            oauth2_key: Required when mode is ``oauth2``.
            mtls_accept_header_fallback: Passed to ``MtlsSubjectExtractor``
                when ``inbound_config.accept_header_fallback`` is not set.
                CLI flag ``--accept-mtls-header-fallback`` maps here; the
                manifest value takes precedence when both are set.
            mtls_fallback_header: Header name for the subject-DN fallback
                (default ``X-Client-Cert-Subject``).  Overridden by
                ``inbound_config.mtls_subject_dn_header`` when present.
            mtls_trusted_proxy_cidr: CIDR list for trusted proxies.
                CLI flag ``--trusted-proxy-cidr`` maps here.  Overridden by
                ``inbound_config.trusted_proxy_cidr`` when non-empty.
            mtls_dn_normalization_pattern: DN normalization regex.  Overridden
                by ``inbound_config.mtls_dn_normalization_pattern`` when set.
            api_key_header: Header name for ``api_key`` mode (overridden by
                inbound_config.api_key_header when present).
            bearer_token_header: Header name for ``bearer_token`` mode.
            jwks_resolver: Optional pre-constructed JwksKeyResolver to share
                for OAuth2/JWKS mode. When None, the OAuth2TokenExtractor
                creates one lazily.
        """
        # Find the first openapi channel tuple.
        openapi_tuples = [ch for ch in manifest.channels if str(ch.channel) == "openapi"]
        if not openapi_tuples:  # pragma: no cover — OAS-001 caught earlier
            raise ValueError(
                "CompositeTokenExtractor: manifest has no openapi channel tuple. "
                "OAS-001 should have been raised before this point."
            )

        tup = openapi_tuples[0]
        inbound_config = (
            tup.security.inbound
            if (tup.security is not None and tup.security.inbound is not None)
            else None
        )
        mode_raw = (
            str(inbound_config.mode)
            if inbound_config is not None and inbound_config.mode is not None
            else None
        )

        if mode_raw == "oauth2":
            if oauth2_key is None:
                raise ValueError(
                    "CompositeTokenExtractor: security.inbound.mode == 'oauth2' "
                    "requires oauth2_key to be provided."
                )
            self._extractor: (
                OAuth2TokenExtractor
                | MtlsSubjectExtractor
                | ApiKeyExtractor
                | _BearerTokenExtractor
                | _NullExtractor
            ) = OAuth2TokenExtractor(
                oauth2_key,
                jwks_resolver=jwks_resolver,
                inbound_config=inbound_config,
            )

        elif mode_raw == "bearer_token":
            self._extractor = _BearerTokenExtractor(header=bearer_token_header)

        elif mode_raw == "mtls":
            # Step 8: read mTLS settings from inbound_config when available.
            # Manifest values take precedence over constructor arguments.
            effective_accept_fallback: bool
            effective_fallback_header: str
            effective_trusted_cidr: list[str]
            effective_dn_pattern: str | None

            if (
                inbound_config is not None
                and "accept_header_fallback" in inbound_config.model_fields_set
            ):
                effective_accept_fallback = inbound_config.accept_header_fallback
            else:
                effective_accept_fallback = mtls_accept_header_fallback

            if (
                inbound_config is not None
                and "mtls_subject_dn_header" in inbound_config.model_fields_set
            ):
                effective_fallback_header = inbound_config.mtls_subject_dn_header
            else:
                effective_fallback_header = mtls_fallback_header

            # For CIDR: manifest non-empty list overrides constructor arg.
            if inbound_config is not None and inbound_config.trusted_proxy_cidr:
                effective_trusted_cidr = list(inbound_config.trusted_proxy_cidr)
            elif mtls_trusted_proxy_cidr:
                effective_trusted_cidr = mtls_trusted_proxy_cidr
            else:
                effective_trusted_cidr = []

            if (
                inbound_config is not None
                and inbound_config.mtls_dn_normalization_pattern is not None
            ):
                effective_dn_pattern = inbound_config.mtls_dn_normalization_pattern
            else:
                effective_dn_pattern = mtls_dn_normalization_pattern

            self._extractor = MtlsSubjectExtractor(
                accept_header_fallback=effective_accept_fallback,
                fallback_header=effective_fallback_header,
                trusted_proxy_cidr=effective_trusted_cidr if effective_trusted_cidr else None,
                dn_normalization_pattern=effective_dn_pattern,
            )

        elif mode_raw == "api_key":
            # Step 7: read registry and header from inbound_config when available.
            # Priority for header: manifest explicit set > constructor arg.
            # Use model_fields_set to distinguish explicit manifest values from defaults
            # so that an absent api_key_header in the manifest doesn't silently override
            # a constructor-supplied header value.
            effective_header: str
            if inbound_config is not None and "api_key_header" in inbound_config.model_fields_set:
                effective_header = inbound_config.api_key_header
            else:
                effective_header = api_key_header
            effective_registry = (
                inbound_config.api_key_registry if inbound_config is not None else None
            )
            self._extractor = ApiKeyExtractor(
                header=effective_header,
                api_key_registry=effective_registry,
            )

        elif mode_raw == "none":
            # Step 6a: unauthenticated mode — null extractor.
            self._extractor = _NullExtractor()

        else:  # pragma: no cover — OAS-002 caught by OpenApiChannelAdapter.__init__
            raise ValueError(
                f"CompositeTokenExtractor: unsupported security.inbound.mode "
                f"{mode_raw!r}. OAS-002 should have been raised before this point."
            )

        self._mode = mode_raw or "unknown"

    @property
    def mode(self) -> str:
        """The resolved inbound mode string (e.g. ``'oauth2'``)."""
        return self._mode

    async def extract(
        self,
        request: Request,
        *,
        channel_kind: str,
    ) -> TokenExtractionResult:
        """Delegate to the resolved underlying extractor."""
        return await self._extractor.extract(request, channel_kind=channel_kind)
