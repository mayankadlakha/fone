"""Phase 5 OpenAPI adapter runtime configuration + result Pydantic models.

Pre-landed by the orchestrator (plan/phase-05-openapi.md A10) so the
four parallel sub-agents (5.2 / 5.3 / 5.4 / 5.5) can import from a stable
shape without a write race. Sub-agent 5.1 may extend.

These are RUNTIME records — not wire types. JSON Schema is NOT exported
for any model in this module (plan A1). Wire types live in p3394.umf
(``UmfEnvelope``, ``agent.error`` body) and p3394.manifest.

Spec: specs/02-channel-and-channel-adapter.md.
Plan: plan/phase-05-openapi.md §3 A1 / A5 / A8 / A19, §5.1.
"""

from __future__ import annotations

from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, field_validator, model_validator
from starlette.requests import Request

from p3394.security import SecurityViolation
from p3394.security.tokens import PrincipalToken
from p3394.umf import UmfEnvelope

__all__ = [
    "DiscoveryResponse",
    "JwtVerificationKey",
    "OpenApiAdapterConfig",
    "OutboundCallResult",
    "TokenExtractionResult",
    "TokenExtractor",
]


# ---------------------------------------------------------------------------
# JwtVerificationKey — A5 explicit-algorithms JWT verification material
# ---------------------------------------------------------------------------


class JwtVerificationKey(BaseModel):
    """JWT signature verification material.

    Exactly one of (``public_key_pem``, ``jwks_url``, ``hmac_secret``) MUST
    be set. ``algorithms`` is REQUIRED and explicit — A5 forbids
    ``"none"`` even at construction time. The Pydantic ``frozen=True``
    config means a malicious caller cannot mutate ``algorithms`` to
    smuggle ``"none"`` past initialisation.

    Optional ``aud`` / ``iss`` enable PyJWT's ``decode(audience=, issuer=)``
    enforcement. ``leeway_seconds`` allows small clock skew on ``exp``
    checks.

    Spec: specs/05-security.md §5 Principal-Scoped Access Token.
    Plan: plan/phase-05-openapi.md §3 A5.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    public_key_pem: str | None = None
    jwks_url: HttpUrl | None = None
    hmac_secret: bytes | None = None
    algorithms: tuple[str, ...]
    aud: str | None = None
    iss: str | None = None
    leeway_seconds: int = 0

    @field_validator("algorithms", mode="after")
    @classmethod
    def _algorithms_non_empty_no_none(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        """A5: algorithms MUST be a non-empty tuple and MUST NOT contain 'none'.

        ``"none"`` algorithm acceptance has been the root of every JWT
        signature-bypass CVE since 2015; refusing it at construction is
        the conservative choice. Tests that exercise the rejection path
        construct a raw PyJWT call rather than going through this model.
        """
        if not v:
            raise ValueError(
                "JwtVerificationKey.algorithms MUST be a non-empty tuple "
                "(e.g. ('RS256',) or ('HS256',)); empty algorithms is a "
                "PyJWT signature-bypass footgun."
            )
        lowered = tuple(a.lower() for a in v)
        if "none" in lowered:
            raise ValueError(
                "JwtVerificationKey.algorithms MUST NOT contain 'none' "
                "(EXT-002 / A5). The 'none' algorithm has been the source "
                "of every JWT signature-bypass CVE since 2015; Phase 5 "
                "rejects it at construction time."
            )
        return v

    @model_validator(mode="after")
    def _exactly_one_key_material(self) -> JwtVerificationKey:
        """Require exactly one of (public_key_pem, jwks_url, hmac_secret)."""
        present = [
            field
            for field, value in (
                ("public_key_pem", self.public_key_pem),
                ("jwks_url", self.jwks_url),
                ("hmac_secret", self.hmac_secret),
            )
            if value is not None
        ]
        if len(present) != 1:
            raise ValueError(
                "JwtVerificationKey MUST set exactly one of "
                "(public_key_pem, jwks_url, hmac_secret); got "
                f"{present or 'none'}."
            )
        return self


# ---------------------------------------------------------------------------
# OpenApiAdapterConfig — runtime knobs for the OpenAPI adapter + FastAPI app
# ---------------------------------------------------------------------------


class OpenApiAdapterConfig(BaseModel):
    """Runtime configuration for ``OpenApiChannelAdapter`` + ``build_openapi_app``.

    Defaults are deliberately conservative; deployments override per
    operational needs (request-size cap, discovery-cache TTL, etc.).

    Plan: plan/phase-05-openapi.md §3 A19 / A20 / A21, §5.1.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_size_cap_bytes: int = 1_048_576  # 1 MiB; HTTP-006 trigger
    require_https: bool = True  # OAS-100-W on http:// when True
    discovery_cache_max_age_seconds: int = 300  # A21 — 5 min
    health_endpoint_path: str = "/healthz"
    readiness_endpoint_path: str = "/readyz"
    discovery_endpoint_path: str = "/.well-known/p3394-manifest"
    accept_mtls_header_fallback: bool = False  # A6 / OQ-21 — off by default
    mtls_header_name: str = "X-Client-Cert"
    api_key_header_name: str = "X-API-Key"
    bearer_token_header_name: str = "Authorization"


# ---------------------------------------------------------------------------
# OutboundCallResult — outcome of OpenApiOutboundClient.send()
# ---------------------------------------------------------------------------


class OutboundCallResult(BaseModel):
    """Outcome of ``OpenApiOutboundClient.send``.

    Discriminated over ``kind``:
      - ``"delivered"``: ``response_envelope`` carries the parsed
        ``UmfEnvelope`` returned by the target.
      - ``"errored"``: ``violation`` is populated; ``error_envelope``
        carries either the target's ``agent.error`` envelope (when the
        target produced one) or a synthetic local ``agent.error`` (when
        the failure was transport / parse-side).

    ``http_status`` is the underlying HTTP status code; 0 indicates the
    request never completed (DNS / connection refused / timeout —
    OUT-002).

    ``request_id`` is the UUIDv4 generated at call start and propagated
    as the ``x-p3394-request-id`` request header (Step 12).  It is always
    populated by ``OpenApiOutboundClient.send()`` so the caller can write
    it to the outbound audit log.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["delivered", "errored"]
    response_envelope: UmfEnvelope | None = None
    error_envelope: UmfEnvelope | None = None
    violation: SecurityViolation | None = None
    http_status: int
    request_id: str = ""  # UUIDv4; populated by OpenApiOutboundClient.send()
    actor_chain: list[str] = Field(default_factory=list)
    """Ordered list of iss values from outermost (this agent) to innermost (original principal).
    Populated when forward_assertion is used (proxy mode); empty for single-hop calls.
    Never contains JWS strings or JWT claim values beyond iss — audit-safe per Phase 13 §X.
    """


# ---------------------------------------------------------------------------
# TokenExtractionResult — outcome of TokenExtractor.extract()
# ---------------------------------------------------------------------------


class TokenExtractionResult(BaseModel):
    """Outcome of ``TokenExtractor.extract``.

    Exactly one of ``token`` / ``violation`` is populated:
      - ``token`` set: extraction succeeded and validation passed; the
        adapter pipeline proceeds to ``_resolve_service_principal``.
      - ``violation`` set: extraction or validation failed; the adapter
        pipeline short-circuits to ``agent.error``.

    When the inbound token is a Phase 13 federated assertion
    (``typ = p3394-assertion+jwt``), the optional ``chain_result`` carries
    the verified ``ChainVerificationResult`` produced by ``verify_act_chain``.
    Callers that do not handle federated assertions can ignore this field.
    ``original_principal`` is populated with the innermost service principal
    (the non-escalation rule: the leaf identity drives authorization).

    Plan: plan/phase-05-openapi.md §5.4.
    Plan: plan/phase-13-asymmetric-keys.md §"act chain verification" item 9.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)

    token: PrincipalToken | None = None
    violation: SecurityViolation | None = None
    # Phase 13 — populated when a federated act chain was verified.
    chain_result: Any | None = None  # ChainVerificationResult; Any to avoid import cycle
    original_principal: Any | None = None  # ServicePrincipal from innermost hop


# ---------------------------------------------------------------------------
# DiscoveryResponse — GET /.well-known/p3394-manifest body
# ---------------------------------------------------------------------------


class DiscoveryResponse(BaseModel):
    """Response shape for ``GET /.well-known/p3394-manifest`` (A21).

    The manifest is by definition the public contract (§2 Public/Private
    Split); exposing it is intentional. ``schema_version`` is the
    discovery-document schema version, NOT the P3394 spec version (which
    lives inside the manifest's ``conformance.p3394_version`` field).
    """

    model_config = ConfigDict(extra="forbid")

    manifest: dict[str, Any]
    schema_version: Literal["1.0.0"] = Field(default="1.0.0")


# ---------------------------------------------------------------------------
# TokenExtractor — pluggable extraction Protocol
# ---------------------------------------------------------------------------


@runtime_checkable
class TokenExtractor(Protocol):
    """Pluggable extraction from a Starlette ``Request`` to a ``PrincipalToken``.

    Phase 5 ships four concrete implementations (``OAuth2TokenExtractor``,
    ``MtlsSubjectExtractor``, ``ApiKeyExtractor``, ``CompositeTokenExtractor``)
    in ``p3394.adapters.openapi.extractors`` (sub-agent 5.4 owned). The
    Protocol is async because some extractors do I/O (JWKS fetch, etc.);
    the in-process implementations Phase 5 ships are CPU-only and just
    ``await`` for shape compatibility.

    Spec: specs/05-security.md §5 Principal-Scoped Access Token.
    Plan: plan/phase-05-openapi.md §5.1, §5.4.
    """

    async def extract(
        self,
        request: Request,
        *,
        channel_kind: str,
    ) -> TokenExtractionResult:
        """Extract a ``PrincipalToken`` from the inbound HTTP request.

        Args:
            request: The Starlette/FastAPI request.
            channel_kind: The channel transport identifier (e.g. ``"openapi"``).
                Passed through to Phase 3 ``check_token_channel_binding``.

        Returns:
            A ``TokenExtractionResult`` with either ``token`` or
            ``violation`` populated.
        """
        ...
