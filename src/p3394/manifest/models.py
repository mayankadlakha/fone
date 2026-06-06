"""Pydantic v2 models for the P3394 v0.9.0 agent manifest.

# Spec: specs/01-agent-manifest.md
# Plan: plan/phase-02-manifest.md §5.1

Design decisions (from plan/phase-02-manifest.md §3):
  A1: Pydantic v2 is the single source of truth; JSON Schema emitted via
      model_json_schema(mode="validation").
  A3: Reuse p3394.umf enums — do NOT re-declare.
  A4: ServicePrincipalSchema (manifest-side) is DISTINCT from umf.ServicePrincipal.
  A5: Declaration-time validation only. No runtime state.
  A7: extra="forbid", populate_by_name=True, use_enum_values=False everywhere
      except InlineJsonSchema (opaque RootModel) and OperationalConstraints.extensions.
  A9: SchemaDefinition = InlineJsonSchema | SchemaRef, disambiguated by
      model_validator(mode="before") on presence of "$ref".
  A10: Imports only from stdlib, pydantic, and p3394.umf.
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    RootModel,
    field_validator,
    model_validator,
)

# ---------------------------------------------------------------------------
# Enums imported from p3394.umf — NOT re-declared here (A3)
# ---------------------------------------------------------------------------
from p3394.umf import (
    BudgetInheritanceMode,
    Relationship,
    SecurityContextLevel,
    SemanticBlockPolicyMode,
    SessionMode,
    SpeechAct,
)

if TYPE_CHECKING:
    pass

__all__ = [
    # Imported enums (re-exported for convenience)
    "BudgetInheritanceMode",
    "Relationship",
    "SecurityContextLevel",
    "SemanticBlockPolicyMode",
    "SessionMode",
    "SpeechAct",
    # New enums
    "ChannelKind",
    "SecurityInboundMode",
    "SecurityOutboundMode",
    "SessionOwnershipRole",
    "BootstrapMechanism",
    "ExtensionProfileStatus",
    "AdapterResponsibility",
    "TrustLevel",
    "DelegationPropagation",
    # Type aliases / unions
    "InlineJsonSchema",
    "SchemaRef",
    "SchemaDefinition",
    "CapabilityAccess",
    "AllowedSpeechActs",
    # Models
    "AnonymousPrincipalSpec",
    "StaticInboundKey",
    "ApiKeyEntry",
    "ServicePrincipalSchema",
    "ServicePrincipalDeclaration",
    "ChannelSecurityInbound",
    "ChannelSecurityOutbound",
    "ChannelSecurity",
    "ChannelTuple",
    "ChannelAdapterContract",
    "HandleMessageInputForms",
    "HandleMessage",
    "DelegationPolicy",
    "RelationshipConstraints",
    "CapabilityAccessRules",
    "RelationshipDeclaration",
    "SemanticBlockSpec",
    "CapabilityDeclaration",
    "CapabilityMetadata",
    "CapabilityBinding",
    "CapabilityBlock",
    "SecurityContextLevelDeclaration",
    "ElevationConstraints",
    "SecurityContextPolicy",
    "NamedSemanticBlockPolicy",
    "SemanticBlockConstraints",
    "HookPoint",
    "ExtensionCompatibility",
    "ExtensionProfile",
    "SessionTagging",
    "SessionCanonicalIdDerivation",
    "SessionOwnership",
    "SessionNesting",
    "SessionDeclaration",
    "AuthFailureRateLimitSpec",
    "OperationalConstraints",
    "ConformanceThisAgent",
    "ConformanceBlock",
    "AgentManifest",
    # Helper functions
    "required_sections_for_level",
    "missing_sections",
]

# ---------------------------------------------------------------------------
# Shared model config (A7)
# ---------------------------------------------------------------------------

_MODEL_CONFIG = ConfigDict(
    extra="forbid",
    populate_by_name=True,
    use_enum_values=False,
)

# ---------------------------------------------------------------------------
# New enumerations declared in Phase 2 (A3 — not in p3394.umf)
# ---------------------------------------------------------------------------

_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")


class ChannelKind(StrEnum):
    """Known channel transport identifiers.

    Spec: specs/01-agent-manifest.md Core Concepts "channel".
    The parser validates against this set but accepts any non-empty
    [a-z][a-z0-9_]* string (unknown channels are accepted as str fallback).
    """

    OPENAPI = "openapi"
    CLI = "cli"
    MCP = "mcp"
    TELEGRAM = "telegram"
    SLACK = "slack"
    WECHAT = "wechat"
    OPENAI_CHAT_COMPLETIONS = "openai_chat_completions"
    ANTHROPIC_MESSAGES = "anthropic_messages"
    CLAUDE_AGENT_SDK_QUERY = "claude_agent_sdk_query"


class SecurityInboundMode(StrEnum):
    """Inbound security mode for a channel tuple.

    Spec: specs/01-agent-manifest.md Exemplar Instance security.inbound.mode.
    Extensible — parser accepts any str for unknown values.
    """

    OAUTH2 = "oauth2"
    BEARER_TOKEN = "bearer_token"
    IMPLICIT = "implicit"
    MTLS = "mtls"
    API_KEY = "api_key"
    NONE = "none"


class SecurityOutboundMode(StrEnum):
    """Outbound security mode for a channel tuple.

    Spec: specs/01-agent-manifest.md Exemplar Instance security.outbound.mode.
    Extensible — parser accepts any str for unknown values.

    ``PRIVATE_KEY_JWT`` (Phase 13) — the agent signs outbound assertions with
    its own Ed25519 private key.  Combined with ``jwks_publish: true``, it
    tells peers where to fetch the verification keys.
    """

    OAUTH2 = "oauth2"
    BEARER_TOKEN = "bearer_token"
    MTLS = "mtls"
    API_KEY = "api_key"
    NONE = "none"
    PRIVATE_KEY_JWT = "private_key_jwt"


class SessionOwnershipRole(StrEnum):
    """Ownership role this agent declares for session management.

    Spec: specs/01-agent-manifest.md Core Concepts "Session Ownership Role".
    Also spec: specs/04-session.md.
    """

    OWNER_CAPABLE = "owner_capable"
    PARTICIPANT_ONLY = "participant_only"
    BOOTSTRAP_ONLY = "bootstrap_only"


class BootstrapMechanism(StrEnum):
    """Standard bootstrap mechanism identifiers.

    Spec: specs/01-agent-manifest.md Core Concepts "Bootstrap Acceptance".
    Extensible — parser accepts any str for proprietary mechanisms.
    Wire values use dot-notation and hyphens (not Python-friendly identifiers).
    """

    SESSION_CREATE = "session.create"
    FONE_S_CREATE = "fone -s create"


class ExtensionProfileStatus(StrEnum):
    """Status of an extension profile.

    Spec: specs/01-agent-manifest.md Optional Elements extension_profiles[*].status.
    """

    OPTIONAL = "optional"
    RECOMMENDED = "recommended"
    REQUIRED = "required"


class AdapterResponsibility(StrEnum):
    """The canonical 8 channel-adapter responsibilities.

    Spec: specs/01-agent-manifest.md Core Concepts "Channel Adapter Contract".
    All 8 MUST be declared; order-free equality is enforced at parse time.
    """

    LISTEN = "listen"
    EXTRACT_CHANNEL_UNIQUE_ID = "extract_channel_unique_id"
    VALIDATE_SECURITY = "validate_security"
    RESOLVE_SERVICE_PRINCIPAL = "resolve_service_principal"
    RESOLVE_RELATIONSHIP = "resolve_relationship"
    VALIDATE_SEMANTIC_BLOCKS = "validate_semantic_blocks"
    NORMALIZE_TO_UMF = "normalize_to_umf"
    DELIVER_TO_HANDLE_MESSAGE = "deliver_to_handle_message"


#: The exact set of 8 adapter responsibilities (order-free).
CANONICAL_RESPONSIBILITIES: frozenset[AdapterResponsibility] = frozenset(AdapterResponsibility)


class TrustLevel(StrEnum):
    """Policy label for authorship trust.

    Spec: specs/01-agent-manifest.md Optional Elements capability.metadata.trust_level.
    Extensible — parser accepts any str for custom values.
    """

    TRUSTED = "trusted"
    CERTIFIED = "certified"
    UNTRUSTED = "untrusted"


class DelegationPropagation(StrEnum):
    """Delegation propagation rule.

    Spec: specs/01-agent-manifest.md Exemplar Instance
    delegation_policy.propagation. Wire value "none" maps to NONE_.
    """

    FULL = "full"
    RESTRICTED = "restricted"
    NONE_ = "none"


# ---------------------------------------------------------------------------
# Schema-definition types (A9)
# ---------------------------------------------------------------------------


class InlineJsonSchema(RootModel[dict[str, Any]]):
    """Opaque inline JSON Schema object.

    Spec: specs/01-agent-manifest.md input_schema / output_schema as inline
    JSON Schema. The only constraint is "is a dict"; no further validation.
    A9: extra is implicitly allowed via RootModel (the dict value accepts any keys).
    """

    model_config = ConfigDict(populate_by_name=True, use_enum_values=False)


class SchemaRef(BaseModel):
    """$ref URI pointing to an external JSON Schema.

    Spec: specs/01-agent-manifest.md input_schema / output_schema as "$ref" URI.
    The alias "$ref" maps to the Python attribute ``ref``.
    """

    model_config = _MODEL_CONFIG

    ref: str = Field(alias="$ref")


def _disambiguate_schema_definition(
    value: object,
) -> InlineJsonSchema | SchemaRef:
    """Validate and disambiguate a SchemaDefinition before model construction.

    Rules (A9):
    - If the value is a dict with ONLY a "$ref" key -> SchemaRef.
    - If the value is a dict with "$ref" AND other keys -> ValidationError
      (ambiguous; caller must use one form only).
    - Any other dict -> InlineJsonSchema.
    - Non-dict -> let Pydantic raise a normal type error.
    """
    if not isinstance(value, dict):  # pragma: no cover — defensive; Pydantic validates type first
        # Let pydantic handle type coercion / error
        return InlineJsonSchema(value)  # type: ignore[arg-type]
    if "$ref" in value:
        if len(value) > 1:
            raise ValueError(
                "SchemaDefinition with '$ref' MUST NOT contain additional keys. "
                f"Found: {sorted(value.keys())}"
            )
        return SchemaRef(**{"$ref": value["$ref"]})
    return InlineJsonSchema(value)


# SchemaDefinition is a union resolved by _disambiguate_schema_definition.
# It is not an Annotated type; models that carry it call the helper in
# their own model_validator.
SchemaDefinition = InlineJsonSchema | SchemaRef

# ---------------------------------------------------------------------------
# Type aliases for relationship fields
# ---------------------------------------------------------------------------

CapabilityAccess = Literal["all"] | "CapabilityAccessRules"  # resolved below
AllowedSpeechActs = Literal["unrestricted"] | list[SpeechAct]

# ---------------------------------------------------------------------------
# Service principal schema (A4 — distinct from umf.ServicePrincipal)
# ---------------------------------------------------------------------------


class ServicePrincipalSchema(BaseModel):
    """Declaration-time schema for the principal tuple form.

    Spec: specs/01-agent-manifest.md Required Elements service_principal.schema.*
    Fields are free-form string descriptors of what a principal looks like
    (e.g. "email or agent URI"), NOT resolved runtime values.
    A4: This is DISTINCT from umf.ServicePrincipal (resolved at runtime).
    """

    model_config = _MODEL_CONFIG

    person: str
    org: str
    role: str


class ServicePrincipalDeclaration(BaseModel):
    """Wrapper for service_principal.schema in the manifest root.

    Spec: specs/01-agent-manifest.md Required Elements service_principal.
    The field is named ``schema_`` internally to avoid shadowing BaseModel.schema;
    the wire name is ``schema`` via alias (populate_by_name=True allows either).
    """

    model_config = _MODEL_CONFIG

    schema_: ServicePrincipalSchema = Field(alias="schema")


# ---------------------------------------------------------------------------
# Channel security
# ---------------------------------------------------------------------------


class AnonymousPrincipalSpec(BaseModel):
    """Synthetic principal for ``security.inbound.mode = none``.

    Required when ``mode = none``; forbidden (validation error) when
    ``mode != none``.  All three fields MUST be non-empty strings.

    Plan: plan/phase-m-auth-uplift.md §"Server-side uplift" §2a.
    Step 6a.
    """

    model_config = _MODEL_CONFIG

    person: str = Field(min_length=1, description="Person component of the synthetic principal.")
    org: str = Field(min_length=1, description="Org component of the synthetic principal.")
    role: str = Field(min_length=1, description="Role component of the synthetic principal.")

    def principal_id(self) -> str:
        """Return ``person/org/role`` as a loggable identifier string."""
        return f"{self.person}/{self.org}/{self.role}"


class StaticInboundKey(BaseModel):
    """A static signing key for issuers that do not publish a JWKS endpoint.

    Exactly one of ``key_pem`` (RSA/EC public key in PEM format) or
    ``hmac_secret_ref`` (a ``secret_ref`` string resolved at runtime via the
    wallet secret-backend abstraction) MUST be set; a ``ValidationError`` is
    raised if neither or both are provided.

    Plan: plan/phase-m-auth-uplift.md §"Server-side uplift" §3 (Deliverable A).
    Step 7.
    """

    model_config = _MODEL_CONFIG

    kid: str = Field(min_length=1, description="Key id (matches the JWT header 'kid' claim).")
    alg: str = Field(min_length=1, description="Algorithm (e.g. 'RS256', 'HS256').")
    key_pem: str | None = Field(
        default=None,
        description="RSA or EC public key in PEM format. Mutually exclusive with hmac_secret_ref.",
    )
    hmac_secret_ref: str | None = Field(
        default=None,
        description=(
            "secret_ref string for an HMAC shared secret "
            "(keyring://, sealed-file:, or env: scheme). "
            "Mutually exclusive with key_pem."
        ),
    )

    @model_validator(mode="after")
    def _exactly_one_key_material(self) -> StaticInboundKey:
        """Require exactly one of key_pem or hmac_secret_ref."""
        has_pem = self.key_pem is not None
        has_ref = self.hmac_secret_ref is not None
        if has_pem == has_ref:  # both set or neither set
            raise ValueError(
                "StaticInboundKey MUST set exactly one of (key_pem, hmac_secret_ref); "
                f"got {'both' if has_pem and has_ref else 'neither'}."
            )
        return self


class ApiKeyEntry(BaseModel):
    """A single entry in the inbound API-key registry.

    Maps a ``key_id`` (public identifier) to a ``secret_ref`` (the actual
    secret value, resolved via the wallet secret-backend abstraction at
    runtime) and a ``principal_channel_unique_id`` (the value used to look up
    the ``ServicePrincipal`` in the principal registry).

    Lookup path: ``key_id`` header → ``hmac.compare_digest`` against resolved
    secret → ``principal_channel_unique_id`` → ``ServicePrincipal``.

    Plan: plan/phase-m-auth-uplift.md §"Server-side uplift" §3 (Deliverable A).
    Step 7.
    """

    model_config = _MODEL_CONFIG

    key_id: str = Field(
        min_length=1,
        description="Public identifier for this API key (sent in the header value).",
    )
    secret_ref: str = Field(
        min_length=1,
        description=(
            "secret_ref for the expected secret value "
            "(keyring://, sealed-file:, or env: scheme)."
        ),
    )
    principal_channel_unique_id: str = Field(
        min_length=1,
        description=(
            "The channel_unique_id that the principal registry maps to a ServicePrincipal "
            "after successful key verification."
        ),
    )


class ChannelSecurityInbound(BaseModel):
    """Inbound security mode for a channel tuple.

    Spec: specs/01-agent-manifest.md Optional Elements channels[N].security.inbound.
    All fields are optional; the block itself is optional.

    When ``mode = none``, ``anonymous_principal`` is REQUIRED (a
    ``ValidationError`` is raised if it is absent).  When ``mode != none``,
    ``anonymous_principal`` MUST NOT be set (a ``ValidationError`` is raised
    if it is present).

    OAuth2/JWT fields are only meaningful when ``mode == 'oauth2'``.
    API-key fields are only meaningful when ``mode == 'api_key'``.
    mTLS fields are placeholders for Step 8; they are accepted but not yet
    interpreted at runtime (accept_header_fallback, trusted_proxy_cidr).

    Validation rules:
      - ``allowed_algorithms`` MUST NOT contain ``'none'`` (case-insensitive);
        a ``ValidationError`` with code ``INBOUND-ALG-NONE-FORBIDDEN`` is
        raised at load time.
      - ``jwks_url`` / ``static_keys`` presence for ``mode == 'oauth2'`` and
        ``api_key_registry`` presence for ``mode == 'api_key'`` are NOT
        validated at manifest parse time.  Key material may be supplied at
        server construction time (CLI ``--inbound-config``, ``oauth2_key``
        constructor arg, etc.).  ``CompositeTokenExtractor`` enforces these
        requirements when it is instantiated.

    Plan: plan/phase-m-auth-uplift.md §"Server-side uplift" §2a / §3.
    Step 6a (mode=none), Step 7 (JWT/API-key hardening).
    """

    model_config = _MODEL_CONFIG

    mode: SecurityInboundMode | str | None = None
    issuer: str | None = None
    audience: str | None = None
    anonymous_principal: AnonymousPrincipalSpec | None = None

    # -----------------------------------------------------------------------
    # OAuth2/JWT fields (meaningful when mode == 'oauth2')
    # -----------------------------------------------------------------------

    jwks_url: str | None = Field(
        default=None,
        description="URL of the issuer's JWKS endpoint for key discovery.",
    )
    jwks_pin_sha256: str | None = Field(
        default=None,
        description=(
            "Expected SHA-256 of the JWKS document (hex string). "
            "When set, every fetch is checked against this pin."
        ),
    )
    allowed_algorithms: list[str] = Field(
        default_factory=lambda: ["RS256", "ES256"],
        description=(
            "Explicit allowlist of JWT signature algorithms. "
            "'none' is NEVER permitted even if mistakenly added here "
            "(INBOUND-ALG-NONE-FORBIDDEN). "
            "Default: ['RS256', 'ES256']."
        ),
    )
    clock_skew_seconds: int = Field(
        default=30,
        ge=0,
        description="Allowed clock skew in seconds for JWT exp/nbf checks.",
    )
    required_claims: list[str] = Field(
        default_factory=lambda: ["sub", "iss", "aud", "exp", "iat"],
        description="Claims that MUST be present in the decoded JWT.",
    )
    static_keys: list[StaticInboundKey] | None = Field(
        default=None,
        description=(
            "Static signing keys for issuers without JWKS. "
            "If both jwks_url and static_keys are set, jwks_url takes precedence "
            "and a warning is logged (INBOUND-JWT-STATIC-AND-JWKS-BOTH-SET)."
        ),
    )

    # -----------------------------------------------------------------------
    # API-key fields (meaningful when mode == 'api_key')
    # -----------------------------------------------------------------------

    api_key_registry: list[ApiKeyEntry] | None = Field(
        default=None,
        description=(
            "Registry of known API keys. Each entry maps a key_id to a secret_ref "
            "and a principal_channel_unique_id. Required (non-empty) when mode == 'api_key'."
        ),
    )
    api_key_header: str = Field(
        default="X-P3394-Api-Key",
        min_length=1,
        description="HTTP header name carrying the inbound API key.",
    )

    # -----------------------------------------------------------------------
    # mTLS fields — Step 8 (full runtime enforcement)
    # -----------------------------------------------------------------------

    accept_header_fallback: bool = Field(
        default=False,
        description=(
            "When True, accept the mTLS client-certificate subject DN from the "
            "configured ``mtls_subject_dn_header`` HTTP header.  MUST only be "
            "enabled when the TLS layer is terminated at a trusted upstream proxy. "
            "Default False (OQ-21 security concern). "
            "When True, ``trusted_proxy_cidr`` MUST be non-empty; manifest "
            "validation raises MTLS-HEADER-FALLBACK-NEEDS-CIDR otherwise."
        ),
    )
    trusted_proxy_cidr: list[str] = Field(
        default_factory=list,
        description=(
            "CIDR blocks of trusted proxy IPs for mTLS header fallback. "
            "Required (non-empty) when ``accept_header_fallback`` is True. "
            "Requests originating from outside these CIDRs are rejected with "
            "MTLS-HEADER-FROM-UNTRUSTED-PROXY even if the header is present."
        ),
    )
    mtls_subject_dn_header: str = Field(
        default="X-Client-Cert-Subject",
        min_length=1,
        description=(
            "HTTP header name carrying the mTLS client-certificate subject DN "
            "when ``accept_header_fallback`` is True. "
            "Default: ``X-Client-Cert-Subject``."
        ),
    )
    mtls_trust_store_path: str | None = Field(
        default=None,
        description=(
            "Path to the CA trust-store PEM file used to verify inbound mTLS "
            "client certificates at the TLS layer. When None, the ASGI server "
            "default trust store is used."
        ),
    )
    mtls_dn_normalization_pattern: str | None = Field(
        default=None,
        description=(
            "Optional regex substitution pattern to normalise the subject DN "
            "extracted from the ``mtls_subject_dn_header``. "
            "Format: ``<regex>/<replacement>`` (Python ``re.sub`` semantics). "
            "Applied before principal mapping. When None, the DN is passed "
            "through verbatim after whitespace trimming."
        ),
    )

    # -----------------------------------------------------------------------
    # Phase 13 — federated inbound trust
    # -----------------------------------------------------------------------

    federated: bool = Field(
        default=False,
        description=(
            "When True, this channel accepts inbound ``private_key_jwt`` assertions "
            "from peers registered with ``federated_trust`` material in the principal "
            "registry.  Without this flag, even a registered federated principal is "
            "rejected — the manifest is the public commitment that this channel "
            "admits federated callers.  Default False. "
            "Plan: plan/phase-13-asymmetric-keys.md §\"Manifest model additions\"."
        ),
    )

    @model_validator(mode="after")
    def _validate_mtls_header_fallback(self) -> ChannelSecurityInbound:
        """MTLS-HEADER-FALLBACK-NEEDS-CIDR: trusted_proxy_cidr required when fallback on.

        When ``accept_header_fallback`` is True, ``trusted_proxy_cidr`` MUST
        be a non-empty list. Header-fallback without a CIDR allowlist is
        meaningless and a security footgun.
        """
        if self.accept_header_fallback and not self.trusted_proxy_cidr:
            raise ValueError(
                "MTLS-HEADER-FALLBACK-NEEDS-CIDR: "
                "security.inbound.accept_header_fallback = true requires a non-empty "
                "security.inbound.trusted_proxy_cidr list. "
                "Specify at least one CIDR block (e.g. ['10.0.0.0/8']) that "
                "identifies the trusted upstream proxies. "
                "Header-fallback without a trusted-proxy CIDR is a security footgun."
            )
        return self

    @field_validator("allowed_algorithms", mode="after")
    @classmethod
    def _algorithms_no_none(cls, v: list[str]) -> list[str]:
        """INBOUND-ALG-NONE-FORBIDDEN: 'none' must never appear in the allowlist."""
        lowered = [a.lower() for a in v]
        if "none" in lowered:
            raise ValueError(
                "INBOUND-ALG-NONE-FORBIDDEN: 'none' MUST NOT appear in "
                "security.inbound.allowed_algorithms. "
                "The 'none' algorithm bypasses signature verification and is "
                "unconditionally rejected at runtime regardless of this setting. "
                "Remove 'none' from the list."
            )
        return v

    @model_validator(mode="after")
    def _validate_anonymous_principal(self) -> ChannelSecurityInbound:
        """Enforce anonymous_principal constraints for mode=none.

        - mode=none → anonymous_principal MUST be set.
        - mode!=none → anonymous_principal MUST NOT be set.
        """
        is_none_mode = (
            self.mode is not None
            and str(self.mode) == SecurityInboundMode.NONE
        )
        if is_none_mode and self.anonymous_principal is None:
            raise ValueError(
                "security.inbound.anonymous_principal is required when "
                "security.inbound.mode = 'none'. "
                "Set person, org, and role to identify the synthetic principal "
                "that all unauthenticated requests will resolve to."
            )
        if not is_none_mode and self.anonymous_principal is not None:
            raise ValueError(
                "security.inbound.anonymous_principal is forbidden when "
                f"security.inbound.mode = {self.mode!r}. "
                "Remove anonymous_principal or set mode = 'none'."
            )
        return self



class ChannelSecurityOutbound(BaseModel):
    """Outbound security mode for a channel tuple.

    Spec: specs/01-agent-manifest.md Optional Elements channels[N].security.outbound.

    Phase 13 additions (``private_key_jwt`` outbound):
    - ``mode = private_key_jwt`` declares that this channel signs outbound
      assertions with its own Ed25519 key.  The peer reads this field to know
      how to verify the agent's assertions.
    - ``jwks_publish`` — when True, the server publishes the channel's public
      keys at ``<base_url>/.well-known/jwks.json``.  Default False; runtime
      flips to True when an active signing key exists for the channel.
    - ``jwks_max_age_seconds`` — ``Cache-Control: max-age`` value for the JWKS
      endpoint.  Default 600 s.  Must be in [60, 86400].
    """

    model_config = _MODEL_CONFIG

    mode: SecurityOutboundMode | str | None = None

    # -----------------------------------------------------------------------
    # Phase 13 — private_key_jwt outbound fields
    # -----------------------------------------------------------------------

    jwks_publish: bool = Field(
        default=False,
        description=(
            "When True, the server publishes this channel's public signing keys "
            "at <base_url>/.well-known/jwks.json.  Runtime sets this True "
            "automatically when an active signing key exists for the channel; "
            "the manifest value is the operator's declaration of intent. "
            "Default False."
        ),
    )
    jwks_max_age_seconds: int = Field(
        default=600,
        ge=60,
        le=86400,
        description=(
            "Cache-Control: max-age value (seconds) for the /.well-known/jwks.json "
            "endpoint.  Default 600 (10 minutes).  Bounds: [60, 86400] (1 min – 1 day)."
        ),
    )


class ChannelSecurity(BaseModel):
    """Security binding for a channel tuple.

    Spec: specs/01-agent-manifest.md Optional Elements channels[N].security.
    """

    model_config = _MODEL_CONFIG

    inbound: ChannelSecurityInbound | None = None
    outbound: ChannelSecurityOutbound | None = None


# ---------------------------------------------------------------------------
# Channel tuple (Invariant 10: non-empty id/scope/principal_source)
# ---------------------------------------------------------------------------


_CHANNEL_ID_RE = re.compile(
    r"^[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]+$"
)
"""Regex for the channel ``id`` character-set.

Phase 13 stamps ``manifest.channels[*].id`` into JWT ``iss`` and ``sub``
claims so that peers can compare the string directly against their pinned
principal registry.  A stray whitespace or control character produces a
technically-valid-but-impossible-to-pin claim.

Allowed: RFC 3986 unreserved chars + sub-delims + ``:``, ``/``, ``?``, ``#``,
``[``, ``]``, ``@`` — the full URI-segment char-set minus percent-encoding.
Rejected: whitespace (0x09, 0x0A, 0x0D, 0x20), DEL, or any C0/C1 control.

Spec citation: plan/phase-13-asymmetric-keys.md §"Manifest model additions",
specs/annex-identity.md.
"""


class ChannelTuple(BaseModel):
    """A single (id, scope, channel, principal_source) channel tuple.

    Spec: specs/01-agent-manifest.md Required Elements channels[*].
    Invariant 10: id, scope, principal_source MUST be non-empty strings.

    Phase 13: ``id`` is additionally validated against ``_CHANNEL_ID_RE``.
    The ``id`` is stamped into JWT ``iss`` / ``sub`` claims; whitespace or
    control characters make the claim impossible to pin against a principal
    registry (CHANNEL-ID-INVALID-CHARSET).
    """

    model_config = _MODEL_CONFIG

    id: str = Field(min_length=1)
    scope: str = Field(min_length=1)
    channel: ChannelKind | str
    principal_source: str = Field(min_length=1)
    default: bool | None = None
    security: ChannelSecurity | None = None

    @field_validator("id", mode="after")
    @classmethod
    def _validate_id_charset(cls, v: str) -> str:
        """CHANNEL-ID-INVALID-CHARSET: reject whitespace and control characters.

        Phase 13 stamps ``channels[*].id`` into JWT ``iss`` / ``sub`` claims.
        A stray space, tab, or control char produces a valid-but-unpinnable
        claim.  The allowed set is the RFC 3986 URI-segment char-set (no
        percent-encoding): A–Z a–z 0–9 and ``._~:/?#[]@!$&'()*+,;=-``.

        Spec: plan/phase-13-asymmetric-keys.md §"Manifest model additions".
        """
        if not _CHANNEL_ID_RE.match(v):
            raise ValueError(
                f"CHANNEL-ID-INVALID-CHARSET: channels[*].id {v!r} contains "
                "characters outside the allowed URI-segment set "
                "(A-Z a-z 0-9 ._~:/?#[]@!$&'()*+,;=-).  "
                "Whitespace and control characters are forbidden because "
                "this string is stamped into JWT iss/sub claims and must "
                "be directly comparable against a pinned principal registry."
            )
        return v


# ---------------------------------------------------------------------------
# Channel adapter contract (Invariant 2: exact 8-set equality)
# ---------------------------------------------------------------------------


class ChannelAdapterContract(BaseModel):
    """Declaration of the channel adapter and its 8 responsibilities.

    Spec: specs/01-agent-manifest.md Required Elements channel_adapter.
    Invariant 2: responsibilities MUST be exactly the canonical 8-set
    (order-free equality). Missing or extra entries raise ValidationError.
    """

    model_config = _MODEL_CONFIG

    name: str
    responsibilities: list[AdapterResponsibility]

    @field_validator("responsibilities", mode="after")
    @classmethod
    def _validate_responsibilities(
        cls, v: list[AdapterResponsibility]
    ) -> list[AdapterResponsibility]:
        given = frozenset(v)
        if given != CANONICAL_RESPONSIBILITIES:
            missing = CANONICAL_RESPONSIBILITIES - given
            # Note: extra is impossible here because list elements are typed as
            # AdapterResponsibility — Pydantic rejects unknown strings before this
            # validator runs. We only need to report missing responsibilities.
            raise ValueError(
                "channel_adapter.responsibilities MUST be exactly the canonical "
                f"8-set. missing: {sorted(str(m) for m in missing)}"
            )
        return v


# ---------------------------------------------------------------------------
# Handle-message entry point
# ---------------------------------------------------------------------------


class HandleMessageInputForms(BaseModel):
    """Channel-specific input forms for handle_message.

    Spec: specs/01-agent-manifest.md Required Elements handle_message.input_forms.
    """

    model_config = _MODEL_CONFIG

    cli: list[str] | None = None
    http: list[str] | None = None
    mcp: list[str] | None = None


class HandleMessage(BaseModel):
    """Declaration of the handle_message canonical entry point.

    Spec: specs/01-agent-manifest.md Required Elements handle_message.
    """

    model_config = _MODEL_CONFIG

    input_forms: HandleMessageInputForms
    canonical_form: str
    description: str | None = None


# ---------------------------------------------------------------------------
# Relationship declarations
# ---------------------------------------------------------------------------


class DelegationPolicy(BaseModel):
    """Delegation constraints for a relationship.

    Spec: specs/01-agent-manifest.md Required Elements relationships[*].delegation_policy.
    """

    model_config = _MODEL_CONFIG

    max_chain_depth: int | None = Field(default=None, ge=0)
    propagation: DelegationPropagation | None = None


class RelationshipConstraints(BaseModel):
    """Per-relationship operational constraints.

    Spec: specs/01-agent-manifest.md Required Elements relationships[*].constraints.
    rate_limit is free-form (string like "1000/hour" or integer).
    """

    model_config = _MODEL_CONFIG

    rate_limit: str | int | None = None


class CapabilityAccessRules(BaseModel):
    """Explicit include/exclude capability access list.

    Spec: specs/01-agent-manifest.md Required Elements
    relationships[*].capability_access (object form).
    Invariant 8: at least one of include/exclude MUST be present.
    """

    model_config = _MODEL_CONFIG

    include: list[str] | None = None
    exclude: list[str] | None = None

    @model_validator(mode="after")
    def _at_least_one_present(self) -> CapabilityAccessRules:
        if self.include is None and self.exclude is None:
            raise ValueError(
                "CapabilityAccessRules MUST have at least one of 'include' or 'exclude'."
            )
        return self


class RelationshipDeclaration(BaseModel):
    """A named relationship with its capability access and speech-act rules.

    Spec: specs/01-agent-manifest.md Required Elements relationships[*].
    The ``name`` field is a free string; the five standard types are in
    umf.Relationship but agents MAY define additional types.
    """

    model_config = _MODEL_CONFIG

    name: str
    capability_access: Literal["all"] | CapabilityAccessRules
    allowed_speech_acts: Literal["unrestricted"] | list[SpeechAct]
    delegation_policy: DelegationPolicy | None = None
    constraints: RelationshipConstraints | None = None


# ---------------------------------------------------------------------------
# Semantic block spec (capability-level)
# ---------------------------------------------------------------------------


class SemanticBlockSpec(BaseModel):
    """Structural constraints the capability enforces on incoming messages.

    Spec: specs/01-agent-manifest.md Required Elements
    capability.declarations[*].semantic_block_spec.
    """

    model_config = _MODEL_CONFIG

    max_embedding_depth: int = Field(ge=1)
    allowed_formats: list[str] = Field(min_length=1)
    allow_executable_blocks: bool
    allowed_languages: list[str] | None = None
    allowed_dsls: list[str] | None = None
    max_semantic_blocks_per_message: int | None = Field(default=None, ge=1)


# ---------------------------------------------------------------------------
# Capability declarations and bindings
# ---------------------------------------------------------------------------


class CapabilityDeclaration(BaseModel):
    """A logical capability the agent exposes.

    Spec: specs/01-agent-manifest.md Required Elements
    capability.declarations[*].
    SchemaDefinition fields are disambiguated by _coerce_schema.
    """

    model_config = _MODEL_CONFIG

    name: str
    description: str
    input_schema: SchemaDefinition
    output_schema: SchemaDefinition
    semantic_block_spec: SemanticBlockSpec
    artifact_schema: SchemaDefinition | None = None

    @model_validator(mode="before")
    @classmethod
    def _coerce_schemas(cls, data: object) -> object:
        if not isinstance(data, dict):
            return data
        for field in ("input_schema", "output_schema", "artifact_schema"):
            if field in data and data[field] is not None:
                data[field] = _disambiguate_schema_definition(data[field])
        return data


class CapabilityMetadata(BaseModel):
    """Optional provenance/trust metadata for the capability block.

    Spec: specs/01-agent-manifest.md Optional Elements capability.metadata.
    """

    model_config = _MODEL_CONFIG

    author: str | None = None
    trust_level: TrustLevel | str | None = None


class CapabilityBinding(BaseModel):
    """Relationship × channel authorization entry with semantic block policy.

    Spec: specs/01-agent-manifest.md Required Elements capability.bindings[*].
    """

    model_config = _MODEL_CONFIG

    relationship: str
    channels: list[str] = Field(min_length=1)
    semantic_block_policy: SemanticBlockPolicyMode | str
    capabilities: list[str] | None = None


class CapabilityBlock(BaseModel):
    """The top-level capability object in the manifest.

    Spec: specs/01-agent-manifest.md Required Elements capability.
    Invariant 4: name MUST be "handle_message" (via Literal).
    """

    model_config = _MODEL_CONFIG

    name: Literal["handle_message"]
    declarations: list[CapabilityDeclaration]
    bindings: list[CapabilityBinding]
    metadata: CapabilityMetadata | None = None


# ---------------------------------------------------------------------------
# Security context policy (optional; required at Level 3)
# ---------------------------------------------------------------------------


class SecurityContextLevelDeclaration(BaseModel):
    """Declaration for a single security context level.

    Spec: specs/01-agent-manifest.md Optional Elements
    security_context_policy.levels[*].
    """

    model_config = _MODEL_CONFIG

    description: str
    credentials_required: str
    grants: str | None = None


class ElevationConstraints(BaseModel):
    """Anti-abuse constraints for security context elevation.

    Spec: specs/01-agent-manifest.md Optional Elements
    security_context_policy.elevation_constraints.
    """

    model_config = _MODEL_CONFIG

    max_elevation_per_session: int | None = Field(default=None, ge=0)
    elevation_timeout_ms: int | None = Field(default=None, ge=0)
    cooldown_after_failure_ms: int | None = Field(default=None, ge=0)
    non_escalation_invariant: bool | None = None


class SecurityContextPolicy(BaseModel):
    """Session-level security context policy.

    Spec: specs/01-agent-manifest.md Optional Elements security_context_policy.
    Required at Level 3 conformance (specs/06-conformance-levels.md R3.2).
    """

    model_config = _MODEL_CONFIG

    levels: dict[SecurityContextLevel, SecurityContextLevelDeclaration]
    elevation_constraints: ElevationConstraints | None = None


# ---------------------------------------------------------------------------
# Semantic block constraints (optional; required at Level 2)
# ---------------------------------------------------------------------------


class NamedSemanticBlockPolicy(BaseModel):
    """Named policy tier for semantic block constraints.

    Spec: specs/01-agent-manifest.md Optional Elements
    semantic_block_constraints.policies[*].
    Same shape as SemanticBlockSpec.
    """

    model_config = _MODEL_CONFIG

    max_embedding_depth: int = Field(ge=1)
    allowed_formats: list[str] = Field(min_length=1)
    allow_executable_blocks: bool
    allowed_languages: list[str] | None = None
    allowed_dsls: list[str] | None = None
    max_semantic_blocks_per_message: int | None = Field(default=None, ge=1)


class SemanticBlockConstraints(BaseModel):
    """Message-structure policies keyed by named policy tier.

    Spec: specs/01-agent-manifest.md Optional Elements semantic_block_constraints.
    Required at Level 2 conformance (specs/06-conformance-levels.md R2.5).
    """

    model_config = _MODEL_CONFIG

    policies: dict[SemanticBlockPolicyMode, NamedSemanticBlockPolicy]


# ---------------------------------------------------------------------------
# Extension profiles (optional; required at Level 3)
# ---------------------------------------------------------------------------


class HookPoint(BaseModel):
    """A single hook point within the core processing flow.

    Spec: specs/01-agent-manifest.md Optional Elements
    extension_profiles[*].hook_points[*].
    """

    model_config = _MODEL_CONFIG

    phase: str
    action: str


class ExtensionCompatibility(BaseModel):
    """Compatibility requirements for an extension profile.

    Spec: specs/01-agent-manifest.md Optional Elements
    extension_profiles[*].compatibility.
    """

    model_config = _MODEL_CONFIG

    min_p3394_version: str
    required_adapter_capabilities: list[str] | None = None


class ExtensionProfile(BaseModel):
    """A pluggable third-party extension.

    Spec: specs/01-agent-manifest.md Optional Elements extension_profiles[*].
    Required at Level 3 conformance (specs/06-conformance-levels.md R3.3).
    """

    model_config = _MODEL_CONFIG

    profile_id: str
    name: str
    version: str
    hook_points: list[HookPoint]
    compatibility: ExtensionCompatibility
    provider: str | None = None
    status: ExtensionProfileStatus | None = None
    schema_ref: str | None = None


# ---------------------------------------------------------------------------
# Session declaration (optional; required for session/persistent modes)
# ---------------------------------------------------------------------------


class SessionTagging(BaseModel):
    """Session correlation-id tagging declaration.

    Spec: specs/01-agent-manifest.md Optional Elements session.tagging.
    """

    model_config = _MODEL_CONFIG

    correlation_id: bool


class SessionCanonicalIdDerivation(BaseModel):
    """Algorithm and inputs for canonical session-id derivation.

    Spec: specs/01-agent-manifest.md Optional Elements
    session.canonical_id_derivation.
    """

    model_config = _MODEL_CONFIG

    algorithm: str | None = None
    inputs: list[str] | None = None


class SessionOwnership(BaseModel):
    """Session ownership role and bootstrap acceptance.

    Spec: specs/01-agent-manifest.md Optional Elements session.ownership.
    """

    model_config = _MODEL_CONFIG

    role: SessionOwnershipRole
    accepts_bootstrap: list[BootstrapMechanism | str] | None = None


class SessionNesting(BaseModel):
    """Nesting configuration for nested (parent/child) sessions.

    Spec: specs/01-agent-manifest.md Optional Elements session.nesting.
    Invariant: max_depth MUST be >= 1 when declared.
    """

    model_config = _MODEL_CONFIG

    supports_child_sessions: bool | None = None
    supports_being_parent: bool | None = None
    max_depth: int | None = Field(default=None, ge=1)
    default_budget_inheritance: BudgetInheritanceMode | None = None
    default_cascade_rules: dict[str, str] | None = None
    allow_cross_owner_children: bool | None = None


class SessionArchival(BaseModel):
    """Archival opt-in for session records.

    Phase 7 deliverable per plan/phase-07-session-nesting.md A23.
    When present, the ``enabled`` field gates the ARCHIVED lifecycle transition.
    Archival is optional — most agents will not need it. Making it manifest-
    explicit avoids accidental archival traffic.

    Spec: specs/04-session.md line 259 (archival); plan A23.
    Invariant: M-220 (runtime restatement of the boolean shape check).
    """

    model_config = _MODEL_CONFIG

    enabled: bool = False
    """When ``True``, CLOSED/FAILED/ABORTED → ARCHIVED transitions are
    permitted. When ``False`` (the default) the transition is rejected with
    LFC-007 even if the wire body requests it."""


class SessionDeclaration(BaseModel):
    """Session mode, ownership, tagging, and nesting configuration.

    Spec: specs/01-agent-manifest.md Optional Elements session.
    """

    model_config = _MODEL_CONFIG

    mode: SessionMode
    ownership: SessionOwnership | None = None
    tagging: SessionTagging | None = None
    canonical_id_derivation: SessionCanonicalIdDerivation | None = None
    nesting: SessionNesting | None = None
    archival: SessionArchival | None = None
    """Archival opt-in (Phase 7). When absent or when ``enabled is False``,
    the ARCHIVED lifecycle transition is gated by LFC-007. Phase 7 adds this
    field per plan A23."""


# ---------------------------------------------------------------------------
# Operational constraints
# ---------------------------------------------------------------------------


class AuthFailureRateLimitSpec(BaseModel):
    """Per-source-IP token-bucket config for the inbound auth-failure rate limiter.

    When present under ``constraints.rate_limit_unauthenticated``, these values
    override the safe defaults in
    ``p3394.adapters.openapi.auth_rate_limit.AuthFailureRateLimitSpec``.

    This config governs only the *auth failure* path — successful authentications
    never consume a token.  It is NOT per-client relationship rate limiting
    (that lives under ``relationships[*].constraints.rate_limit`` and is still
    unimplemented; see plan/phase-m-auth-uplift.md §6 Out of scope).

    Spec: specs/01-agent-manifest.md Optional Elements constraints.
    Plan: plan/phase-m-auth-uplift.md §6 Step 10 Deliverable C.
    """

    model_config = _MODEL_CONFIG

    burst_capacity: int = Field(
        default=50,
        ge=1,
        description=(
            "Maximum auth-failure bursts from a single IP before HTTP 429 is returned. "
            "Must be >= 1."
        ),
    )
    refill_period_seconds: float = Field(
        default=10.0,
        gt=0,
        description=(
            "Seconds over which the bucket fully refills from empty to burst_capacity. "
            "Must be > 0."
        ),
    )
    max_tracked_ips: int = Field(
        default=10_000,
        ge=100,
        description=(
            "Maximum number of distinct source IPs tracked before LRU eviction. "
            "Must be >= 100."
        ),
    )
    enabled: bool = Field(
        default=True,
        description=(
            "Kill-switch for the rate limiter.  Set to false in pathological CI "
            "environments.  When false, all requests are allowed regardless of "
            "failure count."
        ),
    )


class OperationalConstraints(BaseModel):
    """Operational constraints for the agent.

    Spec: specs/01-agent-manifest.md Optional Elements constraints.
    A9 exception: extensions is a free-form dict (any keys/values permitted).
    """

    model_config = ConfigDict(
        extra="forbid",
        populate_by_name=True,
        use_enum_values=False,
    )

    require_return_channel: bool | None = None
    enforce_channel_symmetry: bool | None = None
    rate_limit_unauthenticated: AuthFailureRateLimitSpec | None = None
    extensions: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Conformance block (Invariants 5, 6, 7)
# ---------------------------------------------------------------------------


class ConformanceThisAgent(BaseModel):
    """Deployment-specific conformance details.

    Spec: specs/01-agent-manifest.md Optional Elements conformance.this_agent.
    Also: specs/06-conformance-levels.md Optional Fields.
    """

    model_config = _MODEL_CONFIG

    level: int | None = Field(default=None, ge=1, le=3)
    validated_at: str | None = None
    validated_by: str | None = None
    evidence_url: str | None = None


class ConformanceBlock(BaseModel):
    """The agent's public conformance declaration.

    Spec: specs/01-agent-manifest.md Required Elements conformance.
    Also: specs/06-conformance-levels.md Conformance Declaration.
    Invariant 5: p3394_level in {1, 2, 3}.
    Invariant 6: normative_interface == "handle_message".
    Invariant 7: p3394_version matches \\d+\\.\\d+\\.\\d+.
    """

    model_config = _MODEL_CONFIG

    p3394_level: int = Field(ge=1, le=3)
    p3394_version: str
    normative_interface: Literal["handle_message"]
    this_agent: ConformanceThisAgent | None = None

    @field_validator("p3394_version", mode="after")
    @classmethod
    def _validate_semver(cls, v: str) -> str:
        if not _SEMVER_RE.match(v):
            raise ValueError(f"p3394_version must match \\d+\\.\\d+\\.\\d+ (semver); got: {v!r}")
        return v


# ---------------------------------------------------------------------------
# Root manifest model (Invariants 1, 3)
# ---------------------------------------------------------------------------


class AgentManifest(BaseModel):
    """Root model for the P3394 v0.9.0 agent manifest.

    Spec: specs/01-agent-manifest.md — covers all required and optional elements.
    Invariant 1: channels MUST be non-empty.
    Invariant 3: relationships MUST be non-empty.
    """

    model_config = _MODEL_CONFIG

    channels: list[ChannelTuple] = Field(min_length=1)
    service_principal: ServicePrincipalDeclaration
    channel_adapter: ChannelAdapterContract
    handle_message: HandleMessage
    relationships: list[RelationshipDeclaration] = Field(min_length=1)
    capability: CapabilityBlock
    conformance: ConformanceBlock
    security_context_policy: SecurityContextPolicy | None = None
    semantic_block_constraints: SemanticBlockConstraints | None = None
    extension_profiles: list[ExtensionProfile] | None = None
    session: SessionDeclaration | None = None
    constraints: OperationalConstraints | None = None


# ---------------------------------------------------------------------------
# Shared predicate helpers (§5.3 coordination — used by sub-agents 2.2 and 2.3)
# ---------------------------------------------------------------------------

#: Manifest section names that gate each conformance level.
#: Level 2 requires semantic_block_constraints.
#: Level 3 requires security_context_policy AND extension_profiles.
_LEVEL_REQUIRED_SECTIONS: dict[int, set[str]] = {
    1: set(),
    2: {"semantic_block_constraints"},
    3: {"semantic_block_constraints", "security_context_policy", "extension_profiles"},
}


def required_sections_for_level(level: int) -> set[str]:
    """Return the manifest section names that MUST be present at *level*.

    Encoding of spec/06-conformance-levels.md cumulative rules:
    - Level 1: no optional sections required.
    - Level 2: semantic_block_constraints.
    - Level 3: semantic_block_constraints + security_context_policy +
      extension_profiles.

    Level 1 MUST NOT declare higher-level sections — that inverse is an
    invariant for sub-agent 2.2 to check (M-405), not enforced here.

    Args:
        level: Conformance level (1, 2, or 3).

    Returns:
        Set of manifest field names that must be non-None at the given level.

    Raises:
        ValueError: If level is not in {1, 2, 3}.
    """
    if level not in _LEVEL_REQUIRED_SECTIONS:
        raise ValueError(f"level must be 1, 2, or 3; got {level!r}")
    return set(_LEVEL_REQUIRED_SECTIONS[level])


def missing_sections(manifest: AgentManifest, level: int) -> list[str]:
    """Return sorted list of section names required by *level* but absent.

    Pure data derivation; no side effects. Sub-agent 2.2 uses this to emit
    M-400 through M-404, and sub-agent 2.3 uses it in ``missing_for_level``.

    Args:
        manifest: A parsed AgentManifest instance.
        level: Conformance level to check against (1, 2, or 3).

    Returns:
        Sorted list of field names that are required by ``level`` but are
        ``None`` (absent) in ``manifest``. Empty list means all required
        sections are present.
    """
    required = required_sections_for_level(level)
    absent: list[str] = []
    for section in required:
        value = getattr(manifest, section, None)
        if value is None:
            absent.append(section)
    return sorted(absent)
