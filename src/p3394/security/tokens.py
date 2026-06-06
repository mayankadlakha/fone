"""Principal-scoped access token discriminated union and static validators.

# Spec: specs/05-security.md §5 "Principal-Scoped Access Token"
# Plan: plan/phase-03-security.md §5.5

Design decisions (from plan/phase-03-security.md §3):
  A1: Pydantic v2 is the single source of truth for every runtime decision.
  A4: extra="forbid" everywhere.
  A11: Principal-scoped token is a typed discriminated union over four concrete
       shapes plus a ClientCredentialsRejected sentinel.
  A13: Invariant codes are area-prefixed: TOK-001..006, TOK-200-W.
  A16: No runtime dep on Phase 4+ modules; imports only p3394.umf, p3394.manifest,
       stdlib, pydantic.

Invariants implemented here:
  TOK-001  Machine-to-machine client-credentials OAuth2 (no sub) MUST be rejected.
  TOK-002  OAuth2Token.sub MUST be a non-empty string.
  TOK-003  MtlsSubject.subject_dn MUST be a non-empty string.
  TOK-004  ImplicitOsUser is legal only on channel_kind == "cli".
  TOK-005  ApiKey.principal_mapping_key MUST be non-empty.
  TOK-006  ServicePrincipal tuple equality (same_party) – predicate lives in
           principal.py; referenced here for documentation only.
  TOK-200-W  OAuth2Token.act absent when effective caller differs from sub.
             Phase 3 exposes the predicate only; Phase 5 adapter invokes it.

Phase 3 does NOT parse real JWT signatures, verify X.509 chains, or contact
any issuer. These are typed shapes that the Phase 4 / Phase 5 adapter
populates after parsing.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from p3394.security.errors import SecurityViolation, ViolationSeverity
from p3394.umf import ReasonCode

# ---------------------------------------------------------------------------
# Token shapes (discriminated by "kind")
# ---------------------------------------------------------------------------


class OAuth2Token(BaseModel):
    """Decoded OAuth2 access-token claims.

    Phase 3 models the STRUCTURED outcome after decoding; Phase 5 wires the
    actual JWT parser. All fields correspond directly to RFC 8693 / RFC 9068
    standard JWT claim names, with the addition of P3394-specific
    ``org``, ``role``, and ``resource_claims`` fields.

    Spec: specs/05-security.md §5 Principal-Scoped Access Token / Exemplar.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["oauth2"] = "oauth2"
    sub: str
    iss: str
    aud: str
    org: str | None = None
    role: str | None = None
    act: dict[str, str] | None = None  # actor claim (user-proxy, section 5)
    scope: str | None = None
    resource_claims: dict[str, str] = Field(default_factory=dict)
    exp: int | None = None

    @field_validator("sub", mode="after")
    @classmethod
    def _sub_non_empty(cls, v: str) -> str:
        """TOK-002: sub MUST be a non-empty string."""
        if not v:
            raise ValueError(
                "OAuth2Token.sub MUST be a non-empty string (TOK-002). "
                "An empty sub indicates a machine-to-machine client_credentials "
                "flow that cannot be resolved to a single service principal."
            )
        return v


class MtlsSubject(BaseModel):
    """Parsed mTLS client-certificate subject.

    The Phase 4 / Phase 5 adapter populates this from the TLS layer before
    invoking Phase 3 validators. Phase 3 does NOT parse X.509 certificates.

    Spec: specs/05-security.md §5 Principal-Scoped Access Token
          ('deployments using mTLS SHOULD derive the principal from the
           certificate subject').
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["mtls"] = "mtls"
    subject_dn: str  # e.g. "CN=alice@example.com,O=acme-corp"
    san_uris: tuple[str, ...] = ()

    @field_validator("subject_dn", mode="after")
    @classmethod
    def _subject_dn_non_empty(cls, v: str) -> str:
        """TOK-003: subject_dn MUST be a non-empty string."""
        if not v:
            raise ValueError(
                "MtlsSubject.subject_dn MUST be a non-empty string (TOK-003). "
                "A certificate without a subject DN cannot identify a principal."
            )
        return v


class ApiKey(BaseModel):
    """An API-key credential with its principal-mapping registry key.

    ``key_id`` identifies which key was presented (e.g. the public portion of
    the key or a stable hash). ``principal_mapping_key`` is the key used to
    look up the service principal in the deployment's private registry; it MUST
    NOT be blank.

    Spec: specs/05-security.md §5 Exemplar Instance (openAPI channel
          security.inbound.mode == api_key).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["api_key"] = "api_key"
    key_id: str
    principal_mapping_key: str

    @field_validator("principal_mapping_key", mode="after")
    @classmethod
    def _mapping_key_non_empty(cls, v: str) -> str:
        """TOK-005: principal_mapping_key MUST be non-empty."""
        if not v:
            raise ValueError(
                "ApiKey.principal_mapping_key MUST be a non-empty string (TOK-005). "
                "An empty mapping key cannot be used to look up a service principal."
            )
        return v


class ImplicitOsUser(BaseModel):
    """Implicit OS-user identity for local CLI channels.

    Legal ONLY on channel_kind == "cli"; all other channels MUST reject this
    token variant. The check is NOT performed at the Pydantic layer (the model
    does not know the channel) — ``check_token_channel_binding`` performs it.

    Spec: specs/05-security.md §5 Exemplar Instance channels.cli.security.inbound
          (mode == "implicit", principal_source == "system_user").
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["implicit_os_user"] = "implicit_os_user"
    os_user: str
    # Only legal on channel_kind == "cli"; TOK-004 enforces the binding.


# ---------------------------------------------------------------------------
# Discriminated union
# ---------------------------------------------------------------------------

PrincipalToken = Annotated[
    OAuth2Token | MtlsSubject | ApiKey | ImplicitOsUser,
    Field(discriminator="kind"),
]
"""Typed discriminated union of all supported principal-scoped token shapes.

Usage::

    token = TypeAdapter(PrincipalToken).validate_python({"kind": "oauth2", ...})

Phase 4 / Phase 5 adapters populate one of the four shapes; Phase 3 validators
operate on the result.
"""

# ---------------------------------------------------------------------------
# Rejection sentinel
# ---------------------------------------------------------------------------


class ClientCredentialsRejected(BaseModel):
    """Sentinel emitted when a token cannot resolve to a single service principal.

    A first-class outcome shape — not an exception. Emitted by
    ``detect_client_credentials`` when:
    - OAuth2 ``sub`` is missing or empty (pure machine-to-machine
      client_credentials flow — no end-user identity).
    - (Phase 5 extension) ``sub`` matches a declared service-account pattern.

    Spec: specs/05-security.md §5 'pure machine-to-machine client-credentials
    flow that loses the user identity … defeats isolation.'
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    reason: str
    violation: SecurityViolation  # always carries TOK-001 code in Phase 3


class ExtractPrincipalResult(BaseModel):
    """Outcome of PrincipalExtractor.extract().

    Exactly one of (principal, rejected) is populated on success-or-rejection.
    ``violation`` is populated when the token is malformed (TOK-002/003/004/005)
    — these indicate shape problems, not a semantic client_credentials rejection.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    principal: ServicePrincipal | None = None
    rejected: ClientCredentialsRejected | None = None
    violation: SecurityViolation | None = None


# ---------------------------------------------------------------------------
# Protocol
# ---------------------------------------------------------------------------

from typing import Protocol, runtime_checkable  # noqa: E402  (after type annotations above)

from p3394.umf import ServicePrincipal  # noqa: E402


@runtime_checkable
class PrincipalExtractor(Protocol):
    """Pluggable mapping from a PrincipalToken to a ServicePrincipal.

    Phase 3 ships the Protocol; Phase 4 (CLI adapter) and Phase 5 (OpenAPI
    adapter) ship concrete implementations.

    The Protocol is intentionally synchronous because token extraction from an
    already-parsed token payload is a pure in-memory computation. I/O (HTTP
    introspection, registry lookup) belongs to the Phase 4 / Phase 5 adapter
    layer, which composes PrincipalExtractor with ResourceBindingResolver.
    """

    def extract(
        self,
        token: PrincipalToken,
        *,
        principal_source: str,
    ) -> ExtractPrincipalResult:
        """Extract a ServicePrincipal from a validated token.

        Args:
            token: A validated PrincipalToken shape.
            principal_source: The channel's declared principal_source field
                (e.g. "oauth2_sub_claim", "os_user"), used by the concrete
                implementation to decide which claim to treat as the principal
                identifier.

        Returns:
            ExtractPrincipalResult with exactly one of (principal, rejected)
            populated, or violation populated for malformed inputs.
        """
        ...


# ---------------------------------------------------------------------------
# Static validators (pure; the Phase 3 deliverable)
# ---------------------------------------------------------------------------

# Internal helper for building TOK-xxx violations.
_SPEC_CITATION = "specs/05-security.md §5 Principal-Scoped Access Token"


def _make_violation(
    code: str,
    message: str,
    json_pointer: str,
    reason_code: ReasonCode | str = ReasonCode.AUTHENTICATION_FAILED,
) -> SecurityViolation:
    """Construct a SecurityViolation for a token-layer invariant."""
    return SecurityViolation(
        code=code,
        severity=ViolationSeverity.ERROR,
        message=message,
        spec_citation=_SPEC_CITATION,
        json_pointer=json_pointer,
        reason_code=reason_code,
    )


def validate_token_claims(token: PrincipalToken) -> SecurityViolation | None:
    """Apply shape-level claim checks that do not require a registry lookup.

    Checks TOK-002 (OAuth2 sub non-empty), TOK-003 (mTLS subject_dn non-empty),
    and TOK-005 (ApiKey principal_mapping_key non-empty). These are defence-in-
    depth checks; the Pydantic field_validators on each model enforce the same
    constraints at parse time. Both layers are exercised per §8 exit criterion
    ("test both layers").

    TOK-001 is handled by detect_client_credentials.
    TOK-004 is handled by check_token_channel_binding.

    Args:
        token: A PrincipalToken that has already passed Pydantic validation.

    Returns:
        SecurityViolation if a claim-level invariant is violated, None otherwise.
    """
    # Each branch is defence-in-depth; the Pydantic field_validator on each model
    # pre-empts these checks at parse time (A17 — defensive branches cite upstream).
    if isinstance(token, OAuth2Token):
        # TOK-002: sub MUST be non-empty (pre-empted by OAuth2Token.sub validator).
        if not token.sub:  # pragma: no cover — preempted by Pydantic field_validator
            return _make_violation(
                "TOK-002",
                "OAuth2Token.sub MUST be a non-empty string; empty sub indicates "
                "a machine-to-machine client_credentials flow with no end-user identity.",
                "/sub",
            )

    elif isinstance(token, MtlsSubject) and not token.subject_dn:
        # TOK-003: subject_dn MUST be non-empty (pre-empted by MtlsSubject validator).
        # pragma: no cover — preempted by Pydantic field_validator
        return _make_violation(  # pragma: no cover
            "TOK-003",
            "MtlsSubject.subject_dn MUST be a non-empty string; a certificate "
            "without a DN cannot identify a service principal.",
            "/subject_dn",
        )

    elif isinstance(token, ApiKey) and not token.principal_mapping_key:
        # TOK-005: principal_mapping_key MUST be non-empty (pre-empted by ApiKey validator).
        # pragma: no cover — preempted by Pydantic field_validator
        return _make_violation(  # pragma: no cover
            "TOK-005",
            "ApiKey.principal_mapping_key MUST be a non-empty string; an empty "
            "mapping key cannot be used to look up a service principal.",
            "/principal_mapping_key",
        )

    # ImplicitOsUser: no claim-level checks here; TOK-004 is a channel binding.
    return None


def detect_client_credentials(token: OAuth2Token) -> ClientCredentialsRejected | None:
    """Return a rejection sentinel when the token cannot identify a unique principal.

    Phase 3 implements only the 'missing / empty sub' detection heuristic.
    Real-world deployments may see service-account patterns (GCP, Entra), but
    those are issuer-specific and belong to Phase 5. See plan §11 OQ-9.

    The TOK-001 variant (missing sub) overlaps with TOK-002 (empty sub) for
    tokens that arrive through a pre-parsing path. In Phase 3 the distinction
    is: TOK-002 fires when the Pydantic model is instantiated with an empty
    string (shape error); TOK-001 fires when the runtime detector is asked to
    judge whether a structurally valid token (sub is present) is a
    client_credentials flow. However, since OAuth2Token.sub is validated non-
    empty at parse time, the practical Phase 3 path for TOK-001 is tokens that
    bypass the model (raw dict from test fixtures). The sentinel carries TOK-001
    in both cases so the caller gets a single code to report.

    Args:
        token: An OAuth2Token that has passed Pydantic validation.

    Returns:
        ClientCredentialsRejected sentinel if the token is a machine-to-machine
        client_credentials flow, None if the token carries a valid sub.
    """
    if not token.sub:
        violation = _make_violation(
            "TOK-001",
            "OAuth2 token has no 'sub' claim (empty or absent); this indicates a "
            "pure machine-to-machine client_credentials flow that cannot resolve "
            "to a single service principal. Use a user-bound flow "
            "(authorization_code, token_exchange) for shared-agent deployments.",
            "/sub",
        )
        return ClientCredentialsRejected(
            reason=(
                "Token carries no 'sub' claim. Machine-to-machine client_credentials "
                "tokens cannot be resolved to a single service principal and are "
                "rejected to preserve per-principal resource isolation."
            ),
            violation=violation,
        )
    # Phase 3 conservative heuristic: only the empty-sub case is detectable
    # without issuer-specific knowledge. OQ-9 flags the broader problem for
    # Phase 5 to extend.
    return None


def check_token_channel_binding(
    token: PrincipalToken,
    channel_kind: str,
) -> SecurityViolation | None:
    """Enforce TOK-004: ImplicitOsUser is legal only on channel_kind == "cli".

    All other token kinds are permitted on any channel kind (further channel-
    specific restrictions are enforced by the Phase 4 adapter).

    Args:
        token: A validated PrincipalToken.
        channel_kind: The channel transport identifier (e.g. "cli", "openapi").

    Returns:
        SecurityViolation with code TOK-004 when ImplicitOsUser is presented on
        a non-cli channel; None otherwise.
    """
    if isinstance(token, ImplicitOsUser) and channel_kind != "cli":
        return _make_violation(
            "TOK-004",
            f"ImplicitOsUser is only legal on channel_kind='cli'; got "
            f"channel_kind={channel_kind!r}. The implicit OS-trust model is "
            "specific to local CLI execution; remote channels MUST use an "
            "explicit credential (oauth2, mtls, api_key).",
            "/kind",
        )
    return None


# ---------------------------------------------------------------------------
# TOK-200-W predicate (Phase 3 exposes; Phase 5 adapter invokes)
# ---------------------------------------------------------------------------


def has_actor_claim_mismatch(token: OAuth2Token, effective_caller_sub: str) -> bool:
    """Return True when the effective caller differs from sub but act is absent.

    This is the predicate for TOK-200-W. Phase 3 exposes it; Phase 5's adapter
    invokes it after resolving the effective caller identity. Spec: section 5
    'Record the act claim in delegation_context so the audit trail shows the
    proxy.'

    Returns:
        True when a WARNING should be emitted (act missing despite caller ≠ sub).
    """
    if effective_caller_sub == token.sub:
        return False
    return token.act is None


__all__ = [
    "OAuth2Token",
    "MtlsSubject",
    "ApiKey",
    "ImplicitOsUser",
    "PrincipalToken",
    "ClientCredentialsRejected",
    "ExtractPrincipalResult",
    "PrincipalExtractor",
    "validate_token_claims",
    "detect_client_credentials",
    "check_token_channel_binding",
    "has_actor_claim_mismatch",
]
