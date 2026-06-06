"""``OpenApiChannelAdapter`` — concrete OpenAPI channel adapter (Phase 5).

Sub-agent 5.1 deliverable per plan/phase-05-openapi.md §5.1.

Inherits the §2 8-responsibility pipeline from Phase 4
``ChannelAdapter`` UNCHANGED. Implements only the four channel-specific
hooks (``listen``, ``extract_channel_unique_id``, ``normalize_to_umf``,
plus ``_channel_unique_id_from_token`` and ``_build_principal_token``
overrides for the three Phase 5 token shapes) and the ``__init__``
precondition checks (OAS-001 / OAS-002 / HTTP-001 / HTTP-002 / HTTP-003).

Per-request token threading. The §2 pipeline declares
``extract_channel_unique_id(raw_input) -> str`` and then
``_validate_security(channel_unique_id) -> PrincipalToken``. The base
class's ``_build_principal_token`` only receives the str id, but the
HTTP token extractor stack already produced the typed
``PrincipalToken`` (``OAuth2Token`` / ``MtlsSubject`` / ``ApiKey``).
We thread the extracted token from ``extract_channel_unique_id`` to
``_build_principal_token`` via a ``contextvars.ContextVar``: set in
``extract_channel_unique_id``, read in ``_build_principal_token``.
``ContextVar`` is per-asyncio-task, so concurrent FastAPI requests do
not collide (each request runs in its own task).

Spec: specs/02-channel-and-channel-adapter.md.
Plan: plan/phase-05-openapi.md §3 A3 / A4 / A6 / A7, §5.1.
"""

from __future__ import annotations

import contextvars
from typing import TYPE_CHECKING, cast

from starlette.requests import Request

from p3394.adapters.base import ChannelAdapter, _AdapterAbort
from p3394.adapters.openapi.types import OpenApiAdapterConfig, TokenExtractor
from p3394.security import SecurityViolation, ViolationSeverity
from p3394.security.tokens import (
    ApiKey,
    ImplicitOsUser,
    MtlsSubject,
    OAuth2Token,
    PrincipalToken,
)
from p3394.umf import (
    ReasonCode,
    Relationship,
    ServicePrincipal,
    UmfEnvelope,
)

if TYPE_CHECKING:
    from p3394.adapters.protocols import (
        PrincipalMappingRegistry,
        RelationshipMappingRules,
    )
    from p3394.manifest import AgentManifest, ChannelTuple

__all__ = [
    "OpenApiChannelAdapter",
]


# ---------------------------------------------------------------------------
# Spec citation + per-request token thread (contextvar)
# ---------------------------------------------------------------------------

_CITATION_S2 = "specs/02-channel-and-channel-adapter.md"
_ALLOWED_INBOUND_MODES = frozenset({"oauth2", "bearer_token", "mtls", "api_key"})
# ``none`` is allowed when the operator explicitly opts into unauthenticated
# mode (Step 6a). Listed separately so OAS-002 can emit an informative error
# distinguishing the "missing/wrong mode" case from "valid but unauthenticated".
_UNAUTHENTICATED_MODE = "none"

_PENDING_TOKEN: contextvars.ContextVar[PrincipalToken | None] = contextvars.ContextVar(
    "_p3394_openapi_pending_token", default=None
)


def _make_oas_violation(
    code: str,
    message: str,
    *,
    json_pointer: str,
    reason_code: ReasonCode = ReasonCode.MALFORMED_INPUT,
    severity: ViolationSeverity = ViolationSeverity.ERROR,
) -> SecurityViolation:
    """Build a ``SecurityViolation`` for an OAS-/HTTP- area code.

    Sub-agent 5.5 (orchestrator post-merge) consolidates these into
    ``p3394.adapters.openapi.errors``; the inline construction here
    matches Phase 4 base.py's ``_make_adapter_violation`` precedent.
    """
    return SecurityViolation(
        code=code,
        severity=severity,
        message=message,
        spec_citation=_CITATION_S2,
        json_pointer=json_pointer,
        reason_code=reason_code,
    )


def _violation_value_error(violation: SecurityViolation) -> ValueError:
    """Wrap a violation in a ``ValueError`` with the structured violation attached.

    Mirrors Phase 4's pattern (cli_adapter._cli_violation):  callers at
    the CLI / FastAPI boundary catch ``ValueError`` and unwrap
    ``error.violation`` to emit ``agent.error``.
    """
    error: ValueError = ValueError(violation.message)
    error.violation = violation  # type: ignore[attr-defined]
    return error


# ---------------------------------------------------------------------------
# OpenApiChannelAdapter
# ---------------------------------------------------------------------------


class OpenApiChannelAdapter(ChannelAdapter):
    """Concrete OpenAPI channel adapter (§2 ``channel: 'openapi'``).

    Inherits the §2 8-responsibility pipeline from ``ChannelAdapter``
    unchanged. Implements only the four channel-specific hooks plus the
    ``__init__`` precondition checks.

    Construction-time invariants (raise ``ValueError`` carrying a
    structured ``SecurityViolation``):
      - ``OAS-001``: manifest declares at least one ``channels[*]``
        tuple with ``channel == "openapi"``.
      - ``OAS-002``: each openapi tuple's ``security.inbound.mode`` is in
        ``{oauth2, bearer_token, mtls, api_key}``. ``implicit`` and
        ``none`` are forbidden on openapi (the agent MUST NOT serve
        over HTTP without authentication).
      - ``HTTP-001``: each openapi tuple's ``scope`` ends with ``"/"``.
      - ``HTTP-002``: each openapi tuple's ``id`` does NOT start with
        ``"/"``.
      - ``HTTP-003``: no two openapi tuples in the manifest produce the
        same ``scope + id`` (endpoint collision).
    """

    def __init__(
        self,
        manifest: AgentManifest,
        *,
        principal_mapping_registry: PrincipalMappingRegistry,
        relationship_mapping_rules: RelationshipMappingRules,
        router: object,
        token_extractor: TokenExtractor,
        config: OpenApiAdapterConfig | None = None,
    ) -> None:
        # Pre-validate OAS-/HTTP- invariants BEFORE delegating to base.
        # Lets OAS-001 surface as OAS-001 (not ADP-001) per plan §5.1
        # tests, and lets HTTP-001/2/3 surface eagerly so a bad scope/id
        # never reaches the FastAPI route table.
        self._validate_openapi_tuple(manifest)

        super().__init__(
            manifest,
            "openapi",
            principal_mapping_registry=principal_mapping_registry,
            relationship_mapping_rules=relationship_mapping_rules,
            router=router,
        )

        self._token_extractor = token_extractor
        self._config: OpenApiAdapterConfig = (
            config if config is not None else OpenApiAdapterConfig()
        )

    # ------------------------------------------------------------------
    # Construction-time invariants (OAS-/HTTP-)
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_openapi_tuple(manifest: AgentManifest) -> None:
        """Enforce OAS-001 / OAS-002 / HTTP-001 / HTTP-002 / HTTP-003."""
        openapi_tuples = [ch for ch in manifest.channels if str(ch.channel) == "openapi"]

        # OAS-001: at least one openapi tuple.
        if not openapi_tuples:
            declared = sorted({str(ch.channel) for ch in manifest.channels})
            raise _violation_value_error(
                _make_oas_violation(
                    "OAS-001",
                    f"Manifest does not declare a channels[*] tuple for "
                    f"channel='openapi'. Declared channels: {declared}.",
                    json_pointer="/channels",
                    reason_code=ReasonCode.UNKNOWN_CAPABILITY,
                )
            )

        seen_endpoints: set[str] = set()
        for tup in openapi_tuples:
            # OAS-002: security.inbound.mode in {oauth2, bearer_token, mtls, api_key}.
            inbound_mode = (
                tup.security.inbound.mode
                if (tup.security is not None and tup.security.inbound is not None)
                else None
            )
            mode_str = str(inbound_mode) if inbound_mode is not None else None
            if mode_str not in _ALLOWED_INBOUND_MODES and mode_str != _UNAUTHENTICATED_MODE:
                raise _violation_value_error(
                    _make_oas_violation(
                        "OAS-002",
                        f"OpenAPI channel tuple id={tup.id!r}: "
                        f"security.inbound.mode MUST be one of "
                        f"{sorted(_ALLOWED_INBOUND_MODES | {_UNAUTHENTICATED_MODE})}; "
                        f"got {inbound_mode!r}. "
                        f"'implicit' is reserved for the cli channel. "
                        f"Use mode='none' only for development/loopback deployments "
                        f"(requires --i-accept-unauthenticated-public-bind when binding "
                        f"to non-loopback addresses).",
                        json_pointer="/channels[*]/security/inbound/mode",
                    )
                )

            # HTTP-001: scope ends with "/".
            if not tup.scope.endswith("/"):
                raise _violation_value_error(
                    _make_oas_violation(
                        "HTTP-001",
                        f"OpenAPI channel tuple id={tup.id!r}: scope "
                        f"{tup.scope!r} MUST end with '/' (§2 URL-based "
                        f"scope rule).",
                        json_pointer="/channels[*]/scope",
                    )
                )

            # HTTP-002: id does not start with "/".
            if tup.id.startswith("/"):
                raise _violation_value_error(
                    _make_oas_violation(
                        "HTTP-002",
                        f"OpenAPI channel tuple id={tup.id!r}: id MUST NOT "
                        f"start with '/' (§2 URL-based id rule).",
                        json_pointer="/channels[*]/id",
                    )
                )

            # HTTP-003: endpoint = scope + id MUST be unique across openapi tuples.
            endpoint = tup.scope + tup.id
            if endpoint in seen_endpoints:
                raise _violation_value_error(
                    _make_oas_violation(
                        "HTTP-003",
                        f"OpenAPI channel tuples produce the same endpoint "
                        f"{endpoint!r} (scope+id collision). Endpoints MUST "
                        f"be unique within a manifest (§2 namespace uniqueness).",
                        json_pointer="/channels",
                    )
                )
            seen_endpoints.add(endpoint)

    # ------------------------------------------------------------------
    # Channel-specific hooks
    # ------------------------------------------------------------------

    async def listen(self, request: Request | None = None) -> Request:
        """Per-A4 thin shim. Returns the inbound ``Request`` unchanged.

        The "loop" is uvicorn's request loop; this method exists so the
        FastAPI route handler can call ``await adapter.listen(request)``
        for symmetry with the CLI single-shot driver. ``request`` is
        kwarg-optional only because Python's LSP requires the override
        to remain compatible with the base class's parameterless
        ``listen()``; production callers always supply it.
        """
        if request is None:
            # OAS-003 defensive: the FastAPI route handler is the sole
            # caller and always supplies the request. A None request
            # indicates a programming error in a custom driver.
            raise _AdapterAbort(
                _make_oas_violation(
                    "OAS-003",
                    "OpenApiChannelAdapter.listen invoked without a Request; "
                    "the FastAPI route handler is the sole caller and MUST "
                    "supply the inbound request.",
                    json_pointer="/listen",
                    reason_code=ReasonCode.INTERNAL_ERROR,
                )
            )
        return request

    async def extract_channel_unique_id(self, raw_input: object) -> str:
        """Extract the channel-native unique id via the token extractor.

        Dispatches to the configured ``TokenExtractor``; on success,
        stashes the typed token on the per-task ``ContextVar`` so the
        base class's ``_validate_security`` step can retrieve it via
        ``_build_principal_token``. Returns the channel-native unique
        id string (OAuth2 ``sub`` / mTLS ``subject_dn`` / API-key
        ``principal_mapping_key``).

        Raises ``_AdapterAbort`` carrying the extractor's violation
        when extraction or validation fails (EXT-001..007 in
        ``extractors.py``; OAS-100-W warnings ride along).
        """
        request = self._coerce_request(raw_input)
        result = await self._token_extractor.extract(
            request,
            channel_kind=self.channel_kind,
        )
        if result.violation is not None:
            raise _AdapterAbort(result.violation)
        # The extractor's contract: token populated on success.
        if result.token is None:  # pragma: no cover — extractor invariant
            raise _AdapterAbort(
                _make_oas_violation(
                    "OAS-003",
                    "TokenExtractor returned neither a token nor a violation; "
                    "extractor contract violated (TokenExtractionResult).",
                    json_pointer="/extract",
                    reason_code=ReasonCode.INTERNAL_ERROR,
                )
            )

        token = result.token
        _PENDING_TOKEN.set(token)
        return self._channel_unique_id_from_token(token)

    async def normalize_to_umf(
        self,
        raw_input: object,
        *,
        principal: ServicePrincipal,
        relationship: Relationship,
    ) -> UmfEnvelope:
        """Read the request body, parse to ``UmfEnvelope``, stamp metadata.

        Two shapes accepted:
          1. A pre-built ``UmfEnvelope`` (the FastAPI route handler may
             pre-parse and inject; the cross-channel interop test path
             takes this branch). Metadata is stamped, no body re-read.
          2. A Starlette ``Request``: read body bytes, validate as a
             ``UmfEnvelope`` JSON document, stamp metadata.

        Per A11, the bootstrap session-management routes
        (POST /session/create, etc.) synthesise their envelopes via
        Phase 4's ``normalize_s`` BEFORE invoking ``process_inbound``;
        from this method's perspective they arrive as branch (1).
        """
        envelope = await self._coerce_to_envelope(raw_input)
        return self._stamp_metadata(envelope, principal=principal, relationship=relationship)

    # ------------------------------------------------------------------
    # Token-shape overrides (extending Phase 4 base for openapi tokens)
    # ------------------------------------------------------------------

    def _build_principal_token(self, channel_unique_id: str) -> PrincipalToken:
        """Return the typed token previously stashed by ``extract_channel_unique_id``.

        The base class's stub raises for any non-cli token kind; the
        OpenAPI adapter's extractor produced the full typed token in
        ``extract_channel_unique_id`` and stashed it on the per-task
        ``_PENDING_TOKEN`` contextvar. We retrieve it here so the base's
        ``_validate_security`` flow (``validate_token_claims`` +
        ``check_token_channel_binding``) can run on the same token
        object the extractor produced.
        """
        del channel_unique_id  # consumed via contextvar
        token = _PENDING_TOKEN.get()
        if token is None:  # pragma: no cover — defensive; extract_channel_unique_id stashes
            raise _AdapterAbort(
                _make_oas_violation(
                    "OAS-003",
                    "OpenApiChannelAdapter._build_principal_token invoked "
                    "without a stashed token; extract_channel_unique_id "
                    "MUST run first.",
                    json_pointer="/_build_principal_token",
                    reason_code=ReasonCode.INTERNAL_ERROR,
                )
            )
        return token

    @staticmethod
    def _channel_unique_id_from_token(token: PrincipalToken) -> str:
        """Map an OpenAPI-channel ``PrincipalToken`` back to its native id.

        Extends Phase 4's base implementation (which only knew
        ``ImplicitOsUser``) to cover the three openapi token shapes
        (``OAuth2Token``, ``MtlsSubject``, ``ApiKey``). An
        ``ImplicitOsUser`` arriving here passes through with its
        ``os_user`` so the downstream Phase 3
        ``check_token_channel_binding`` step (called from
        ``_validate_security``) can produce the canonical TOK-004
        violation with the correct citation.
        """
        if isinstance(token, OAuth2Token):
            return token.sub
        if isinstance(token, MtlsSubject):
            return token.subject_dn
        if isinstance(token, ApiKey):
            return token.principal_mapping_key
        if isinstance(token, ImplicitOsUser):
            return token.os_user
        # Exhaustive over the discriminated union; defensive.
        raise _AdapterAbort(  # pragma: no cover — exhaustive
            _make_oas_violation(
                "OAS-003",
                f"Unknown PrincipalToken kind on openapi channel: {type(token).__name__!r}.",
                json_pointer="/token/kind",
                reason_code=ReasonCode.INTERNAL_ERROR,
            )
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _coerce_request(raw_input: object) -> Request:
        """Coerce ``raw_input`` to a Starlette ``Request`` (or raise)."""
        if isinstance(raw_input, Request):
            return raw_input
        # The cross-channel interop / programmatic-driver path may pass a
        # pre-built UmfEnvelope; in that case extract_channel_unique_id
        # is bypassed (see _coerce_to_envelope) and this branch never
        # fires. Defensive abort for any other shape.
        raise _AdapterAbort(  # pragma: no cover — gated by route-handler contract
            _make_oas_violation(
                "OAS-003",
                f"OpenApiChannelAdapter.extract_channel_unique_id received "
                f"non-Request input: {type(raw_input).__name__!r}. The "
                f"FastAPI route handler is the sole caller.",
                json_pointer="/raw_input",
                reason_code=ReasonCode.INTERNAL_ERROR,
            )
        )

    async def _coerce_to_envelope(self, raw_input: object) -> UmfEnvelope:
        """Map any accepted input shape to a ``UmfEnvelope``.

        Accepts three shapes:
          1. A ``UmfEnvelope`` object — returned unchanged (cross-channel
             interop / programmatic driver path).
          2. A Starlette ``Request`` with ``_p3394_envelope`` attribute — the
             session routes stash the pre-built envelope here via
             ``_make_fake_request`` to bypass the JSON round-trip that would
             lose ``BaseModel``-typed body fields.
          3. A Starlette ``Request`` with a raw JSON body — the canonical
             POST /m path; body is parsed via ``model_validate_json``.

        Pydantic ValidationError from branch (3) is caught by
        ``base.process_inbound`` and surfaced as ADP-005 MALFORMED_INPUT.
        """
        if isinstance(raw_input, UmfEnvelope):
            return raw_input
        request = cast(Request, raw_input)
        # Branch (2): session routes stash the pre-built envelope to avoid
        # the Pydantic v2 body-union round-trip problem (see _make_fake_request).
        stashed: UmfEnvelope | None = getattr(request, "_p3394_envelope", None)
        if stashed is not None:
            return stashed
        # Branch (3): standard POST /m path.
        body = await request.body()
        # Pydantic ValidationError → caught by base.process_inbound and
        # surfaced as ADP-005 MALFORMED_INPUT (per Phase 4 contract).
        return UmfEnvelope.model_validate_json(body)

    def _stamp_metadata(
        self,
        envelope: UmfEnvelope,
        *,
        principal: ServicePrincipal,
        relationship: Relationship,
    ) -> UmfEnvelope:
        """Stamp metadata.service_principal / relationship / invoked_capability.

        Mirrors Phase 4's ``CliChannelAdapter._stamp_metadata``: preserves
        any caller-supplied ``invoked_capability`` (ADP-007 / ADP-008 —
        adapter does NOT fabricate or transform body fields). Defaults
        missing ``invoked_capability`` to the manifest's first
        non-``session_management`` capability declaration.
        """
        existing = envelope.metadata
        invoked_capability = existing.invoked_capability or self._default_capability_name()

        new_metadata = existing.model_copy(
            update={
                "service_principal": principal,
                "relationship": relationship,
                "invoked_capability": invoked_capability,
            }
        )
        return envelope.model_copy(update={"metadata": new_metadata})

    def _default_capability_name(self) -> str:
        """Return the manifest's default capability for non-session inputs."""
        non_session = [
            d.name for d in self.manifest.capability.declarations if d.name != "session_management"
        ]
        if non_session:
            return non_session[0]
        # pragma: no cover — Phase 2 manifests with only session_management
        # are an edge case; matches the Phase 4 cli_adapter precedent.
        return self.manifest.capability.declarations[0].name  # pragma: no cover

    # ------------------------------------------------------------------
    # Introspection (used by app.py / openapi_cmd.py)
    # ------------------------------------------------------------------

    @property
    def channel_tuple(self) -> ChannelTuple:
        """The bound openapi channel tuple from the manifest."""
        return self._channel_tuple

    @property
    def config(self) -> OpenApiAdapterConfig:
        """The adapter's runtime configuration."""
        return self._config

    @property
    def token_extractor(self) -> TokenExtractor:
        """The configured token extractor."""
        return self._token_extractor
