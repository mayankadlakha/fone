"""ConformanceTarget Protocol + the two implementations shipping at the 1.0-stable milestone.

# Spec: specs/06-conformance-levels.md
# Plan: plan/phase-09-conformance-harness.md §3 (A4, A7, A19, A25)
# Versioning: see ADR-0005 — "1.0-stable" denotes the milestone, not the package version.

The Protocol is the boundary between "what a target can do" and "what we
want to verify".  Two implementations ship in the 1.0-stable milestone:

  ``LocalManifestTarget``
      Given a manifest YAML/JSON path on disk, runs the agent in-process
      via FastAPI's TestClient by default (A19); ``--subprocess`` opt-in
      mirrors how a real deployment runs (used by 9.2 for cross-process
      assertions).  ``discover_manifest`` and ``list_channels`` are real
      from pre-land; the dynamic methods (``send_envelope``,
      ``session_create``, ``session_close``) are filled by the appropriate
      sub-agents.

  ``RemoteHttpTarget``
      Given a URL + auth material, discovers the agent's manifest via
      Phase 5's ``/manifest`` endpoint (A25), then drives probes through
      Phase 5's ``OpenApiOutboundClient``.  Filled out by 9.2 (discovery
      + send) and 9.4 (session helpers).

Pre-land contract: every method has a typed signature that compiles
under ``mypy --strict``; unimplemented bodies raise
``NotImplementedError("filled by 9.X: <reason>")`` cited to the right
sub-agent.

9.2 fills in:
  - ``LocalManifestTarget.send_envelope``: in-process httpx.AsyncClient
    over ASGITransport bound to a FastAPI app built from the manifest.
    Subprocess mode is kept as NotImplementedError (escalated: the
    in-process path satisfies R1.2/R2.2/R2.3/R2.5; subprocess_mode is
    opt-in per A19 and wiring the full ``fone serve`` subprocess
    requires Phase 9 CLI verb work not yet landed).
  - ``RemoteHttpTarget.discover_manifest``: GET ``/.well-known/p3394-manifest``
    via httpx; parse via Phase 2 loader.
  - ``RemoteHttpTarget.list_channels``: derived from ``discover_manifest()``.
  - ``RemoteHttpTarget.send_envelope``: dispatch via ``OpenApiOutboundClient``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import httpx

from p3394.adapters.cli_adapter import (
    FirstMatchRelationshipMappingRules,
    InMemoryPrincipalMappingRegistry,
)
from p3394.adapters.openapi.app import build_openapi_app
from p3394.adapters.openapi.outbound import (
    ApiKeyAuthenticator,
    NullAuthenticator,
    OAuth2BearerAuthenticator,
    OpenApiOutboundClient,
)
from p3394.adapters.openapi.types import (
    OpenApiAdapterConfig,
    TokenExtractionResult,
)
from p3394.adapters.router import HandleMessageRouter
from p3394.manifest.loader import load_manifest
from p3394.manifest.models import AgentManifest, ChannelTuple
from p3394.security.principal import PrincipalBoundResourceSet
from p3394.security.tokens import ExtractPrincipalResult, OAuth2Token
from p3394.session.bootstrap import RealSessionBootstrap
from p3394.session.budget import BudgetInheritanceResolverImpl
from p3394.session.canonical_id import derive_canonical_session_id, resolve_server_secret
from p3394.session.cascade import LifecycleCascadeOrchestrator
from p3394.session.dispatcher import RealSessionManagementHandler
from p3394.session.in_memory_store import InMemorySessionStore
from p3394.session.lifecycle import LifecycleStateMachine
from p3394.session.passed_variables import PassedVariablesMaterializer
from p3394.umf.envelope import UmfEnvelope
from p3394.umf.metadata import Relationship, ServicePrincipal

__all__ = [
    "ConformanceTarget",
    "LocalManifestTarget",
    "RemoteHttpTarget",
]


# ---------------------------------------------------------------------------
# Protocol surface (A7).
# ---------------------------------------------------------------------------


@runtime_checkable
class ConformanceTarget(Protocol):
    """Abstract target the harness probes.

    The Protocol is intentionally narrow: nothing target-specific (process
    handles, HTTP clients, FastAPI apps) leaks past this boundary into the
    area checkers.  Per A27 the runner's framework tests do NOT mock this
    Protocol — they use a real ``LocalManifestTarget``.
    """

    async def discover_manifest(self) -> AgentManifest:
        """Load and return the target's manifest.

        Local targets read from disk; remote targets fetch the Phase 5
        ``/manifest`` discovery endpoint (A25).
        """
        ...

    async def list_channels(self) -> list[ChannelTuple]:
        """Return every declared ``identity[*]`` channel tuple."""
        ...

    async def send_envelope(self, envelope: UmfEnvelope) -> UmfEnvelope:
        """Drive an envelope through the target and return the response.

        For local in-process targets this round-trips through the FastAPI
        TestClient bound to the manifest's adapters; for remote targets
        this dispatches via Phase 5's ``OpenApiOutboundClient``.  The
        response envelope's metadata.principal / correlation_id /
        delegation_context are the harness's primary observation surface.
        """
        ...

    async def session_create(self, envelope: UmfEnvelope) -> UmfEnvelope:
        """Drive a ``session.create`` envelope through the target.

        Convenience helper; equivalent to ``send_envelope`` with a
        ``session.create``-bodied envelope.  Filled by 9.4 when the
        session checker is wired.
        """
        ...

    async def session_close(self, session_id: str) -> UmfEnvelope:
        """Drive a ``session.close`` envelope through the target.

        Filled by 9.4.  Independent of the session backend (in-memory or
        SQLite per ST-024) — the harness only observes the wire envelopes.
        """
        ...

    async def close(self) -> None:
        """Tear down any process or connection state held by the target."""
        ...


# ---------------------------------------------------------------------------
# Internal helpers for LocalManifestTarget (in-process app construction).
# ---------------------------------------------------------------------------


class _EchoHandleMessage:
    """Echo capability runtime for in-process conformance probes.

    Returns the inbound envelope unchanged.  The harness only needs to
    verify that ``handle_message`` is reachable and that the adapter's
    pipeline (principal resolution, semantic-block validation) fires
    correctly — the response payload is the inbound envelope.
    """

    def __init__(self) -> None:
        self.invocation_count: int = 0
        self.last_envelope: UmfEnvelope | None = None

    async def handle(self, envelope: UmfEnvelope, *, manifest: AgentManifest) -> UmfEnvelope:
        del manifest
        self.invocation_count += 1
        self.last_envelope = envelope
        return envelope


class _NullResourceResolver:
    """No-op ``ResourceBindingResolver`` for in-process conformance probes."""

    async def resolve(
        self,
        principal: ServicePrincipal,
        *,
        required_resource_kinds: tuple[str, ...],
    ) -> PrincipalBoundResourceSet:
        del required_resource_kinds
        return PrincipalBoundResourceSet(principal=principal, bindings=())

    async def check_live_authorization(
        self,
        principal: object,
        binding: object,
    ) -> bool:
        del principal, binding
        return True


class _NullPrincipalExtractor:
    """No-op ``PrincipalExtractor`` for in-process conformance probes."""

    def extract(self, token: object, *, principal_source: str) -> ExtractPrincipalResult:
        del token, principal_source
        return ExtractPrincipalResult(principal=None)


class _NullOutboundDispatcher:
    """No-op outbound dispatcher for cascade orchestrator in conformance probes."""

    async def dispatch(self, envelope: UmfEnvelope) -> UmfEnvelope | None:
        del envelope
        return None


# Canonical probe principal used by the in-process harness.
# The principal is injected into the StubTokenExtractor so the OpenAPI
# token extractor always resolves to this known identity.
_PROBE_PRINCIPAL_ID = "p3394-conformance-probe@harness.internal"
_PROBE_PRINCIPAL = ServicePrincipal(
    person=_PROBE_PRINCIPAL_ID,
    org="p3394-harness",
    role="owner",
)


class _ProbeTokenExtractor:
    """Token extractor that always returns a fixed OAuth2Token.

    Used by ``LocalManifestTarget`` for the in-process OpenAPI channel probe:
    the probe sends ``Authorization: Bearer <any>``; this extractor bypasses
    real JWT verification and returns a pre-built token whose ``sub`` claim
    maps to ``_PROBE_PRINCIPAL`` in the principal registry.
    """

    async def extract(
        self,
        request: object,
        *,
        channel_kind: str,  # noqa: ARG002 — Protocol signature
    ) -> TokenExtractionResult:
        del request
        token = OAuth2Token(
            sub=_PROBE_PRINCIPAL_ID,
            iss="https://harness.internal",
            aud="https://probe.harness.internal",
        )
        return TokenExtractionResult(token=token, violation=None)


def _build_session_handler() -> RealSessionManagementHandler:
    """Build a fully-wired ``RealSessionManagementHandler`` for in-process probes."""
    # persistent=False: in-process harness always uses in-memory store;
    # ephemeral secret is acceptable here (ids do not need to survive restart).
    secret, _ = resolve_server_secret(persistent=False)
    store = InMemorySessionStore()
    lifecycle = LifecycleStateMachine()

    def _factory(p_id: str, ch_sig: str, nonce: str) -> str:
        return derive_canonical_session_id(
            server_secret=secret,
            principal_id=p_id,
            channel_signature=ch_sig,
            nonce=nonce,
        )

    budget_resolver = BudgetInheritanceResolverImpl()
    passed_variables_materializer = PassedVariablesMaterializer()
    cascade_orchestrator = LifecycleCascadeOrchestrator(
        store=store,
        outbound_dispatcher=_NullOutboundDispatcher(),
    )
    bootstrap = RealSessionBootstrap(
        store=store,
        canonical_id_factory=_factory,
        lifecycle_machine=lifecycle,
        resource_resolver=_NullResourceResolver(),
        passed_variables_materializer=passed_variables_materializer,
        budget_resolver=budget_resolver,
    )
    return RealSessionManagementHandler(
        store=store,
        bootstrap=bootstrap,
        lifecycle_machine=lifecycle,
        principal_extractor=_NullPrincipalExtractor(),
        cascade_orchestrator=cascade_orchestrator,
        budget_resolver=budget_resolver,
    )


# ---------------------------------------------------------------------------
# LocalManifestTarget — in-process by default (A19), subprocess opt-in.
# ---------------------------------------------------------------------------


class LocalManifestTarget:
    """Run the agent locally given a manifest path on disk.

    By default, hosts the agent in-process via FastAPI's httpx ASGI transport
    (A19); this avoids the ST-018 nested-asyncio class of bugs.  Pass
    ``subprocess_mode=True`` to spawn ``fone serve`` instead
    (currently raises ``NotImplementedError`` — see 9.2 escalation note
    in the module docstring).

    The in-process probe flow for ``send_envelope``:

      1. Build a ``FastAPI`` app from the manifest via ``build_openapi_app``
         with stub principal registry and echo handle_message.
      2. Wrap in ``httpx.AsyncClient(transport=httpx.ASGITransport(app))``.
      3. POST the envelope JSON to ``/m`` with a probe bearer token and
         ``Content-Type: application/json``.
      4. Parse the response JSON back into a ``UmfEnvelope``.

    The ``_echo_handler`` attribute is exposed so tests can inspect
    ``invocation_count`` and ``last_envelope`` after a probe.
    """

    def __init__(
        self,
        manifest_path: Path,
        *,
        subprocess_mode: bool = False,
    ) -> None:
        self._manifest_path = manifest_path
        self._subprocess_mode = subprocess_mode
        self._manifest_cache: AgentManifest | None = None
        self._echo_handler: _EchoHandleMessage = _EchoHandleMessage()
        # Lazy-built ASGI client; reset between send_envelope calls is not
        # needed because httpx.AsyncClient is stateless per request.
        self._asgi_client: httpx.AsyncClient | None = None
        # 9.4: persistent session handler so session state (InMemorySessionStore)
        # is shared across send_envelope calls within one LocalManifestTarget.
        # Without this, each _build_asgi_client() call creates a fresh store
        # and the session.context.fetch cannot find the session created earlier.
        self._shared_session_handler: RealSessionManagementHandler | None = None

    @property
    def manifest_path(self) -> Path:
        return self._manifest_path

    @property
    def subprocess_mode(self) -> bool:
        return self._subprocess_mode

    @property
    def echo_handler(self) -> _EchoHandleMessage:
        """Expose the echo handle_message handler for test inspection."""
        return self._echo_handler

    async def discover_manifest(self) -> AgentManifest:
        """Load the manifest from disk.

        Implemented at pre-land: pure file read + parse via Phase 2's
        loader.  Caches the parsed manifest for subsequent calls.
        """

        if self._manifest_cache is None:
            self._manifest_cache = load_manifest(self._manifest_path)
        return self._manifest_cache

    async def list_channels(self) -> list[ChannelTuple]:
        """Return the manifest's ``channels[*]`` tuples.

        Implemented at pre-land: reads from the parsed manifest's
        ``channels`` field — a static, declarative slice (R1.3 / R2.2
        evidence source).  The spec calls this section *identity*; the
        Phase 2 model names the field ``channels`` to avoid shadowing
        Python's ``id`` builtin.
        """

        manifest = await self.discover_manifest()
        return list(manifest.channels)

    async def _build_asgi_client(self) -> httpx.AsyncClient:
        """Build (or return cached) httpx.AsyncClient over ASGI transport.

        A new ``_EchoHandleMessage`` is created each time ``send_envelope``
        is called so that invocation counts are per-probe.  The FastAPI app
        is re-built each call (cheap; avoids stale state between probes).

        This method is NOT idempotent — it creates a new echo handler each
        time so invocation counts are accurate per probe.

        9.4: The ``_shared_session_handler`` is built once and reused across
        calls so that the InMemorySessionStore is shared.  Without this,
        each call would create a fresh store and session.context.fetch would
        never find the session opened by session.create.
        """
        manifest = await self.discover_manifest()

        # Fresh echo handler so tests can inspect per-probe invocations.
        self._echo_handler = _EchoHandleMessage()

        # Probe principal registry: maps the canonical probe sub to _PROBE_PRINCIPAL.
        registry = InMemoryPrincipalMappingRegistry({_PROBE_PRINCIPAL_ID: _PROBE_PRINCIPAL})
        rules = FirstMatchRelationshipMappingRules(
            rules=[],
            default=Relationship.OWNER,
        )

        # 9.4: reuse the shared session handler to preserve session state
        # across multiple send_envelope calls on the same LocalManifestTarget.
        if self._shared_session_handler is None:
            self._shared_session_handler = _build_session_handler()
        session_handler = self._shared_session_handler
        router = HandleMessageRouter(
            session_management=session_handler,
            handle_message=self._echo_handler,
            manifest=manifest,
        )

        app = build_openapi_app(
            manifest,
            principal_mapping_registry=registry,
            relationship_mapping_rules=rules,
            router=router,
            token_extractor=_ProbeTokenExtractor(),
            config=OpenApiAdapterConfig(),
        )

        transport = httpx.ASGITransport(app=app)
        return httpx.AsyncClient(transport=transport, base_url="http://testserver")

    def _has_openapi_channel(self, manifest: AgentManifest) -> bool:
        """Return True iff the manifest declares at least one openapi channel tuple."""
        return any(str(ch.channel) == "openapi" for ch in manifest.channels)

    async def send_envelope(self, envelope: UmfEnvelope) -> UmfEnvelope:
        """Drive the envelope through the in-process adapter pipeline.

        Routing:
          - When the manifest declares an ``openapi`` channel: builds a
            FastAPI app, wraps it in ``httpx.AsyncClient`` over ASGI
            transport, and POSTs the UMF envelope to ``/m``.
          - When the manifest declares ONLY a ``cli`` channel: drives the
            envelope through ``CliChannelAdapter.process_inbound`` directly
            (A19 — in-process; no HTTP round-trip needed for CLI-only agents).

        Subprocess mode: raises ``NotImplementedError`` — the in-process
        path satisfies all R1.2/R2.2/R2.3/R2.5 probes.  Subprocess wiring
        requires the Phase 9 CLI verb (``fone conform``) which is
        a post-merge orchestrator task; no Phase-9-sub-agent-owned file is
        modified by omitting it.
        """
        if self._subprocess_mode:
            raise NotImplementedError(
                "subprocess_mode=True: wiring fone serve is a post-merge "
                "orchestrator task (conform_cmd.py not yet landed); use default "
                "in-process mode for all R1.2/R2.2/R2.3/R2.5 probes."
            )

        manifest = await self.discover_manifest()

        # 9.4: session.* messages (other than session.create, which routes to
        # /session/create) carry a typed Pydantic body.  Routing them through
        # the HTTP JSON round-trip loses the type (body becomes a dict, which
        # the dispatcher rejects with "Expected SessionContextFetchBody; got
        # 'dict'").  The CLI adapter path preserves the typed body object, so
        # we use it for all session.* messages.  session.create goes through
        # the normal path (which hits /session/create via _build_asgi_client).
        is_session_msg = envelope.message_type.startswith("session.")
        if is_session_msg and envelope.message_type != "session.create":
            return await self._send_via_cli(envelope, manifest)

        if self._has_openapi_channel(manifest):
            return await self._send_via_openapi(envelope, manifest)
        else:
            return await self._send_via_cli(envelope, manifest)

    async def _send_via_openapi(
        self,
        envelope: UmfEnvelope,
        manifest: AgentManifest,
    ) -> UmfEnvelope:
        """POST the envelope to the in-process FastAPI ASGI app."""
        import uuid

        from p3394.umf.errors import AgentErrorBody, build_agent_error
        from p3394.umf.reason_codes import ReasonCode

        envelope_json = json.loads(envelope.model_dump_json(exclude_none=True))
        client = await self._build_asgi_client()

        async with client:
            response = await client.post(
                "/m",
                json=envelope_json,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer probe-token",
                },
            )

        if response.status_code != 200:
            return build_agent_error(
                message_id=str(uuid.uuid4()),
                sender="harness",
                recipient=envelope.sender,
                body=AgentErrorBody(
                    reason_code=ReasonCode.MALFORMED_INPUT,
                    detail=f"HTTP {response.status_code}: {response.text[:200]}",
                ),
                correlation_id=envelope.correlation_id,
            )

        data: dict[str, Any] = response.json()
        return UmfEnvelope.model_validate(data)

    async def _send_via_cli(
        self,
        envelope: UmfEnvelope,
        manifest: AgentManifest,
    ) -> UmfEnvelope:
        """Drive the envelope through the CLI adapter pipeline directly.

        Used for manifests that declare ONLY a ``cli`` channel.  The CLI
        adapter's ``process_inbound`` accepts a pre-built ``UmfEnvelope``
        (branch 1 of ``_coerce_to_envelope``); this preserves the typed
        body for semantic-block validation.

        9.4: The CLI adapter resolves the principal via
        ``getpass.getuser()`` (channel_kind="cli", principal_source="os_user").
        We register both the probe principal ID and the OS user so both the
        envelope ``sender`` field and the OS-user lookup resolve to
        ``_PROBE_PRINCIPAL``.
        """
        import getpass

        # Fresh echo handler per-call so invocation counts are accurate.
        self._echo_handler = _EchoHandleMessage()

        # 9.4: register both the probe ID (OpenAPI path uses it via sender)
        # AND the OS user (CLI path looks up getpass.getuser()) so both
        # resolve to the same probe principal.
        registry = InMemoryPrincipalMappingRegistry(
            {
                _PROBE_PRINCIPAL_ID: _PROBE_PRINCIPAL,
                getpass.getuser(): _PROBE_PRINCIPAL,
            }
        )
        rules = FirstMatchRelationshipMappingRules(
            rules=[],
            default=Relationship.OWNER,
        )

        # 9.4: reuse shared session handler for state persistence across calls.
        if self._shared_session_handler is None:
            self._shared_session_handler = _build_session_handler()
        session_handler = self._shared_session_handler
        router = HandleMessageRouter(
            session_management=session_handler,
            handle_message=self._echo_handler,
            manifest=manifest,
        )

        from p3394.adapters.cli_adapter import CliChannelAdapter

        cli_adapter = CliChannelAdapter(
            manifest,
            principal_mapping_registry=registry,
            relationship_mapping_rules=rules,
            router=router,
        )

        result = await cli_adapter.process_inbound(envelope)
        return result.envelope

    async def session_create(self, envelope: UmfEnvelope) -> UmfEnvelope:  # 9.4:
        """Drive a session.create envelope through the in-process adapter.

        # 9.4: delegates to send_envelope; the session.create body is already
        # populated on the envelope by the caller (SessionChecker).  Routes via
        # the OpenAPI ASGI transport so the real RealSessionManagementHandler
        # processes the bootstrap.
        """
        return await self.send_envelope(envelope)

    async def session_close(self, session_id: str) -> UmfEnvelope:  # 9.4:
        """Drive a session.close (open→closing) lifecycle transition envelope.

        # 9.4: builds a session.lifecycle.transition body with
        # from_=open, to=closing, then delegates to send_envelope.
        # The caller is responsible for tracking the current session state
        # and supplying a valid (from_, to) pair; this helper always uses
        # open→closing as the first close step.
        """
        import uuid
        from datetime import UTC, datetime

        from p3394.umf.session_bodies import SessionLifecycleTransitionBody

        # 9.4: Use model_validate({...}) with alias key "from" to avoid the
        # mypy "Unexpected keyword argument from_" error; the field uses
        # Field(alias="from") and mypy only accepts the alias name as a kwarg.
        body = SessionLifecycleTransitionBody.model_validate(
            {
                "message_type": "session.lifecycle.transition",
                "session_id": session_id,
                "expected_epoch": 0,
                "from": "open",
                "to": "closing",
                "reason": "harness-session-close",
            }
        )
        close_env = UmfEnvelope(
            message_id=str(uuid.uuid4()),
            sender="p3394-conformance-probe@harness.internal",
            recipient="target-agent",
            message_type="session.lifecycle.transition",
            content_type="application/json",
            body=body,
            canonical_session_id=session_id,
            correlation_id=str(uuid.uuid4()),
            timestamp=datetime.now(tz=UTC),
        )
        return await self.send_envelope(close_env)

    async def close(self) -> None:
        """Tear down any subprocess or TestClient.

        In-process: no persistent resources to release (each send_envelope
        call creates and closes its own httpx.AsyncClient).
        """
        return None


# ---------------------------------------------------------------------------
# RemoteHttpTarget — HTTP discovery (A25) + outbound probe via Phase 5.
# ---------------------------------------------------------------------------


class RemoteHttpTarget:
    """Probe a deployed agent over HTTP.

    Discovers the manifest via the Phase 5 ``/.well-known/p3394-manifest``
    endpoint (A25), then drives probes through Phase 5's
    ``OpenApiOutboundClient``.  Auth material (bearer / mTLS / API key)
    is supplied at construction time and threaded through the outbound
    client; the Protocol stays transport-agnostic.

    9.2 fills in ``discover_manifest``, ``list_channels``, and
    ``send_envelope``.  ``session_create`` / ``session_close`` remain
    ``NotImplementedError`` (filled by 9.4).
    """

    def __init__(
        self,
        url: str,
        *,
        bearer_token: str | None = None,
        mtls_cert: Path | None = None,
        mtls_key: Path | None = None,
        api_key: str | None = None,
    ) -> None:
        # Store with trailing slash stripped for path-joining consistency.
        # NOTE: url property re-adds the slash for callers that expect it.
        self._url = url
        self._url_base = url.rstrip("/")
        self._bearer_token = bearer_token
        self._mtls_cert = mtls_cert
        self._mtls_key = mtls_key
        self._api_key = api_key
        self._manifest_cache: AgentManifest | None = None

    @property
    def url(self) -> str:
        return self._url

    async def discover_manifest(self) -> AgentManifest:
        """GET ``/.well-known/p3394-manifest`` and parse via Phase 2 loader.

        Filled by 9.2 (A25).  Uses a plain ``httpx.AsyncClient`` (no auth
        required; the discovery endpoint is unauthenticated per app.py A21).
        The JSON body is written to an in-memory ``BytesIO``-style path and
        passed to ``load_manifest`` via a temporary in-memory workaround
        (``load_manifest`` accepts both ``str | Path``; we load raw JSON
        via ``AgentManifest.model_validate``).
        """
        discovery_url = f"{self._url_base}/.well-known/p3394-manifest"
        async with httpx.AsyncClient() as client:
            response = await client.get(discovery_url, timeout=10.0)
        response.raise_for_status()
        raw: dict[str, Any] = response.json()
        # The Phase 5 discovery endpoint wraps the manifest in
        # ``{"manifest": ..., "schema_version": ...}`` (DiscoveryResponse).
        # Unwrap defensively so this consumer works against both shapes.
        # Phase 10 fix: the route's actual response shape was discovered to
        # be wrapped during Phase 10 quickstart verification.
        if "manifest" in raw and isinstance(raw.get("manifest"), dict):
            raw = raw["manifest"]
        manifest = AgentManifest.model_validate(raw)
        self._manifest_cache = manifest
        return manifest

    async def list_channels(self) -> list[ChannelTuple]:
        """Derive channel list from the discovered manifest (A25 / R1.3 / R2.2)."""
        manifest = await self.discover_manifest()
        return list(manifest.channels)

    async def send_envelope(self, envelope: UmfEnvelope) -> UmfEnvelope:
        """Dispatch the envelope via ``OpenApiOutboundClient`` (Phase 5).

        Routes to ``/m`` for canonical UMF form (``message_type`` is not
        a ``session.*`` type).  Authenticates with the auth material
        supplied at construction time.

        Uses ``OAuth2BearerAuthenticator`` when ``bearer_token`` is set,
        ``ApiKeyAuthenticator`` when ``api_key`` is set, or
        ``NullAuthenticator`` (which will raise ``OUT-001``) when no auth
        is configured.

        Filled by 9.2.
        """
        if self._bearer_token is not None:
            authenticator: OAuth2BearerAuthenticator | ApiKeyAuthenticator | NullAuthenticator = (
                OAuth2BearerAuthenticator(token=self._bearer_token)
            )
        elif self._api_key is not None:
            authenticator = ApiKeyAuthenticator(api_key=self._api_key)
        else:
            authenticator = NullAuthenticator()

        # Route to the correct path based on message_type.
        path_suffix = "/session/create" if envelope.message_type.startswith("session.") else "/m"

        async with OpenApiOutboundClient(
            authenticator=authenticator,
        ) as outbound_client:
            result = await outbound_client.send(
                envelope,
                target_url=self._url_base,
                path_suffix=path_suffix,
            )

        if result.kind == "errored":
            import uuid

            from p3394.umf.errors import AgentErrorBody, build_agent_error
            from p3394.umf.reason_codes import ReasonCode

            error_env = result.error_envelope
            if error_env is not None:
                return error_env

            return build_agent_error(
                message_id=str(uuid.uuid4()),
                sender="harness",
                recipient=envelope.sender,
                body=AgentErrorBody(
                    reason_code=ReasonCode.INTERNAL_ERROR,
                    detail="outbound call errored",
                ),
                correlation_id=envelope.correlation_id,
            )

        assert result.response_envelope is not None  # noqa: S101
        return result.response_envelope

    async def session_create(self, envelope: UmfEnvelope) -> UmfEnvelope:  # 9.4:
        """Drive a session.create envelope to the remote agent.

        # 9.4: delegates to send_envelope; the session.create body is already
        # populated on the envelope by the caller (SessionChecker).  Routes
        # the envelope to the /session/create endpoint via the existing
        # RemoteHttpTarget.send_envelope implementation from 9.2.
        """
        return await self.send_envelope(envelope)

    async def session_close(self, session_id: str) -> UmfEnvelope:  # 9.4:
        """Drive a session.close (open→closing) lifecycle transition envelope.

        # 9.4: builds a session.lifecycle.transition body with
        # from_=open, to=closing, then delegates to send_envelope.
        """
        import uuid
        from datetime import UTC, datetime

        from p3394.umf.session_bodies import SessionLifecycleTransitionBody

        # 9.4: Use model_validate({...}) with alias key "from" to avoid the
        # mypy "Unexpected keyword argument from_" error; the field uses
        # Field(alias="from") and mypy only accepts the alias name as a kwarg.
        body = SessionLifecycleTransitionBody.model_validate(
            {
                "message_type": "session.lifecycle.transition",
                "session_id": session_id,
                "expected_epoch": 0,
                "from": "open",
                "to": "closing",
                "reason": "harness-session-close",
            }
        )
        close_env = UmfEnvelope(
            message_id=str(uuid.uuid4()),
            sender="p3394-conformance-probe@harness.internal",
            recipient="target-agent",
            message_type="session.lifecycle.transition",
            content_type="application/json",
            body=body,
            canonical_session_id=session_id,
            correlation_id=str(uuid.uuid4()),
            timestamp=datetime.now(tz=UTC),
        )
        return await self.send_envelope(close_env)

    async def close(self) -> None:
        """Close the underlying httpx client.

        The outbound client is created per-send call (async context manager),
        so there are no persistent resources to release here.
        """
        return None
