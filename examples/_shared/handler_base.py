"""``ExemplarHandler`` + ``build_exemplar_app`` — the wiring substrate for Phase 10 exemplars.

Both example agents (finance-analyst and supplier-researcher) reuse this
module. Each exemplar's ``agent.py`` does three things:

  1. Subclasses ``ExemplarHandler`` and provides ``handle_<verb>`` methods
     for its declared capabilities (``handle_summarize``, etc.).

  2. Imports ``build_exemplar_app`` to construct a FastAPI app from a
     manifest path + handler instance. The helper performs the full Phase 7
     lifecycle wire-up (``RealSessionBootstrap``, ``RealSessionManagementHandler``,
     ``LifecycleCascadeOrchestrator``, ``BudgetInheritanceResolverImpl``,
     ``PassedVariablesMaterializer``, optional ``ElevationRuntime``) and
     returns a ready-to-serve ``FastAPI`` app.

  3. Imports ``run_exemplar_main`` for an opinionated ``__main__`` block:
     the script is its own runner — ``python -m examples.<exemplar>.agent
     --port 18080 --host 127.0.0.1`` loads the manifest, builds the app,
     and runs uvicorn.

The runner-script approach is the resolution to the "how does the
manifest's handler get loaded" question: ``fone serve`` cannot
inject a custom ``handle_message`` (it hardcodes ``_PlaceholderHandleMessage``;
plan §7 forbids modifying ``src/p3394/cli/``). Each exemplar instead
exposes its own runner that imports its own handler.

Plan: plan/phase-10-exemplars-docs-packaging.md A4 / A13 / §4 module layout
      / §5.1 (FinanceAnalystHandler) / §5.2 (SupplierResearcherHandler).
Lessons inherited:
  - ST-034: Phase 7 dependency wire-up sites — copies the construction
    pattern from src/p3394/cli/serve_cmd.py verbatim.
  - ST-018: no nested ``asyncio.run`` — uvicorn runs synchronously in
    ``run_exemplar_main`` (managing its own event loop); handler methods
    are async; nothing is nested.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast

from p3394.manifest import AgentManifest, load_manifest
from p3394.security import (
    SecurityViolation,
    ViolationSeverity,
    violation_to_agent_error,
)
from p3394.security.principal import (
    PrincipalBoundResourceSet,
    ResourceBinding,
)
from p3394.security.tokens import (
    ApiKey,
    ExtractPrincipalResult,
    ImplicitOsUser,
    MtlsSubject,
    OAuth2Token,
)
from p3394.umf import ReasonCode, Relationship, ServicePrincipal, UmfEnvelope

if TYPE_CHECKING:
    from fastapi import FastAPI


# ---------------------------------------------------------------------------
# Handler dispatch surface
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HandleMessageContext:
    """Per-call context handed to each ``handle_<verb>`` method.

    Carries the manifest and the authenticated principal extracted by the
    Phase 4 adapter pipeline (``envelope.metadata.service_principal``).
    Subclasses MAY read these but MUST NOT mutate them.
    """

    manifest: AgentManifest
    authenticated_principal: ServicePrincipal | None


class ExemplarHandler:
    """Abstract base for the Phase 10 example agent handlers.

    Subclasses (FinanceAnalystHandler, SupplierResearcherHandler) override
    ``handle_<message_type>`` methods. The base class's ``handle`` performs
    dispatch and unknown-verb fallback.

    The Phase 4 ``HandleMessageRouter`` calls ``handle(envelope, manifest=...)``
    for every non-``session.*``, non-``agent.error`` envelope it sees.
    """

    async def handle(
        self,
        envelope: UmfEnvelope,
        *,
        manifest: AgentManifest,
    ) -> UmfEnvelope:
        """Dispatch ``envelope`` to a ``handle_<verb>`` method on the subclass.

        The verb is the second dot-separated token of ``message_type`` if
        present (so ``"request.summarize"`` → ``handle_summarize``); otherwise
        the full message_type (``"summarize"`` → ``handle_summarize``).  UMF
        normalisation rejects single-token message types at the wire boundary,
        so the dot-prefixed form is what real envelopes carry; the bare form
        is supported for direct (non-wire) calls in unit tests.

        Returns the canonical UMF response from the subclass method. Returns
        an ``agent.error`` envelope (UNKNOWN_CAPABILITY) when no handler is
        registered for the verb.
        """
        ctx = HandleMessageContext(
            manifest=manifest,
            authenticated_principal=(
                envelope.metadata.service_principal if envelope.metadata else None
            ),
        )
        message_type = envelope.message_type
        # Prefer the dot-suffix form: "request.summarize" → "summarize".
        verb = message_type.split(".", 1)[1] if "." in message_type else message_type
        method_name = f"handle_{verb.replace('.', '_').replace('-', '_')}"
        method = getattr(self, method_name, None)
        if method is None or not callable(method):
            return self._unknown_capability(envelope)
        result = await method(envelope, ctx)
        assert isinstance(result, UmfEnvelope), (
            f"{type(self).__name__}.{method_name} must return UmfEnvelope; "
            f"got {type(result).__name__}"
        )
        return result

    async def handle_handle_message(
        self,
        envelope: UmfEnvelope,
        ctx: HandleMessageContext,
    ) -> UmfEnvelope:
        """Default handler for ``request.handle_message`` echo probes.

        The Phase 9 conformance harness sends a generic
        ``request.handle_message`` probe to verify R0 (handle_message reached)
        and R2.3 (principal resolution succeeded). Subclasses MAY override
        this to dispatch on body content; the default just echoes a minimal
        positive response so principal resolution is observable.
        """
        del ctx
        from p3394.umf.envelope import EnvelopeMetadata

        return UmfEnvelope(
            message_id=f"exemplar-echo:{envelope.message_id}",
            sender=envelope.recipient,
            recipient=envelope.sender,
            message_type="response.handle_message",
            content_type="application/json",
            body={"echo": True},
            correlation_id=envelope.message_id,
            canonical_session_id=envelope.canonical_session_id,
            metadata=EnvelopeMetadata(
                service_principal=envelope.metadata.service_principal
                if envelope.metadata
                else None,
            ),
        )

    @staticmethod
    def _unknown_capability(envelope: UmfEnvelope) -> UmfEnvelope:
        """Return a canonical ``agent.error(UNKNOWN_CAPABILITY)`` envelope."""
        violation = SecurityViolation(
            code="EXEMPLAR-001",
            severity=ViolationSeverity.ERROR,
            message=(f"exemplar handler has no method for message_type={envelope.message_type!r}"),
            spec_citation="plan/phase-10-exemplars-docs-packaging.md §5.1/§5.2",
            json_pointer="/message_type",
            reason_code=ReasonCode.UNKNOWN_CAPABILITY,
        )
        return violation_to_agent_error(
            violation,
            message_id=f"exemplar-error:{envelope.message_id}",
            sender=envelope.recipient,
            recipient=envelope.sender,
            correlation_id=envelope.message_id,
        )


# ---------------------------------------------------------------------------
# Dev-mode null stubs (mirror src/p3394/cli/serve_cmd.py:_NullX classes)
# ---------------------------------------------------------------------------


class _NullResourceResolver:
    """No-op ``ResourceBindingResolver`` for exemplar / dev mode (ST-034)."""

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
        principal: ServicePrincipal,
        binding: ResourceBinding,
    ) -> bool:
        del principal, binding
        return True  # pragma: no cover


class _NullPrincipalExtractor:
    """Dev-mode ``PrincipalExtractor`` stub — never called in exemplar mode."""

    def extract(
        self,
        token: OAuth2Token | MtlsSubject | ApiKey | ImplicitOsUser,
        *,
        principal_source: str,
    ) -> ExtractPrincipalResult:
        del token, principal_source
        return ExtractPrincipalResult(principal=None)  # pragma: no cover


class _NullOutboundDispatcher:
    """Best-effort null outbound dispatcher for cascade orchestrator wiring."""

    async def dispatch(self, envelope: UmfEnvelope) -> UmfEnvelope | None:
        del envelope
        return None


class _PermissivePrincipalRegistry:
    """Dev-mode permissive principal mapping registry.

    Implements the ``PrincipalMappingRegistry`` Protocol. Maps any
    ``channel_unique_id`` to a synthetic
    ``ServicePrincipal(person=<id>, org="cli", role="initiator")`` so the
    Phase 9 conformance harness can probe with arbitrary bearer subjects
    without pre-registering each one. The (org, role) tuple matches what
    ``cli_input_forms.normalize_s_create`` synthesises in body
    ``initiator_principal`` so BSR-007 same_party (person, org, role)
    succeeds for any caller.

    Real deployments override via a custom factory at deployment time;
    this permissive shape is opt-in for the exemplar / harness path only.
    """

    def lookup(
        self,
        channel_unique_id: str,
        *,
        channel_kind: str,
        principal_source: str,
    ) -> ServicePrincipal | None:
        del channel_kind, principal_source
        if not channel_unique_id:
            return None
        return ServicePrincipal(person=channel_unique_id, org="cli", role="initiator")


# ---------------------------------------------------------------------------
# build_exemplar_app — the wire-up
# ---------------------------------------------------------------------------


@dataclass
class ExemplarApp:
    """Bundle returned by ``build_exemplar_app``.

    Attributes:
        app: The FastAPI application (ready for ``uvicorn.run`` or
            ``fastapi.testclient.TestClient``).
        manifest: The loaded ``AgentManifest`` (for assertions / inspection).
        handler: The user-supplied ``ExemplarHandler`` instance.
    """

    app: FastAPI
    manifest: AgentManifest
    handler: ExemplarHandler


def build_exemplar_app(
    *,
    manifest_path: str | Path,
    handler: ExemplarHandler,
    server_secret: bytes | None = None,
    enable_elevation: bool = False,
    outbound_dispatcher: Callable[[], object] | None = None,
) -> ExemplarApp:
    """Construct a FastAPI app for an exemplar agent.

    Mirrors the wire-up in ``src/p3394/cli/serve_cmd.py:_serve_openapi``
    (Phase 7 §6 post-merge). The exemplar's ``handle_message`` handler
    replaces the ``_PlaceholderHandleMessageOpenapi`` stub.

    Args:
        manifest_path: Path to the exemplar's ``manifest.yaml``.
        handler: An instance of an ``ExemplarHandler`` subclass.
        server_secret: Optional override for the canonical-id server secret.
            When ``None`` the secret is resolved with ``persistent=False``
            (in-memory store; ephemeral random is acceptable and silent —
            STO-100-W is removed; STO-100-E only applies to SQLite stores).
        enable_elevation: If True, wires an ``ElevationRuntime``. Defaults
            False (mirrors serve's ``--enable-elevation`` default).
        outbound_dispatcher: Optional zero-arg callable returning an
            ``OutboundDispatcher`` (the cascade-orchestrator dispatcher).
            Defaults to ``_NullOutboundDispatcher``. Exemplars that spawn
            child sessions inject a real dispatcher here (typically wrapping
            ``OpenApiOutboundClient``).

    Returns:
        ``ExemplarApp`` containing the FastAPI app, the manifest, and the
        handler reference.
    """
    # Lazy imports to keep cold-start cheap in test contexts.
    from fastapi import FastAPI  # noqa: F401  (TYPE_CHECKING resolves)
    from starlette.requests import Request

    from p3394.adapters.cli_adapter import FirstMatchRelationshipMappingRules
    from p3394.adapters.openapi.app import build_openapi_app
    from p3394.adapters.openapi.types import OpenApiAdapterConfig, TokenExtractionResult
    from p3394.adapters.protocols import PrincipalMappingRegistry
    from p3394.adapters.router import HandleMessageRouter
    from p3394.session.bootstrap import RealSessionBootstrap
    from p3394.session.budget import BudgetInheritanceResolverImpl
    from p3394.session.canonical_id import derive_canonical_session_id, resolve_server_secret
    from p3394.session.cascade import LifecycleCascadeOrchestrator
    from p3394.session.dispatcher import RealSessionManagementHandler
    from p3394.session.elevation import ElevationRuntime
    from p3394.session.in_memory_store import InMemorySessionStore
    from p3394.session.lifecycle import LifecycleStateMachine
    from p3394.session.passed_variables import PassedVariablesMaterializer

    manifest = load_manifest(Path(manifest_path))

    # Server secret + session store. Exemplars default to in-memory storage;
    # SQLite would require coordinated server_secret/state directory plumbing
    # the exemplar runner does not provide (covered separately in 10.3 docs).
    # persistent=False: examples always use in-memory store; ephemeral secret
    # is intentional and acceptable — ids do not need to survive restart.
    if server_secret is None:
        server_secret, _ = resolve_server_secret(env_var="", file_path=None, persistent=False)
    store = InMemorySessionStore()
    lifecycle_machine = LifecycleStateMachine()

    def _canonical_id_factory(principal_id: str, channel_sig: str, nonce: str) -> str:
        return derive_canonical_session_id(
            server_secret=server_secret,
            principal_id=principal_id,
            channel_signature=channel_sig,
            nonce=nonce,
        )

    # Phase 7 dependencies (ST-034 construction sites).
    dispatcher_factory = outbound_dispatcher or _NullOutboundDispatcher
    cascade_orchestrator = LifecycleCascadeOrchestrator(
        store=store,
        outbound_dispatcher=dispatcher_factory(),  # type: ignore[arg-type]
    )
    budget_resolver = BudgetInheritanceResolverImpl()
    materializer = PassedVariablesMaterializer()
    elevation_runtime: ElevationRuntime | None = (
        ElevationRuntime(store=store) if enable_elevation else None
    )

    bootstrap = RealSessionBootstrap(
        store=store,
        canonical_id_factory=_canonical_id_factory,
        lifecycle_machine=lifecycle_machine,
        resource_resolver=_NullResourceResolver(),
        passed_variables_materializer=materializer,
        budget_resolver=budget_resolver,
    )
    session_handler = RealSessionManagementHandler(
        store=store,
        bootstrap=bootstrap,
        lifecycle_machine=lifecycle_machine,
        principal_extractor=_NullPrincipalExtractor(),
        cascade_orchestrator=cascade_orchestrator,
        budget_resolver=budget_resolver,
        elevation_runtime=elevation_runtime,
    )

    # Dev-mode principal registry: PERMISSIVE — any channel_unique_id maps
    # to a synthetic ServicePrincipal(person=<id>, org="cli",
    # role="initiator"). The (org, role) tuple matches what
    # ``normalize_s_create`` synthesises in envelope bodies so BSR-007
    # same_party check passes for any caller. This shape is required by
    # the Phase 9 conformance harness which probes with arbitrary bearer
    # subjects. Real deployments override via a custom factory.
    registry = _PermissivePrincipalRegistry()
    relationship_rules = FirstMatchRelationshipMappingRules(
        rules=[],
        default=Relationship.OWNER,
    )

    router = HandleMessageRouter(
        session_management=session_handler,
        handle_message=handler,
        manifest=manifest,
    )

    class _DevTokenExtractor:
        async def extract(
            self,
            request: Request,
            *,
            channel_kind: str,
        ) -> TokenExtractionResult:
            del channel_kind
            # Use the full auth header value (NOT stripping "Bearer ") so that
            # the channel_unique_id matches what ``normalize_s_create`` writes
            # into the envelope body's ``initiator_principal.person`` (which
            # is ``sender`` = the auth header value). Aligning these two
            # values is required for BSR-007 same_party (person, org, role).
            # ``_PermissivePrincipalRegistry`` accepts any value as the
            # channel_unique_id.
            auth = request.headers.get("authorization", "").strip() or "exemplar-dev-user"
            token = OAuth2Token(sub=auth, iss="exemplar-issuer", aud="exemplar-aud")
            return TokenExtractionResult(token=token, violation=None)

    config = OpenApiAdapterConfig(require_https=False)
    app = build_openapi_app(
        manifest,
        principal_mapping_registry=cast(PrincipalMappingRegistry, registry),
        relationship_mapping_rules=relationship_rules,
        router=router,
        token_extractor=_DevTokenExtractor(),
        config=config,
        registry_loaded=True,
    )
    return ExemplarApp(app=app, manifest=manifest, handler=handler)


# ---------------------------------------------------------------------------
# run_exemplar_main — argparse + uvicorn entrypoint
# ---------------------------------------------------------------------------


def run_exemplar_main(
    *,
    manifest_path: str | Path,
    handler_factory: Callable[[], ExemplarHandler],
    default_port: int,
    description: str,
    argv: list[str] | None = None,
) -> int:
    """Opinionated ``__main__`` driver for an exemplar agent.

    Parses ``--host`` / ``--port`` / ``--enable-elevation`` from ``argv``,
    builds the FastAPI app, and runs uvicorn (blocks until shutdown).

    Args:
        manifest_path: Path (absolute or relative-to-cwd) of the exemplar's
            ``manifest.yaml``.
        handler_factory: Zero-arg callable returning an ``ExemplarHandler``
            instance. Called once at startup.
        default_port: Default port when ``--port`` is omitted (e.g. 18080).
        description: argparse program description (shown in --help).
        argv: Optional argument list for testing (defaults to ``sys.argv[1:]``).

    Returns:
        Process exit code (0 on clean shutdown, 2 on construction failure).

    Plan: plan/phase-10-exemplars-docs-packaging.md A6 / A23 / §5.1 / §5.2.
    """
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=default_port)
    parser.add_argument("--enable-elevation", action="store_true", default=False)
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args(argv)

    from p3394.adapters.openapi.app import OpenApiUvicornRunner

    bundle = build_exemplar_app(
        manifest_path=manifest_path,
        handler=handler_factory(),
        enable_elevation=args.enable_elevation,
    )
    runner = OpenApiUvicornRunner(bundle.app, host=args.host, port=args.port, workers=args.workers)
    return runner.run()


__all__ = [
    "ExemplarApp",
    "ExemplarHandler",
    "HandleMessageContext",
    "build_exemplar_app",
    "run_exemplar_main",
]
