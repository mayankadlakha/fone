"""OpenAPI app wiring for the standalone Arena runtime."""

from __future__ import annotations

from pathlib import Path

from starlette.requests import Request

from p3394.adapters.cli_adapter import (
    FirstMatchRelationshipMappingRules,
    InMemoryPrincipalMappingRegistry,
)
from p3394.adapters.openapi.app import build_openapi_app
from p3394.adapters.openapi.types import (
    OpenApiAdapterConfig,
    TokenExtractionResult,
    TokenExtractor,
)
from p3394.adapters.protocols import PrincipalMappingRegistry, RelationshipMappingRules
from p3394.adapters.router import HandleMessageRouter
from p3394.arena import ArenaError, ArenaSessionManager, InMemoryArenaStore, SqliteArenaStore
from p3394.arena.store import ArenaStore
from p3394.cli.serve_cmd import (
    _NullOutboundDispatcher,
    _NullPrincipalExtractor,
    _NullResourceResolver,
)
from p3394.manifest import AgentManifest, SecurityInboundMode, load_manifest
from p3394.security import SecurityViolation, ViolationSeverity, violation_to_agent_error
from p3394.security.file_mode import FileModeError
from p3394.security.principal_store import FilePrincipalMappingRegistry, PrincipalStoreError
from p3394.security.relationship_rules import (
    FileRelationshipMappingRules,
    RelationshipRulesError,
)
from p3394.security.tokens import OAuth2Token
from p3394.session.bootstrap import RealSessionBootstrap
from p3394.session.budget import BudgetInheritanceResolverImpl
from p3394.session.canonical_id import derive_canonical_session_id
from p3394.session.cascade import LifecycleCascadeOrchestrator
from p3394.session.dispatcher import RealSessionManagementHandler
from p3394.session.lifecycle import LifecycleStateMachine
from p3394.session.passed_variables import PassedVariablesMaterializer
from p3394.umf import ReasonCode, Relationship, ServicePrincipal, UmfEnvelope

__all__ = [
    "ArenaHandleMessage",
    "StoreUriError",
    "build_arena_app",
    "parse_arena_store_uri",
    "parse_session_store_uri",
]


class StoreUriError(ValueError):
    """Raised when an Arena or session store URI is unsupported."""


def parse_arena_store_uri(uri: str | None) -> ArenaStore:
    """Parse ``memory`` or ``sqlite://PATH`` into an Arena store."""
    if uri in (None, "", "memory"):
        return InMemoryArenaStore()
    if uri.startswith("sqlite://"):
        path = Path(uri[len("sqlite://") :])
        if not str(path):
            raise StoreUriError("sqlite arena store URI must include a path")
        path.parent.mkdir(parents=True, exist_ok=True)
        return SqliteArenaStore(path)
    raise StoreUriError(f"unsupported arena store URI {uri!r}; use memory or sqlite://PATH")


def parse_session_store_uri(uri: str | None, server_secret_from: str) -> tuple[object, bytes]:
    """Parse session store URI using the existing fone serve resolver."""
    from p3394.cli.serve_cmd import _resolve_store_and_secret
    from p3394.session.canonical_id import SessionStoreSecretRequiredError

    try:
        return _resolve_store_and_secret(uri, server_secret_from)
    except SessionStoreSecretRequiredError as exc:
        raise StoreUriError(str(exc)) from exc


class ArenaHandleMessage:
    """Arena operation handler using ordinary ``request.handle_message`` bodies."""

    def __init__(self, manager: ArenaSessionManager) -> None:
        self.manager = manager

    async def handle(self, envelope: UmfEnvelope, *, manifest: AgentManifest) -> UmfEnvelope:
        del manifest
        try:
            return await self.manager.route_agent_message(envelope)
        except ArenaError as exc:
            violation = SecurityViolation(
                code="ARENA-001",
                severity=ViolationSeverity.ERROR,
                message=str(exc),
                spec_citation="plans/arena-remaining-work.md phase 3",
                json_pointer="/body",
                reason_code="arena.access_denied",
            )
            return violation_to_agent_error(
                violation,
                message_id=f"arena:error:{envelope.message_id}",
                sender=envelope.recipient,
                recipient=envelope.sender,
                correlation_id=envelope.message_id,
            )


def build_arena_app(
    manifest_path: Path,
    *,
    arena_store_uri: str | None = "memory",
    session_store_uri: str | None = "memory",
    server_secret_from: str = "env",
    principals_file: Path | None = None,
    rules_file: Path | None = None,
    principal_mapping_registry: PrincipalMappingRegistry | None = None,
    relationship_mapping_rules: RelationshipMappingRules | None = None,
    token_extractor: TokenExtractor | None = None,
) -> tuple[object, TokenExtractor]:
    """Load a manifest, parse stores, and build the OpenAPI Arena ASGI app."""
    manifest = load_manifest(manifest_path)
    arena_store = parse_arena_store_uri(arena_store_uri)
    session_store, server_secret = parse_session_store_uri(session_store_uri, server_secret_from)

    lifecycle = LifecycleStateMachine()
    budget_resolver = BudgetInheritanceResolverImpl()
    passed_variables = PassedVariablesMaterializer()
    cascade = LifecycleCascadeOrchestrator(
        store=session_store,
        outbound_dispatcher=_NullOutboundDispatcher(),
    )

    def canonical_id_factory(principal_id: str, channel_sig: str, nonce: str) -> str:
        return derive_canonical_session_id(
            server_secret=server_secret,
            principal_id=principal_id,
            channel_signature=channel_sig,
            nonce=nonce,
        )

    bootstrap = RealSessionBootstrap(
        store=session_store,
        canonical_id_factory=canonical_id_factory,
        lifecycle_machine=lifecycle,
        resource_resolver=_NullResourceResolver(),
        passed_variables_materializer=passed_variables,
        budget_resolver=budget_resolver,
    )
    session_handler = RealSessionManagementHandler(
        store=session_store,
        bootstrap=bootstrap,
        lifecycle_machine=lifecycle,
        principal_extractor=_NullPrincipalExtractor(),
        cascade_orchestrator=cascade,
        budget_resolver=budget_resolver,
    )
    manager = ArenaSessionManager(
        arena_store=arena_store,
        session_store=session_store,
        session_handler=session_handler,
    )
    router = HandleMessageRouter(
        session_management=session_handler,
        handle_message=ArenaHandleMessage(manager),
        manifest=manifest,
    )
    inbound_mode = _openapi_inbound_mode(manifest)
    auth_mode_none = inbound_mode == SecurityInboundMode.NONE or str(inbound_mode) == "none"
    principals_count: int | None = None
    rules_count: int | None = None
    if principal_mapping_registry is None:
        principal_mapping_registry, principals_count = _default_principal_registry(
            manifest,
            principals_file=principals_file,
        )
    if relationship_mapping_rules is None:
        relationship_mapping_rules, rules_count = _default_relationship_rules(
            auth_mode_none=auth_mode_none,
            rules_file=rules_file,
        )
    token_extractor = token_extractor or _ArenaTokenExtractor(manifest)
    app = build_openapi_app(
        manifest,
        principal_mapping_registry=principal_mapping_registry,
        relationship_mapping_rules=relationship_mapping_rules,
        router=router,
        token_extractor=token_extractor,
        config=OpenApiAdapterConfig(require_https=False),
        registry_loaded=True,
        principals_count=principals_count,
        rules_count=rules_count,
        session_store_type="sqlite"
        if session_store_uri is not None and session_store_uri.startswith("sqlite://")
        else "memory",
        check_keys_on_readyz=False,
    )
    if hasattr(app, "state"):
        app.state.p3394_arena_store = arena_store
        app.state.p3394_arena_manager = manager
    return app, token_extractor


class _ArenaTokenExtractor:
    def __init__(self, manifest: AgentManifest) -> None:
        self._inbound_mode = _openapi_inbound_mode(manifest)
        self._anonymous_principal = _anonymous_principal(manifest)

    async def extract(self, request: Request, *, channel_kind: str) -> TokenExtractionResult:
        del channel_kind
        if self._inbound_mode == SecurityInboundMode.NONE:
            sub = (
                self._anonymous_principal.person
                if self._anonymous_principal is not None
                else "anonymous"
            )
            return TokenExtractionResult(
                token=OAuth2Token(sub=sub, iss="arena", aud="arena"),
                violation=None,
            )

        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            return TokenExtractionResult(violation=_auth_violation("missing Bearer token"))
        sub = auth.removeprefix("Bearer ").strip()
        if not sub:
            return TokenExtractionResult(violation=_auth_violation("empty Bearer token"))
        return TokenExtractionResult(
            token=OAuth2Token(sub=sub, iss="arena", aud="arena"),
            violation=None,
        )


def _default_principal_registry(
    manifest: AgentManifest,
    *,
    principals_file: Path | None,
) -> tuple[PrincipalMappingRegistry, int | None]:
    anonymous = _anonymous_principal(manifest)
    if _openapi_inbound_mode(manifest) == SecurityInboundMode.NONE and anonymous is not None:
        return InMemoryPrincipalMappingRegistry({anonymous.person: anonymous}), 1
    try:
        registry = FilePrincipalMappingRegistry(path=principals_file)
    except (FileModeError, PrincipalStoreError) as exc:
        raise ValueError(f"arena principal registry failed to load: {exc}") from exc
    if registry.entry_count == 0:
        raise ValueError(
            f"arena principal registry at {registry.source_path} has 0 entries; "
            "standalone Arena authenticated mode requires a non-empty principals file"
        )
    return registry, registry.entry_count


def _default_relationship_rules(
    *,
    auth_mode_none: bool,
    rules_file: Path | None,
) -> tuple[RelationshipMappingRules, int | None]:
    if auth_mode_none:
        return FirstMatchRelationshipMappingRules([], default=Relationship.CLIENT), 1
    try:
        rules = FileRelationshipMappingRules(path=rules_file)
    except (FileModeError, RelationshipRulesError) as exc:
        raise ValueError(f"arena relationship rules failed to load: {exc}") from exc
    if rules.rule_count == 0:
        raise ValueError(
            f"arena relationship rules at {rules.source_path} has 0 rules; "
            "standalone Arena authenticated mode requires a non-empty relationship rules file"
        )
    return rules, rules.rule_count


def _openapi_inbound_mode(manifest: AgentManifest) -> SecurityInboundMode | str | None:
    for channel in manifest.channels:
        if str(channel.channel) != "openapi":
            continue
        inbound = channel.security.inbound if channel.security is not None else None
        return inbound.mode if inbound is not None else None
    return None


def _anonymous_principal(manifest: AgentManifest) -> ServicePrincipal | None:
    for channel in manifest.channels:
        if str(channel.channel) != "openapi":
            continue
        inbound = channel.security.inbound if channel.security is not None else None
        spec = inbound.anonymous_principal if inbound is not None else None
        if spec is not None:
            return ServicePrincipal(person=spec.person, org=spec.org, role=spec.role)
    return None


def _auth_violation(message: str) -> SecurityViolation:
    return SecurityViolation(
        code="ARENA-AUTH-001",
        severity=ViolationSeverity.ERROR,
        message=f"Arena inbound authentication failed: {message}.",
        spec_citation="plans/arena-remaining-work.md phase 3",
        json_pointer="/headers/Authorization",
        reason_code=ReasonCode.AUTHENTICATION_FAILED,
    )
