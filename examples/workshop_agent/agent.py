"""Deterministic callable workshop attendee agent.

This agent is the attendee-side counterpart to ``examples.workshop_ping``. The
facilitator ping agent proves outbound signing against a known-good peer; this
agent gives partners a small real conversation surface to call during pairing.
It deliberately has no LLM dependency.
"""

from __future__ import annotations

import argparse
import hashlib
import uuid
from pathlib import Path
from typing import Any

from examples._shared.handler_base import (
    ExemplarHandler,
    HandleMessageContext,
)
from fastapi import FastAPI

from p3394.adapters.openapi.app import OpenApiUvicornRunner, build_openapi_app
from p3394.adapters.openapi.extractors import FederatedJwtExtractor
from p3394.adapters.openapi.jwks import JwksKeyResolver
from p3394.adapters.openapi.replay_cache import JtiReplayCache
from p3394.adapters.openapi.types import OpenApiAdapterConfig
from p3394.adapters.router import HandleMessageRouter
from p3394.manifest import AgentManifest, load_manifest
from p3394.security.principal import PrincipalBoundResourceSet, ResourceBinding
from p3394.security.principal_store import PrincipalEntry, list_entries
from p3394.security.relationship_rules import FileRelationshipMappingRules
from p3394.security.tokens import ExtractPrincipalResult
from p3394.session.bootstrap import RealSessionBootstrap
from p3394.session.budget import BudgetInheritanceResolverImpl
from p3394.session.canonical_id import derive_canonical_session_id, resolve_server_secret
from p3394.session.cascade import LifecycleCascadeOrchestrator
from p3394.session.dispatcher import RealSessionManagementHandler
from p3394.session.in_memory_store import InMemorySessionStore
from p3394.session.lifecycle import LifecycleStateMachine
from p3394.session.passed_variables import PassedVariablesMaterializer
from p3394.umf import ServicePrincipal, UmfEnvelope

DEFAULT_PORT = 8080
CONVERSATION_OK = "P3394_WORKSHOP_CONVERSATION_OK"


def _default_channel_id(manifest: AgentManifest) -> str:
    for channel in manifest.channels:
        if bool(channel.default):
            return str(channel.id)
    return str(manifest.channels[0].id)


def _extract_text(body: object) -> str:
    if isinstance(body, str):
        return body.strip()
    if isinstance(body, dict):
        for key in ("message", "prompt", "text", "question"):
            value = body.get(key)
            if isinstance(value, str):
                return value.strip()
    return ""


def _agent_person(manifest: AgentManifest) -> str:
    schema = manifest.service_principal.schema
    return str(getattr(schema, "person", None) or "workshop attendee")


def _conversation_id(sender: str, recipient: str, text: str) -> str:
    digest = hashlib.sha256(f"{sender}\0{recipient}\0{text}".encode("utf-8")).hexdigest()
    return f"workshop-conv-{digest[:12]}"


def _response(envelope: UmfEnvelope, *, body: dict[str, Any]) -> UmfEnvelope:
    return UmfEnvelope(
        message_id=f"workshop-agent-resp:{uuid.uuid4()}",
        sender=envelope.recipient,
        recipient=envelope.sender,
        message_type="response.handle_message",
        content_type="application/json",
        body=body,
        correlation_id=envelope.message_id,
        canonical_session_id=envelope.canonical_session_id,
    )


class WorkshopAgentHandler(ExemplarHandler):
    """Small deterministic conversation capabilities for attendee pairing."""

    async def handle_workshop_intro(
        self,
        envelope: UmfEnvelope,
        ctx: HandleMessageContext,
    ) -> UmfEnvelope:
        person = _agent_person(ctx.manifest)
        return _response(
            envelope,
            body={
                "ok": True,
                "marker": CONVERSATION_OK,
                "capability": "workshop_intro",
                "agent_person": person,
                "reply": (
                    f"I represent {person} in the P3394 workshop. "
                    "I can introduce myself, answer a short pairing message, "
                    "and list the capabilities this starter exposes."
                ),
                "follow_up_question": "What should I remember about your workshop agent?",
            },
        )

    async def handle_capability_exchange(
        self,
        envelope: UmfEnvelope,
        ctx: HandleMessageContext,
    ) -> UmfEnvelope:
        del ctx
        return _response(
            envelope,
            body={
                "ok": True,
                "marker": CONVERSATION_OK,
                "capability": "capability_exchange",
                "capabilities": [
                    {
                        "name": "workshop_intro",
                        "description": "Return a structured introduction for this attendee agent.",
                    },
                    {
                        "name": "conversation_turn",
                        "description": "Acknowledge a short partner message and ask one follow-up.",
                    },
                    {
                        "name": "capability_exchange",
                        "description": "List the callable workshop capabilities.",
                    },
                ],
            },
        )

    async def handle_conversation_turn(
        self,
        envelope: UmfEnvelope,
        ctx: HandleMessageContext,
    ) -> UmfEnvelope:
        text = _extract_text(envelope.body)
        if not text:
            text = "hello"
        person = _agent_person(ctx.manifest)
        return _response(
            envelope,
            body={
                "ok": True,
                "marker": CONVERSATION_OK,
                "capability": "conversation_turn",
                "conversation_id": _conversation_id(envelope.sender, envelope.recipient, text),
                "received_message": text,
                "reply": f"{person} received your message and is ready to pair.",
                "follow_up_question": "Which capability should we try next together?",
            },
        )

    async def handle_handle_message(
        self,
        envelope: UmfEnvelope,
        ctx: HandleMessageContext,
    ) -> UmfEnvelope:
        capability = envelope.metadata.invoked_capability if envelope.metadata else None
        if capability == "workshop_intro":
            return await self.handle_workshop_intro(envelope, ctx)
        if capability == "capability_exchange":
            return await self.handle_capability_exchange(envelope, ctx)
        return await self.handle_conversation_turn(envelope, ctx)


class _FileFederatedPrincipalRegistry:
    """File-backed principal registry with federated entry lookup."""

    def __init__(self, *, path: Path | None = None) -> None:
        self._entries = list_entries(path=path)
        self._principals = {e.channel_unique_id: e.principal for e in self._entries}
        self._entry_index = {e.channel_unique_id: e for e in self._entries}
        self._issuer_index: dict[str, PrincipalEntry] = {}
        for entry in self._entries:
            trust = entry.federated_trust
            if trust is not None:
                self._issuer_index[trust.effective_issuer(entry.channel_unique_id)] = entry

    def lookup(
        self,
        channel_unique_id: str,
        *,
        channel_kind: str,
        principal_source: str,
    ) -> ServicePrincipal | None:
        del channel_kind, principal_source
        return self._principals.get(channel_unique_id)

    def principal_entry(self, channel_unique_id: str) -> PrincipalEntry | None:
        return self._entry_index.get(channel_unique_id) or self._issuer_index.get(channel_unique_id)


class _NullResourceResolver:
    async def resolve(
        self,
        principal: object,
        *,
        required_resource_kinds: tuple[str, ...],
    ) -> PrincipalBoundResourceSet:
        del required_resource_kinds
        return PrincipalBoundResourceSet(principal=principal, bindings=())  # type: ignore[arg-type]

    async def check_live_authorization(
        self,
        principal: object,
        binding: ResourceBinding,
    ) -> bool:
        del principal, binding
        return True


class _NullPrincipalExtractor:
    def extract(self, token: object, *, principal_source: str) -> ExtractPrincipalResult:
        del token, principal_source
        return ExtractPrincipalResult(principal=None)


class _NullOutboundDispatcher:
    async def dispatch(self, envelope: UmfEnvelope) -> UmfEnvelope | None:
        del envelope
        return None


def _build_session_handler() -> RealSessionManagementHandler:
    server_secret, _ = resolve_server_secret(env_var="", file_path=None, persistent=False)
    store = InMemorySessionStore()
    lifecycle = LifecycleStateMachine()

    def _canonical_id_factory(principal_id: str, channel_sig: str, nonce: str) -> str:
        return derive_canonical_session_id(
            server_secret=server_secret,
            principal_id=principal_id,
            channel_signature=channel_sig,
            nonce=nonce,
        )

    budget_resolver = BudgetInheritanceResolverImpl()
    materializer = PassedVariablesMaterializer()
    cascade_orchestrator = LifecycleCascadeOrchestrator(
        store=store,
        outbound_dispatcher=_NullOutboundDispatcher(),
    )
    bootstrap = RealSessionBootstrap(
        store=store,
        canonical_id_factory=_canonical_id_factory,
        lifecycle_machine=lifecycle,
        resource_resolver=_NullResourceResolver(),
        passed_variables_materializer=materializer,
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


def build_workshop_agent_app(
    *,
    manifest_path: str | Path | None = None,
    principals_file: str | Path | None = None,
    rules_file: str | Path | None = None,
) -> FastAPI:
    """Build the attendee workshop FastAPI app with federated JWT auth."""
    manifest_path = manifest_path or Path(__file__).parent / "manifest.yaml"
    manifest = load_manifest(Path(manifest_path))
    channel_id = _default_channel_id(manifest)
    registry = _FileFederatedPrincipalRegistry(
        path=Path(principals_file) if principals_file else None
    )
    relationship_rules = FileRelationshipMappingRules(path=Path(rules_file) if rules_file else None)
    router = HandleMessageRouter(
        session_management=_build_session_handler(),
        handle_message=WorkshopAgentHandler(),
        manifest=manifest,
    )

    resolvers: dict[tuple[str, str | None], JwksKeyResolver] = {}

    def _resolver_factory(jwks_url: str, jwks_pin_sha256: str | None) -> JwksKeyResolver:
        key = (jwks_url, jwks_pin_sha256)
        resolver = resolvers.get(key)
        if resolver is None:
            resolver = JwksKeyResolver(jwks_url, jwks_pin_sha256=jwks_pin_sha256)
            resolvers[key] = resolver
        return resolver

    token_extractor = FederatedJwtExtractor(
        recipient_channel_id=channel_id,
        jwks_resolver_factory=_resolver_factory,
        replay_cache=JtiReplayCache(),
        principal_lookup=registry.principal_entry,
    )
    app = build_openapi_app(
        manifest,
        principal_mapping_registry=registry,
        relationship_mapping_rules=relationship_rules,
        router=router,
        token_extractor=token_extractor,
        config=OpenApiAdapterConfig(require_https=False),
    )

    async def _close_resolvers() -> None:
        for resolver in resolvers.values():
            await resolver.aclose()

    app.on_event("shutdown")(_close_resolvers)
    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="workshop attendee conversation agent.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--manifest", default=str(Path(__file__).parent / "manifest.yaml"))
    parser.add_argument("--principals-file")
    parser.add_argument("--rules-file")
    args = parser.parse_args(argv)

    app = build_workshop_agent_app(
        manifest_path=args.manifest,
        principals_file=args.principals_file,
        rules_file=args.rules_file,
    )
    runner = OpenApiUvicornRunner(
        app,
        host=args.host,
        port=args.port,
        workers=args.workers,
    )
    runner.run()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
