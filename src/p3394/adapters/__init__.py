"""Channel adapter framework, default CLI adapter, and adapter registry.

Spec: specs/02-channel-and-channel-adapter.md.

Per plan/phase-04-adapters-cli.md A14, this module is the single
consolidation site for the public API: parallel sub-agents 4.1–4.5
publish their public surface in their own modules, and the orchestrator
re-exports here once after all sub-agents land.

The CLI adapter is auto-registered with the process-global
``AdapterRegistry`` at package import time so that
``build_adapter(manifest, "cli", …)`` works without callers needing to
opt into the registration.
"""

from typing import cast

from p3394.adapters.base import (
    AdapterPipelineResult,
    ChannelAdapter,
)
from p3394.adapters.cli_adapter import (
    CliChannelAdapter,
    CliRawInput,
    FirstMatchRelationshipMappingRules,
    InMemoryPrincipalMappingRegistry,
    cli_adapter_factory,
)
from p3394.adapters.cli_input_forms import (
    CliInputForm,
    CliSessionVerb,
    normalize_m,
    normalize_p,
    normalize_s,
    normalize_z,
)
from p3394.adapters.errors import (
    ADP_001,
    ADP_002,
    ADP_003,
    ADP_004,
    ADP_005,
    ADP_006,
    ADP_007,
    ADP_008,
    ADP_100_W,
    CLI_001,
    CLI_002,
    CLI_003,
    CLI_004,
    CLI_005,
    CLI_006,
    CLI_007,
    CLI_008,
    CLI_009,
    CLI_100_W,
    CODE_TO_REASON,
    PRC_001,
    PRC_002,
    PRC_003,
    RTE_001,
    RTE_002,
    RTE_003,
    adapter_violation,
)
from p3394.adapters.protocols import (
    PrincipalMappingRegistry,
    RelationshipMappingRules,
)
from p3394.adapters.registry import (
    AdapterFactory,
    AdapterRegistrationError,
    AdapterRegistry,
    build_adapter,
    register_adapter,
    registered_kinds,
    reset_registry_for_tests,
)
from p3394.adapters.router import (
    HandleMessageHandler,
    HandleMessageRouter,
    RoutingDecision,
    SessionManagementHandler,
)

__all__ = [
    # base
    "AdapterPipelineResult",
    "ChannelAdapter",
    # cli_adapter
    "CliChannelAdapter",
    "CliRawInput",
    "FirstMatchRelationshipMappingRules",
    "InMemoryPrincipalMappingRegistry",
    "cli_adapter_factory",
    # cli_input_forms
    "CliInputForm",
    "CliSessionVerb",
    "normalize_m",
    "normalize_p",
    "normalize_s",
    "normalize_z",
    # errors
    "ADP_001",
    "ADP_002",
    "ADP_003",
    "ADP_004",
    "ADP_005",
    "ADP_006",
    "ADP_007",
    "ADP_008",
    "ADP_100_W",
    "CLI_001",
    "CLI_002",
    "CLI_003",
    "CLI_004",
    "CLI_005",
    "CLI_006",
    "CLI_007",
    "CLI_008",
    "CLI_009",
    "CLI_100_W",
    "CODE_TO_REASON",
    "PRC_001",
    "PRC_002",
    "PRC_003",
    "RTE_001",
    "RTE_002",
    "RTE_003",
    "adapter_violation",
    # protocols
    "PrincipalMappingRegistry",
    "RelationshipMappingRules",
    # registry
    "AdapterFactory",
    "AdapterRegistrationError",
    "AdapterRegistry",
    "build_adapter",
    "register_adapter",
    "registered_kinds",
    "reset_registry_for_tests",
    # router
    "HandleMessageHandler",
    "HandleMessageRouter",
    "RoutingDecision",
    "SessionManagementHandler",
]


# ---------------------------------------------------------------------------
# Auto-registration of the CLI adapter (plan §6 post-merge consolidation)
# ---------------------------------------------------------------------------


# Register the CLI factory exactly once at import time. Re-import is
# harmless (Python caches the module); re-registration via a different
# path is gated by AdapterRegistry's ADP-002 invariant.
def _register_cli_adapter_once() -> None:
    """Idempotent registration of the CLI adapter on the global registry."""
    if "cli" not in registered_kinds():
        register_adapter("cli", cli_adapter_factory)


_register_cli_adapter_once()


# ---------------------------------------------------------------------------
# Auto-registration of the OpenAPI adapter (Phase 5 §6 post-merge)
# ---------------------------------------------------------------------------


def _openapi_adapter_factory(
    manifest: object,
    channel_kind: str,
    *,
    principal_mapping_registry: object,
    relationship_mapping_rules: object,
    router: object,
) -> ChannelAdapter:
    """Registry factory for the openapi channel.

    The Phase 4 ``AdapterFactory`` Protocol does NOT carry a
    ``token_extractor`` parameter (it pre-dates Phase 5). Production
    deployments construct ``OpenApiChannelAdapter`` directly with an
    explicitly-configured ``CompositeTokenExtractor`` (or a custom
    ``TokenExtractor`` implementation). This factory is the bare-
    minimum wire-up so ``is_registered("openapi") == True`` and
    ``build_adapter(manifest, "openapi", ...)`` can construct an
    adapter for the canonical non-oauth2 modes (``bearer_token``,
    ``mtls``, ``api_key``). For ``oauth2`` mode, the deployment MUST
    supply an ``oauth2_key`` via direct construction; calling
    ``build_adapter`` on an oauth2 manifest will raise.

    Plan: plan/phase-05-openapi.md §6, A14.
    """
    del channel_kind
    # Lazy imports to keep the registry module free of fastapi /
    # pyjwt edges at adapter package import time.
    from p3394.adapters.openapi.base import OpenApiChannelAdapter
    from p3394.adapters.openapi.extractors import CompositeTokenExtractor
    from p3394.adapters.protocols import (
        PrincipalMappingRegistry as _PMR,
    )
    from p3394.adapters.protocols import (
        RelationshipMappingRules as _RMR,
    )
    from p3394.manifest import AgentManifest as _Manifest

    extractor = CompositeTokenExtractor(manifest)  # type: ignore[arg-type]
    return OpenApiChannelAdapter(
        cast(_Manifest, manifest),
        principal_mapping_registry=cast(_PMR, principal_mapping_registry),
        relationship_mapping_rules=cast(_RMR, relationship_mapping_rules),
        router=router,
        token_extractor=extractor,
    )


def _register_openapi_adapter_once() -> None:
    """Idempotent registration of the OpenAPI adapter on the global registry."""
    if "openapi" not in registered_kinds():
        register_adapter("openapi", _openapi_adapter_factory)


_register_openapi_adapter_once()
