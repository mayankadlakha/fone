"""Adapter registry — process-global mapping from channel_kind → factory.

The registry is the runtime mirror of the manifest's declarative
``channels[*].channel`` block. The orchestrator (or a deployment) calls
``register_adapter("cli", cli_adapter_factory)`` at package init time;
``build_adapter(manifest, "cli", ...)`` then constructs the adapter
instance bound to the matching channel tuple from the manifest.

Spec: specs/02-channel-and-channel-adapter.md *Channel Adapter*,
      *Required Elements channel*.
Plan: plan/phase-04-adapters-cli.md §3 A4, §5.1.

Design decisions:
  A4:  Process-global singleton dict keyed by ``channel_kind`` (str).
       First-registration wins; re-registration of the same key raises
       ``ADP-002`` (no silent overwrite).
  A14: ``__init__.py`` re-exports are orchestrator-consolidated
       post-merge — sub-agents and this module do NOT touch
       ``src/p3394/adapters/__init__.py``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from pydantic import BaseModel, ConfigDict

from p3394.adapters.base import ChannelAdapter
from p3394.security import SecurityViolation, ViolationSeverity
from p3394.umf import ReasonCode

if TYPE_CHECKING:
    from p3394.adapters.protocols import (
        PrincipalMappingRegistry,
        RelationshipMappingRules,
    )
    from p3394.manifest import AgentManifest

__all__ = [
    "AdapterFactory",
    "AdapterRegistrationError",
    "AdapterRegistry",
    "build_adapter",
    "register_adapter",
    "registered_kinds",
    "reset_registry_for_tests",
]


# ---------------------------------------------------------------------------
# Adapter factory Protocol
# ---------------------------------------------------------------------------


class AdapterFactory(Protocol):
    """Uniform construction protocol for ``ChannelAdapter`` subclasses.

    A factory accepts the manifest, the channel_kind, and the three
    dependency-injected runtime collaborators, and returns a constructed
    ``ChannelAdapter`` bound to the manifest's matching channel tuple.

    For Phase 4 the canonical registration is
    ``register_adapter("cli", _cli_adapter_factory)`` where the factory is
    a thin wrapper around ``CliChannelAdapter.__init__`` (sub-agent 4.2 +
    orchestrator post-merge consolidation).

    The ``router`` parameter is typed as ``object`` to keep this module
    free of an import edge to ``p3394.adapters.router`` (sub-agent 4.4
    territory). The structural contract is satisfied by any object with
    an ``async def route(envelope) -> tuple[UmfEnvelope, ...]`` method.
    """

    def __call__(
        self,
        manifest: AgentManifest,
        channel_kind: str,
        *,
        principal_mapping_registry: PrincipalMappingRegistry,
        relationship_mapping_rules: RelationshipMappingRules,
        router: object,
    ) -> ChannelAdapter: ...


# ---------------------------------------------------------------------------
# Registration record
# ---------------------------------------------------------------------------


class AdapterRegistration(BaseModel):
    """Audit record for a single registry entry (introspection / debugging).

    Captured on registration so deployments can list which factories are
    in play. Frozen so callers cannot mutate the record after creation.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    channel_kind: str
    factory_module: str
    factory_qualname: str


# ---------------------------------------------------------------------------
# Registration error
# ---------------------------------------------------------------------------


class AdapterRegistrationError(ValueError):
    """Raised by ``AdapterRegistry`` when registration or lookup fails.

    Carries a structured ``SecurityViolation`` (``ADP-001`` for unknown
    channel kind / manifest tuple mismatch, ``ADP-002`` for duplicate
    registration). Phase 4's CLI verbs (sub-agent 4.3) catch this at the
    boundary and convert to an ``agent.error`` envelope via the standard
    Phase 3 ``violation_to_agent_error`` path.
    """

    def __init__(self, violation: SecurityViolation) -> None:
        super().__init__(violation.message)
        self.violation = violation


# ---------------------------------------------------------------------------
# Registry implementation
# ---------------------------------------------------------------------------


_SPEC_CITATION = "specs/02-channel-and-channel-adapter.md Required Elements"


def _adp001(message: str, json_pointer: str) -> SecurityViolation:
    """Construct an ADP-001 violation (UNKNOWN_CAPABILITY shape)."""
    return SecurityViolation(
        code="ADP-001",
        severity=ViolationSeverity.ERROR,
        message=message,
        spec_citation=_SPEC_CITATION,
        json_pointer=json_pointer,
        reason_code=ReasonCode.UNKNOWN_CAPABILITY,
    )


def _adp002(message: str) -> SecurityViolation:
    """Construct an ADP-002 violation (re-registration)."""
    return SecurityViolation(
        code="ADP-002",
        severity=ViolationSeverity.ERROR,
        message=message,
        spec_citation=_SPEC_CITATION,
        json_pointer="/registered_kinds",
        reason_code=ReasonCode.INTERNAL_ERROR,
    )


class AdapterRegistry:
    """Process-global adapter registry (plan A4).

    Keyed by ``channel_kind`` (str — accepts both ``ChannelKind`` enum
    values and dotted-namespace custom names per §2 Resolutions). First
    registration wins; re-registration raises ``ADP-002``.
    """

    def __init__(self) -> None:
        self._factories: dict[str, AdapterFactory] = {}
        self._registrations: dict[str, AdapterRegistration] = {}

    # ------------------------------------------------------------------
    # Mutators
    # ------------------------------------------------------------------

    def register(self, channel_kind: str, factory: AdapterFactory) -> None:
        """Register a factory for ``channel_kind``.

        Raises ``AdapterRegistrationError`` carrying ``ADP-002`` when
        ``channel_kind`` is already registered. First-registration-wins
        is the conservative choice (A4): silent overwrite would let two
        libraries fight over the ``cli`` key invisibly.
        """
        if channel_kind in self._factories:
            raise AdapterRegistrationError(
                _adp002(
                    f"Channel kind {channel_kind!r} is already registered. "
                    f"AdapterRegistry uses first-registration-wins semantics "
                    f"(plan A4); explicitly call reset_registry_for_tests() "
                    f"between test cases or design dependent libraries to "
                    f"avoid the collision."
                )
            )
        self._factories[channel_kind] = factory
        self._registrations[channel_kind] = AdapterRegistration(
            channel_kind=channel_kind,
            factory_module=getattr(factory, "__module__", "<unknown>"),
            factory_qualname=getattr(factory, "__qualname__", repr(factory)),
        )

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------

    def is_registered(self, channel_kind: str) -> bool:
        """Return True iff a factory is registered for ``channel_kind``."""
        return channel_kind in self._factories

    def registered_kinds(self) -> tuple[str, ...]:
        """Return the registered channel kinds, in insertion order.

        Useful for deployment introspection and Phase 9's conformance
        harness reports.
        """
        return tuple(self._factories.keys())

    def registration(self, channel_kind: str) -> AdapterRegistration | None:
        """Return the audit record for a registered channel kind, or None."""
        return self._registrations.get(channel_kind)

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    def build_adapter(
        self,
        manifest: AgentManifest,
        channel_kind: str,
        *,
        principal_mapping_registry: PrincipalMappingRegistry,
        relationship_mapping_rules: RelationshipMappingRules,
        router: object,
    ) -> ChannelAdapter:
        """Construct the adapter bound to the manifest tuple for ``channel_kind``.

        Raises ``AdapterRegistrationError`` carrying ``ADP-001`` when:
          - no factory is registered for ``channel_kind``, OR
          - the manifest does not declare a ``channels[*]`` tuple whose
            ``channel`` matches ``channel_kind``.

        Both conditions are first-registration-precondition checks (A4):
        Phase 2 already validates the manifest's channel tuple shape;
        ``build_adapter`` re-validates that the *requested* channel_kind
        is one the manifest publishes, so a deployment cannot accidentally
        spin up a CLI adapter against a manifest that publishes only
        OpenAPI.
        """
        if channel_kind not in self._factories:
            raise AdapterRegistrationError(
                _adp001(
                    f"Channel kind {channel_kind!r} is not registered. "
                    f"Registered kinds: {sorted(self._factories.keys())}.",
                    json_pointer="/channel_kind",
                )
            )

        manifest_kinds = {str(ch.channel) for ch in manifest.channels}
        if channel_kind not in manifest_kinds:
            raise AdapterRegistrationError(
                _adp001(
                    f"Channel kind {channel_kind!r} is registered but the "
                    f"manifest does not declare a matching channels[*] "
                    f"tuple. Manifest declares: {sorted(manifest_kinds)}.",
                    json_pointer="/channels",
                )
            )

        factory = self._factories[channel_kind]
        return factory(
            manifest,
            channel_kind,
            principal_mapping_registry=principal_mapping_registry,
            relationship_mapping_rules=relationship_mapping_rules,
            router=router,
        )

    # ------------------------------------------------------------------
    # Test seam
    # ------------------------------------------------------------------

    def reset_for_tests(self) -> None:
        """Clear the registry. Use ONLY between tests (per plan §5.1)."""
        self._factories.clear()
        self._registrations.clear()


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------


_GLOBAL_REGISTRY: AdapterRegistry = AdapterRegistry()


def register_adapter(channel_kind: str, factory: AdapterFactory) -> None:
    """Register an adapter factory on the process-global registry.

    Convenience function around ``_GLOBAL_REGISTRY.register``. The
    orchestrator calls this once per channel kind at package import time
    (post-merge consolidation step in plan §5; sub-agents do NOT call
    this from their own modules).
    """
    _GLOBAL_REGISTRY.register(channel_kind, factory)


def build_adapter(
    manifest: AgentManifest,
    channel_kind: str,
    *,
    principal_mapping_registry: PrincipalMappingRegistry,
    relationship_mapping_rules: RelationshipMappingRules,
    router: object,
) -> ChannelAdapter:
    """Construct an adapter via the process-global registry."""
    return _GLOBAL_REGISTRY.build_adapter(
        manifest,
        channel_kind,
        principal_mapping_registry=principal_mapping_registry,
        relationship_mapping_rules=relationship_mapping_rules,
        router=router,
    )


def registered_kinds() -> tuple[str, ...]:
    """Return the channel kinds registered on the process-global registry."""
    return _GLOBAL_REGISTRY.registered_kinds()


def reset_registry_for_tests() -> None:
    """Clear the process-global registry. Use ONLY between tests."""
    _GLOBAL_REGISTRY.reset_for_tests()
