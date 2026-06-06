"""Phase 4 adapter Protocol declarations.

Skeletal pre-land per plan/phase-04-adapters-cli.md A10 / section 7:
the orchestrator pre-lands ``PrincipalMappingRegistry`` and
``RelationshipMappingRules`` Protocol shapes so that sub-agents 4.2 (CLI
adapter — provides default implementations) and 4.4 (router — types its
dependencies against the Protocols) can import from a stable shape
without a write race.

Sub-agent 4.1 owns the file going forward and may extend it; concrete
default implementations live in ``cli_adapter.py`` (sub-agent 4.2).

Spec: specs/02-channel-and-channel-adapter.md *Public/Private Split*
      (principal_mapping_registry and relationship_mapping rules are
      INTERNAL — declared as Protocols here for type clarity).
Plan: plan/phase-04-adapters-cli.md §5.1, §5.2.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from p3394.umf import Relationship, ServicePrincipal

__all__ = [
    "PrincipalMappingRegistry",
    "RelationshipMappingRules",
]


@runtime_checkable
class PrincipalMappingRegistry(Protocol):
    """Map a channel-extracted unique id to a structured ServicePrincipal.

    Phase 4 ships ``InMemoryPrincipalMappingRegistry`` (in
    ``cli_adapter.py``) as the only built-in implementation; real
    deployments inject their own concrete implementation via constructor
    injection on the adapter.

    The Protocol is intentionally synchronous because lookup is a pure
    in-memory operation in the canonical case. I/O-backed registries
    (database, LDAP, registry-service) wrap their I/O via the calling
    adapter — this Protocol does NOT promise an async surface.

    Spec: specs/02-channel-and-channel-adapter.md *Service Principal*,
          *Public/Private Split*.
    """

    def lookup(
        self,
        channel_unique_id: str,
        *,
        channel_kind: str,
        principal_source: str,
    ) -> ServicePrincipal | None:
        """Look up the ``ServicePrincipal`` for a channel-extracted caller id.

        Args:
            channel_unique_id: The id produced by
                ``ChannelAdapter.extract_channel_unique_id``.
            channel_kind: The channel transport identifier (e.g. ``"cli"``).
            principal_source: The channel tuple's declared
                ``principal_source`` (e.g. ``"os_user"``,
                ``"oauth2_sub_claim"``).

        Returns:
            A ``ServicePrincipal`` (person, org, role) when the id is
            recognised, ``None`` otherwise. ``None`` triggers ``PRC-001``
            in the calling adapter.
        """
        ...


@runtime_checkable
class RelationshipMappingRules(Protocol):
    """First-match resolution from ``ServicePrincipal`` to ``Relationship``.

    Phase 4 ships ``FirstMatchRelationshipMappingRules`` (in
    ``cli_adapter.py``) as the only built-in implementation. The Protocol
    is synchronous for the same reasons as ``PrincipalMappingRegistry``.

    Spec: specs/05-security.md *Relationship resolution MUST use
          first-match semantics*.
    """

    def resolve(self, principal: ServicePrincipal) -> Relationship | None:
        """Resolve the relationship for a given service principal.

        Args:
            principal: The structured (person, org, role) tuple resolved
                from the channel-extracted unique id.

        Returns:
            The first-matching ``Relationship`` per §5 first-match
            semantics, or ``None`` when no rule matches. ``None``
            triggers ``PRC-002`` in the calling adapter (a conservative
            fallback to a configured default may also apply at the
            implementation level).
        """
        ...
