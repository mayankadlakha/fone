"""Service-principal-as-party abstraction and resource-binding interface.

# Spec: specs/05-security.md §5 "Service Principal as Party",
#        "Principal-Associated Resources", "Shared-Agent Multi-Principal
#        Instantiation", "Owner-Assistant Default Relationship"
# Plan: plan/phase-03-security.md §5.5

Design decisions (from plan/phase-03-security.md §3):
  A1: Pydantic v2 is the single source of truth.
  A4: extra="forbid" everywhere.
  A5: ResourceBindingResolver is declared async because concrete resolvers
      (Phase 4+) will hit a network registry or database.
  A10: Phase 3 ships the data model and interface only; no concrete resolvers.
  A13: TOK-006 (same_party predicate) documented here; surfaces via DLG-001
       in sub-agent 3.3.
  A16: No runtime dep on Phase 4+ modules.

Invariants documented here:
  TOK-006  ServicePrincipal tuple equality (same_party) MUST compare all three
           fields (person, org, role). Match on person alone is insufficient.
           Section 5: 'The same person with different org/role contexts MUST
           resolve to different service principals.'

Phase 3 ships the data model and interface; Phase 4 (adapters) and Phase 6
(session runtime) wire the concrete implementations.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict

from p3394.manifest import AgentManifest, SessionOwnershipRole
from p3394.umf import Relationship, ServicePrincipal

# ---------------------------------------------------------------------------
# Resource-binding data model
# ---------------------------------------------------------------------------


class ResourceBinding(BaseModel):
    """A single principal-scoped resource entry.

    Mirrors the shape the section 5 shared-agent example uses in
    session.memory_pointers (plan §5.5 / spec §5 shared-agent exemplar:
    Jane's doc_folder, security_vault, and database handles).

    Fields:
      target_ref: The resource handle / URI (e.g.
          "drive://acme-corp/users/jane.doe/docs/").
      resource_kind: Category declared by the agent manifest under
          manifest_declared_resource_types (e.g. "doc_folder",
          "security_vault", "database"). MUST match a declared kind.
      access_mode: The access permission for this binding (e.g.
          "read", "write", "read-write", "scoped-read").
      principal: The ServicePrincipal whose resource registry supplied this
          handle. MUST match the owning PrincipalBoundResourceSet.principal.

    Phase 6 stores ResourceBindings in Session.memory_pointers at
    session.create time. Phase 3 defines the shape only.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    target_ref: str
    resource_kind: str
    access_mode: str
    principal: ServicePrincipal


class PrincipalBoundResourceSet(BaseModel):
    """The full set of resources bound to a session at session-create time.

    Phase 3 defines the shape; Phase 4 adapter populates via
    ResourceBindingResolver; Phase 6 stores in Session.memory_pointers at
    session.create.

    Spec: specs/05-security.md §5 'Resources bound to a session are
    PRINCIPAL-SCOPED, not AGENT-SCOPED.'
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    principal: ServicePrincipal
    bindings: tuple[ResourceBinding, ...]


# ---------------------------------------------------------------------------
# Resource-binding resolver Protocol
# ---------------------------------------------------------------------------


@runtime_checkable
class ResourceBindingResolver(Protocol):
    """Pluggable mapping from a ServicePrincipal to PrincipalBoundResourceSet.

    Declared async so concrete resolvers may hit a network registry or database
    without interface churn (plan A5). Phase 3 ships only the Protocol; Phase 4
    and Phase 6 ship concrete implementations.

    Spec: specs/05-security.md §5 'Resource handles in memory_pointers MUST be
    resolved against the principal's live authorization at access time' —
    surfaced as the check_live_authorization method contract.
    """

    async def resolve(
        self,
        principal: ServicePrincipal,
        *,
        required_resource_kinds: tuple[str, ...],
    ) -> PrincipalBoundResourceSet:
        """Resolve the principal's associated resources from the internal registry.

        Args:
            principal: The resolved ServicePrincipal (person, org, role).
            required_resource_kinds: The resource kinds the agent declared it
                needs (from manifest_declared_resource_types).  Implementations
                SHOULD return at least these kinds when available.

        Returns:
            PrincipalBoundResourceSet with all bindings resolvable for the
            principal at call time.

        Raises:
            Any exception from the backing registry; callers should treat
            resolution failure as an authorization denial.
        """
        ...

    async def check_live_authorization(
        self,
        principal: ServicePrincipal,
        binding: ResourceBinding,
    ) -> bool:
        """Re-check authorization for a resource handle at dereference time.

        Called by the Phase 6 session runtime whenever a resource handle is
        dereferenced. A handle cached at session-create time does NOT grant
        permanent access; a principal whose vault grant is revoked mid-session
        MUST lose access on the next read attempt.

        Spec: specs/05-security.md §5 'Caching a resource handle at session
        creation does not grant permanent access; the adapter (or the resource
        provider) MUST re-check authorization when the handle is dereferenced.'

        Args:
            principal: The ServicePrincipal requesting access.
            binding: The ResourceBinding whose target_ref is being dereferenced.

        Returns:
            True if the principal is still authorized to access the resource;
            False if authorization has been revoked.
        """
        ...


# ---------------------------------------------------------------------------
# Principal equality predicate (TOK-006)
# ---------------------------------------------------------------------------


def same_party(a: ServicePrincipal, b: ServicePrincipal) -> bool:
    """Return True iff two ServicePrincipals are the same party.

    Compares all three fields (person, org, role). A match on person alone is
    INSUFFICIENT — the same person in different org/role contexts MUST resolve
    to different service principals (TOK-006, plan §5.5).

    Spec: specs/05-security.md §5 'The same person with different org/role
    contexts MUST resolve to different service principals and MAY resolve to
    different relationships with the same agent.'

    Used by DLG-001 (sub-agent 3.3) to verify that delegation_chain[0].delegator
    equals delegation_context.original_principal.

    Args:
        a: First ServicePrincipal.
        b: Second ServicePrincipal.

    Returns:
        True when person == person AND org == org AND role == role.
    """
    return a.person == b.person and a.org == b.org and a.role == b.role


# ---------------------------------------------------------------------------
# Owner-assistant default relationship (dumb-agent heuristic)
# ---------------------------------------------------------------------------


def assumed_caller_relationship_for_dumb_agent(
    caller_manifest: AgentManifest | None,
    recipient_manifest: AgentManifest,
) -> Relationship | None:
    """Return the assumed relationship a dumb/bootstrap-only caller expects.

    Implements section 5 'Owner–Assistant Default Relationship': a dumb agent
    (browser proxy, CLI wrapper, messenger relay, simple user-facing UI) is
    almost always acting on behalf of a human user calling their OWN assistant.
    The default assumption is therefore OWNER on the caller side.

    Returns OWNER when:
    - caller_manifest is None (caller has not declared a manifest — treat as
      bootstrap-only per the conservative assumption), OR
    - caller_manifest.session.ownership.role == BOOTSTRAP_ONLY.

    Returns None otherwise, signalling that the recipient's adapter is
    authoritative for the realized relationship. This is consistent with
    section 5 'The recipient's adapter is still the AUTHORITY on the realized
    relationship — a dumb agent's default assumption is a hint, not a grant.'

    Note: recipient_manifest is accepted but not inspected in Phase 3. It is
    included in the signature so Phase 4 / Phase 5 can extend the heuristic
    by consulting the recipient's declared relationships without changing the
    call site.

    Args:
        caller_manifest: The caller's parsed AgentManifest, or None.
        recipient_manifest: The recipient agent's manifest (not inspected here).

    Returns:
        Relationship.OWNER for dumb/bootstrap-only callers; None for smart ones.
    """
    # Suppress the unused-argument warning for recipient_manifest —
    # Phase 4 extensions will use it.
    _ = recipient_manifest

    if caller_manifest is None:
        return Relationship.OWNER

    session = caller_manifest.session
    if session is None:
        # No session block: conservative assumption is bootstrap-only.
        return Relationship.OWNER

    ownership = session.ownership
    if ownership is None:
        # No ownership block: conservative assumption is bootstrap-only.
        return Relationship.OWNER

    if ownership.role == SessionOwnershipRole.BOOTSTRAP_ONLY:
        return Relationship.OWNER

    return None


__all__ = [
    "ResourceBinding",
    "PrincipalBoundResourceSet",
    "ResourceBindingResolver",
    "same_party",
    "assumed_caller_relationship_for_dumb_agent",
]
