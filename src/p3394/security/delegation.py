"""Delegation-context propagation and proxy-chain validation.

# Spec: specs/05-security.md §5 "Delegation Chain Provenance",
#        "NON-ESCALATION INVARIANT (delegation)",
#        "User-proxy chains MUST preserve principal identity end-to-end"
# Plan: plan/phase-03-security.md §5.3

Design decisions (from plan/phase-03-security.md §3):
  A1: Pydantic v2 is the single source of truth.
  A2: Import DelegationContext, DelegationHop, ServicePrincipal, Relationship
      from p3394.umf; DelegationPolicy, DelegationPropagation,
      RelationshipDeclaration from p3394.manifest. No redeclarations.
      NOTE: Phase 1 DelegationHop.scope carries the inherited-relationship
      value as a free-form string (the full spec names this field
      inherited_relationship; Phase 1 delivered scope instead). Phase 3 reads
      scope as the inherited-relationship string for DLG-002/DLG-005 checks.
      Flagged as a Phase 1 gap — full spec §3 exemplar at line 3026 lists
      inherited_relationship as a hop field. The orchestrator should open
      an amendment against Phase 1 models (per A2).
  A4: extra="forbid" on ProxyChainValidation.
  A5: Phase 3 is synchronous by default; pure functions only.
  A8: DelegationContext is a value object — append_delegation_hop returns a
      new DelegationContext via model_copy(); it never mutates the input.
  A9: original_principal preservation is a chain-shape invariant, not a
      transport property. Detected by comparing chain[0].delegator against
      the declared original_principal using same_party() from principal.py.
  A13: Invariant codes are area-prefixed: DLG-001..006 ERROR; DLG-200-W WARNING.
  A16: No runtime dep on Phase 4+ modules.

Open questions (plan §11):
  OQ-4 (custom relationship ordinals): conservative default — custom names
    return 1 (client-equivalent). Do NOT close OQ-4; flag to WG.
  OQ-10 (act claim nesting): note only; 3.3 does not own the token shape.

Invariants enforced (evaluated in order inside validate_delegation_chain):
  DLG-001  delegation_chain[0].delegator MUST equal original_principal.
  DLG-002  hop[i].scope (inherited_rel) ordinal MUST NOT exceed
           hop[i-1].scope ordinal (no hop escalation).
  DLG-003  len(chain) MUST NOT exceed delegation_policy.max_chain_depth.
  DLG-004  propagation == NONE with delegation_context present -> denied.
  DLG-005  Every hop's scope (inherited_rel) MUST NOT exceed
           original_relationship ordinal (root ceiling applies uniformly).
  DLG-006  delegation_chain MUST be non-empty (redundant with Phase 1
           DelegationContext.chain_non_empty validator; restated for uniform
           Phase 3 reporting — covered by model_construct in tests per A17).
  DLG-200-W  len(chain) >= 6 emits a WARNING but still valid=True.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from p3394.manifest import (
    AgentManifest,
    DelegationPolicy,
    DelegationPropagation,
    RelationshipDeclaration,
)
from p3394.security.errors import SecurityViolation, ViolationSeverity
from p3394.security.principal import same_party
from p3394.umf import (
    DelegationContext,
    DelegationHop,
    Relationship,
    ServicePrincipal,
    UmfEnvelope,
)

# ---------------------------------------------------------------------------
# Spec citation constant
# ---------------------------------------------------------------------------

_SPEC = (
    "specs/05-security.md §5 Delegation Chain Provenance / NON-ESCALATION INVARIANT (delegation)"
)

# ---------------------------------------------------------------------------
# Relationship ordinal lookup (A13 / OQ-4)
# ---------------------------------------------------------------------------

_RELATIONSHIP_ORDINAL: dict[Relationship, int] = {
    Relationship.ANONYMOUS: 0,
    Relationship.CLIENT: 1,
    Relationship.PEER: 2,
    Relationship.ADMINISTRATOR: 3,
    Relationship.OWNER: 4,
}
"""Mapping from the five standard Relationship values to numeric ordinals.

Used for delegation chain non-escalation checks (DLG-002, DLG-005).
Lower ordinal = fewer privileges. ANONYMOUS is the floor; OWNER is the ceiling.

OQ-4: Custom relationship names are not in this dict. relationship_ordinal()
returns 1 (client-equivalent) for unknown names — the conservative default
pending WG resolution of OQ-4 (plan §11).
"""


def relationship_ordinal(rel: Relationship | str) -> int:
    """Return the numeric ordinal for a Relationship value.

    Exposed for test assertions and Phase 4/5 reuse when constructing outbound
    delegation envelopes.

    Args:
        rel: A ``Relationship`` enum member or its string value.  Standard
             values (anonymous/client/peer/administrator/owner) return 0–4.
             Custom / unrecognised names return 1 (client-equivalent).

    Returns:
        Integer ordinal. Higher value = more privileges.

    Note (OQ-4): The conservative default of 1 for custom names is not
    normatively grounded in v0.9.0. Flagged to WG for clarification.
    """
    # Accept both enum members and bare strings (e.g. from JSON fixtures).
    try:
        resolved = Relationship(rel) if not isinstance(rel, Relationship) else rel
    except ValueError:
        # Custom relationship name — conservative default per OQ-4.
        return 1
    return _RELATIONSHIP_ORDINAL.get(resolved, 1)


# ---------------------------------------------------------------------------
# Output model
# ---------------------------------------------------------------------------


class ProxyChainValidation(BaseModel):
    """Output of validate_delegation_chain().

    Mirrors GrantDecision in shape (plan §5.3). When valid=True, the
    effective_* fields carry the resolved values; when valid=False, violation
    carries the first DLG-xxx violation that caused denial.

    Fields:
      valid: True iff all DLG-001..006 checks pass (warnings do not deny).
      violation: The first ERROR-severity violation, or the DLG-200-W warning
          when the chain is long but otherwise valid. None when fully clean.
      effective_original_principal: delegation_context.original_principal when
          valid=True and delegation_context is present; None otherwise.
      effective_original_relationship: delegation_context.original_relationship
          when valid=True and present; None otherwise.
      effective_chain_depth: len(delegation_chain) when present, else 0.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    violation: SecurityViolation | None = None
    effective_original_principal: ServicePrincipal | None = None
    effective_original_relationship: Relationship | None = None
    effective_chain_depth: int = 0


# ---------------------------------------------------------------------------
# Internal violation builders
# ---------------------------------------------------------------------------


def _err(code: str, message: str, json_pointer: str) -> SecurityViolation:
    """Build an ERROR-severity DLG-xxx SecurityViolation."""
    return SecurityViolation(
        code=code,
        severity=ViolationSeverity.ERROR,
        message=message,
        spec_citation=_SPEC,
        json_pointer=json_pointer,
        reason_code="authentication_failed",
    )


def _warn(code: str, message: str, json_pointer: str) -> SecurityViolation:
    """Build a WARNING-severity DLG-xxx SecurityViolation."""
    return SecurityViolation(
        code=code,
        severity=ViolationSeverity.WARNING,
        message=message,
        spec_citation=_SPEC,
        json_pointer=json_pointer,
        reason_code="authentication_failed",
    )


# ---------------------------------------------------------------------------
# Internal helper
# ---------------------------------------------------------------------------


def _hop_relationship_ordinal(hop: DelegationHop) -> int:
    """Return the ordinal for the relationship carried by a delegation hop.

    Phase 1 DelegationHop.scope carries the inherited-relationship string
    (the full spec names this field 'inherited_relationship'; Phase 1 delivered
    'scope' as a free-form string). Phase 3 reads scope as the inherited-
    relationship value for DLG-002 / DLG-005 enforcement.

    If scope does not match a standard Relationship value, the conservative
    default of 1 (client-equivalent) is returned per OQ-4.

    Args:
        hop: A DelegationHop from the delegation_chain.

    Returns:
        Integer ordinal of the hop's inherited relationship scope.
    """
    return relationship_ordinal(hop.scope)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def validate_delegation_chain(
    envelope: UmfEnvelope,
    manifest: AgentManifest,
    resolved_relationship: RelationshipDeclaration,
) -> ProxyChainValidation:
    """Validate the proxy delegation chain on an inbound envelope.

    Pure function. Evaluates DLG-001 through DLG-006 in order; stops and
    returns the first ERROR-severity violation (first-fail semantics per plan
    §3 lesson 3). DLG-200-W is a WARNING and does not cause denial.

    When ``envelope.metadata.delegation_context`` is ``None`` (no delegation):
    returns ``ProxyChainValidation(valid=True, effective_chain_depth=0)``.

    Invariant evaluation order:
      1. DLG-006: chain non-empty (redundant with Phase 1; restated for uniform
         Phase 3 reporting — only reachable via model_construct bypass).
      2. DLG-004: propagation == NONE blocks any delegation context.
      3. DLG-001: original_principal matches chain[0].delegator.
      4. DLG-003: chain depth <= max_chain_depth (when declared).
      5. DLG-005: every hop scope <= original_relationship ceiling.
      6. DLG-002: every hop[i] scope <= hop[i-1] scope (hop non-escalation).
      7. DLG-200-W: chain length >= 6 warning.

    Args:
        envelope: The inbound UmfEnvelope to check. Never mutated.
        manifest: The agent's AgentManifest (declaration-time data).
        resolved_relationship: The RelationshipDeclaration resolved by the
            authz engine. Must correspond to the envelope's relationship field.

    Returns:
        ProxyChainValidation with valid=True when all invariants pass.
    """
    # Suppress unused manifest argument — Phase 4 extensions may consult it.
    _ = manifest

    delegation_context = envelope.metadata.delegation_context

    # Fast path: no delegation — no checks needed.
    if delegation_context is None:
        return ProxyChainValidation(valid=True, effective_chain_depth=0)

    chain = delegation_context.delegation_chain

    # -----------------------------------------------------------------------
    # DLG-006: chain non-empty.
    # Redundant with Phase 1 DelegationContext.chain_non_empty field_validator;
    # restated here so the Phase 3 report is uniform. The normal path never
    # reaches this branch — it requires model_construct() to bypass Pydantic.
    # A17 note: no pragma needed since the test covers via model_construct.
    # -----------------------------------------------------------------------
    if not chain:  # pragma: no cover — preempted by Phase 1 DelegationContext.chain_non_empty
        return ProxyChainValidation(
            valid=False,
            violation=_err(
                "DLG-006",
                "delegation_context.delegation_chain MUST be non-empty when "
                "delegation_context is present. A delegation context with an empty "
                "chain is structurally invalid and indicates a malformed proxy hop.",
                "/metadata/delegation_context/delegation_chain",
            ),
        )

    # -----------------------------------------------------------------------
    # DLG-004: propagation == NONE rejects any inbound delegation context.
    # Checked before inspecting chain contents so the error is actionable.
    # -----------------------------------------------------------------------
    policy: DelegationPolicy | None = resolved_relationship.delegation_policy
    if policy is not None and policy.propagation == DelegationPropagation.NONE_:
        return ProxyChainValidation(
            valid=False,
            violation=_err(
                "DLG-004",
                f"Relationship '{resolved_relationship.name}' declares "
                "delegation_policy.propagation='none'; inbound messages carrying "
                "a delegation_context are rejected. Remove the delegation context "
                "or use a relationship that permits delegation propagation.",
                "/metadata/delegation_context",
            ),
        )

    # -----------------------------------------------------------------------
    # DLG-001: original_principal MUST equal chain[0].delegator.
    # Uses same_party() from principal.py (TOK-006 — all three fields compared).
    # -----------------------------------------------------------------------
    original_principal = delegation_context.original_principal
    first_delegator = chain[0].delegator
    if not same_party(original_principal, first_delegator):
        return ProxyChainValidation(
            valid=False,
            violation=_err(
                "DLG-001",
                f"delegation_context.original_principal "
                f"({original_principal.person!r}@{original_principal.org!r}, "
                f"role={original_principal.role!r}) "
                f"does not match delegation_chain[0].delegator "
                f"({first_delegator.person!r}@{first_delegator.org!r}, "
                f"role={first_delegator.role!r}). "
                "A proxy that substitutes original_principal mid-chain violates "
                "the identity-preservation invariant.",
                "/metadata/delegation_context/original_principal",
            ),
        )

    # -----------------------------------------------------------------------
    # DLG-003: len(chain) <= max_chain_depth (when declared).
    # -----------------------------------------------------------------------
    if (
        policy is not None
        and policy.max_chain_depth is not None
        and len(chain) > policy.max_chain_depth
    ):
        return ProxyChainValidation(
            valid=False,
            violation=_err(
                "DLG-003",
                f"Delegation chain length {len(chain)} exceeds "
                f"delegation_policy.max_chain_depth={policy.max_chain_depth} "
                f"declared for relationship '{resolved_relationship.name}'. "
                "Shorten the proxy chain or increase max_chain_depth in the manifest.",
                "/metadata/delegation_context/delegation_chain",
            ),
        )

    # -----------------------------------------------------------------------
    # DLG-005: every hop's scope (inherited_rel) MUST NOT exceed the root
    # original_relationship ceiling. Uniform ceiling applies to all hops.
    # -----------------------------------------------------------------------
    original_rel = delegation_context.original_relationship
    original_ord = relationship_ordinal(original_rel)
    for i, hop in enumerate(chain):
        hop_ord = _hop_relationship_ordinal(hop)
        if hop_ord > original_ord:
            return ProxyChainValidation(
                valid=False,
                violation=_err(
                    "DLG-005",
                    f"delegation_chain[{i}].scope (inherited_relationship) "
                    f"'{hop.scope}' (ordinal {hop_ord}) exceeds "
                    f"the root ceiling original_relationship "
                    f"'{original_rel}' (ordinal {original_ord}). "
                    "No hop may claim privileges beyond the original relationship.",
                    f"/metadata/delegation_context/delegation_chain/{i}/scope",
                ),
            )

    # -----------------------------------------------------------------------
    # DLG-002: hop[i].scope ordinal MUST NOT exceed hop[i-1].scope ordinal
    # (no hop-by-hop escalation). Implements the per-hop non-escalation rule.
    # -----------------------------------------------------------------------
    for i in range(1, len(chain)):
        prev_ord = _hop_relationship_ordinal(chain[i - 1])
        curr_ord = _hop_relationship_ordinal(chain[i])
        if curr_ord > prev_ord:
            return ProxyChainValidation(
                valid=False,
                violation=_err(
                    "DLG-002",
                    f"delegation_chain[{i}].scope (inherited_relationship) "
                    f"'{chain[i].scope}' (ordinal {curr_ord}) "
                    f"escalates over chain[{i - 1}].scope "
                    f"'{chain[i - 1].scope}' (ordinal {prev_ord}). "
                    "Each hop in a proxy chain MUST preserve or narrow the "
                    "inherited relationship; escalation is forbidden.",
                    f"/metadata/delegation_context/delegation_chain/{i}/scope",
                ),
            )

    # -----------------------------------------------------------------------
    # DLG-200-W: chain >= 6 emits a WARNING (does not deny).
    # Section 5 Design Notes recommend 3-5 hops for inspectability.
    # -----------------------------------------------------------------------
    warning: SecurityViolation | None = None
    if len(chain) >= 6:
        warning = _warn(
            "DLG-200-W",
            f"Delegation chain length {len(chain)} >= 6. Section 5 Design Notes "
            "recommend keeping chains to 3-5 hops for inspectability and audit "
            "clarity. Consider shortening the proxy chain.",
            "/metadata/delegation_context/delegation_chain",
        )

    # All ERROR-severity checks passed.
    return ProxyChainValidation(
        valid=True,
        violation=warning,  # populated only for DLG-200-W; None otherwise
        effective_original_principal=original_principal,
        effective_original_relationship=original_rel,
        effective_chain_depth=len(chain),
    )


def append_delegation_hop(
    ctx: DelegationContext | None,
    hop: DelegationHop,
    *,
    original_principal: ServicePrincipal | None = None,
    original_relationship: Relationship | None = None,
) -> DelegationContext:
    """Append a delegation hop to a DelegationContext, returning a NEW instance.

    Pure function; never mutates ``ctx`` (A8 — DelegationContext is a value
    object). When ``ctx`` is ``None``, both ``original_principal`` and
    ``original_relationship`` are required; a ``ValueError`` is raised if either
    is missing.

    Args:
        ctx: The existing DelegationContext to extend, or ``None`` to create a
             fresh one-hop context.
        hop: The new DelegationHop to append.
        original_principal: Required when ``ctx is None``. The original identity
             at the root of the proxy chain.
        original_relationship: Required when ``ctx is None``. The original
             relationship at the root of the chain.

    Returns:
        A new DelegationContext with ``hop`` appended to ``delegation_chain``.
        The input ``ctx`` (when provided) is never modified.

    Raises:
        ValueError: When ``ctx is None`` and either ``original_principal`` or
            ``original_relationship`` is missing.
    """
    if ctx is None:
        if original_principal is None or original_relationship is None:
            raise ValueError(
                "append_delegation_hop: when ctx is None, both original_principal "
                "and original_relationship are required to construct a fresh "
                "DelegationContext."
            )
        return DelegationContext(
            original_principal=original_principal,
            original_relationship=original_relationship,
            delegation_chain=[hop],
        )

    # ctx is not None: return a new instance via model_copy() with one hop appended.
    # model_copy(update=...) creates a shallow copy; we supply a fresh list to
    # avoid sharing the mutable list with the original.
    return ctx.model_copy(update={"delegation_chain": list(ctx.delegation_chain) + [hop]})


__all__ = [
    "ProxyChainValidation",
    "validate_delegation_chain",
    "append_delegation_hop",
    "_RELATIONSHIP_ORDINAL",
    "relationship_ordinal",
]
