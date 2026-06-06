"""Canonical audit-capability discovery helper for R3.5 verification (A24).

# Spec: specs/05-security.md line 175 (audit logs are internal / MUST NOT be
#        exposed in the manifest or public API)
# Spec: specs/01-agent-manifest.md line 599 region (view_audit-style capability
#        discovery convention)
# Plan: plan/phase-09-conformance-harness.md §3 A12, A24; §5.5

Design constraints (A24 — BINDING, do not negotiate):
  - NO manifest schema additions.
  - NO AuditPolicy model.
  - NO new manifest field.
  - NO M-300 invariant.
  - Phase 2's manifest validator is UNCHANGED by this module.

The harness discovers an audit-read capability by scanning
``manifest.capability.declarations[*].name`` for any name in the canonical
list (``view_audit``, ``audit.read``, ``read_audit``).  The first match
becomes the audit-read entry point.

When no canonical name matches, the caller receives ``None``, which the
security checker converts to a ``status=SKIP`` finding with
``reason: audit_capability_not_discoverable``.  A Level-3 claim that
triggers this SKIP is escalated by the §6 checker (9.6) as an
over-declaration error — no manifest is Level-3-conformant unless its
declared capabilities include a discoverable audit-read entry point.

This list is a Phase 9 verification-side convention, NOT part of the P3394
v0.9.0 spec normative surface.  Future canonical-name additions are a Phase 9
PR (not a manifest schema change) — per A24.
"""

from __future__ import annotations

from p3394.manifest.models import AgentManifest, CapabilityDeclaration

__all__ = [
    "CANONICAL_AUDIT_CAPABILITY_NAMES",
    "discover_audit_capability",
]


# ---------------------------------------------------------------------------
# Canonical audit-read capability name list (A24).
# ---------------------------------------------------------------------------

#: Ordered list of canonical audit-read capability names.
#:
#: The harness scans ``manifest.capability.declarations[*].name`` for the
#: first match in this list.  Order is significant: ``view_audit`` is the
#: primary canonical name (from §1 line 599 region); the others are accepted
#: aliases so that agents using common naming variants are not penalised.
#:
#: To add a new canonical name: open a Phase 9 PR, append to this list,
#: update tests/conformance/test_security_checker.py accordingly, and update
#: this module's ``__doc__``.  Do NOT change ``manifest/models.py`` or any
#: Phase 2 invariant.
CANONICAL_AUDIT_CAPABILITY_NAMES: tuple[str, ...] = (
    "view_audit",
    "audit.read",
    "read_audit",
)


# ---------------------------------------------------------------------------
# Discovery helper.
# ---------------------------------------------------------------------------


def discover_audit_capability(
    manifest: AgentManifest,
) -> CapabilityDeclaration | None:
    """Scan ``manifest.capability.declarations`` for a canonical audit-read name.

    Returns the first ``CapabilityDeclaration`` whose ``name`` is in
    :data:`CANONICAL_AUDIT_CAPABILITY_NAMES`, or ``None`` when no match is
    found.

    The search is ordered: ``CANONICAL_AUDIT_CAPABILITY_NAMES[0]`` (``view_audit``)
    is checked first, then the remaining aliases in declaration order.  This
    means a manifest with both ``view_audit`` and ``read_audit`` declared always
    resolves to ``view_audit``.

    Implementation note: we build an index ``name → declaration`` over the
    manifest's declarations, then iterate ``CANONICAL_AUDIT_CAPABILITY_NAMES``
    to find the first match.  This is O(D + C) where D is the number of
    declarations and C is the length of the canonical-name list; both are
    small in practice.

    Args:
        manifest: A loaded ``AgentManifest`` (Phase 2).

    Returns:
        The first matching ``CapabilityDeclaration``, or ``None``.
    """
    if manifest.capability is None:
        return None

    declarations = manifest.capability.declarations or []
    # Build a name-keyed index for O(1) lookup.
    by_name: dict[str, CapabilityDeclaration] = {decl.name: decl for decl in declarations}

    for canonical_name in CANONICAL_AUDIT_CAPABILITY_NAMES:
        if canonical_name in by_name:
            return by_name[canonical_name]

    return None
