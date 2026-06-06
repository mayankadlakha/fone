"""Deterministic domain-stub helpers for the Phase 10 example agents.

Both exemplars (finance-analyst, supplier-researcher) perform deterministic
stub computations per plan A4: the demonstration value is the manifest
shape, the channel routing, the session lifecycle, the cascade, the audit
trail — NOT the synthesised content. A future phase or community
contribution can swap stubs for real logic without changing the manifest
contract.

These functions are pure: no I/O, no randomness, no external calls. The
output is fully determined by the inputs, which makes the interop test
(sub-agent 10.3) reproducible and makes ``--json`` output stable.

Plan: plan/phase-10-exemplars-docs-packaging.md A4 / §4 module layout / A13.
"""

from __future__ import annotations

from typing import Any


def summarize_q1_stub(
    *,
    scope: str,
    report_quarter: str = "Q1",
    supplier_pool_size: int = 0,
) -> dict[str, Any]:
    """Return a deterministic Q1 summary payload for the finance-analyst exemplar.

    The shape mirrors the §1 ``summarize`` capability output (one structured
    summary string + a small structured ``metrics`` block). Used by
    ``examples/finance-analyst/agent.py`` for ``message_type=summarize``.

    Args:
        scope: The summarization scope (e.g., ``"tier-1 suppliers"``).
              Reflected verbatim in the summary string.
        report_quarter: The reporting period (default ``"Q1"``). Reflected
              verbatim in the summary string.
        supplier_pool_size: Optional integer (e.g., the size of the
              supplier pool returned by supplier-researcher). When > 0 the
              summary references it; when 0 the summary is unconditional.

    Returns:
        A dict with two keys:
          - ``summary``: a single-paragraph human-readable string.
          - ``metrics``: a small dict of structured metrics (counts only).

    Determinism: identical inputs yield identical outputs byte-for-byte.
    """
    summary = (
        f"{report_quarter} review for {scope or 'all suppliers'}: "
        "no material risk indicators surfaced; spend trends nominal."
    )
    if supplier_pool_size > 0:
        summary = (
            f"{report_quarter} review for {scope or 'all suppliers'} "
            f"(pool={supplier_pool_size}): no material risk indicators "
            "surfaced; spend trends nominal."
        )
    return {
        "summary": summary,
        "metrics": {
            "scope_tokens": len(scope.split()),
            "supplier_pool_size": supplier_pool_size,
            "indicators_flagged": 0,
        },
    }


def research_suppliers_stub(
    *,
    scope: str,
    report_quarter: str = "Q1",
) -> dict[str, Any]:
    """Return a deterministic supplier-research analysis for the child exemplar.

    Used by ``examples/supplier-researcher/agent.py`` for
    ``message_type=research_suppliers``. The output has a fixed
    "tier-1 suppliers" pool list keyed off the scope string so that the
    interop test (sub-agent 10.3) can assert on byte-stable content.

    Args:
        scope: The research scope (e.g., ``"tier-1 suppliers"``). Used as
            a deterministic seed for the synthetic supplier list.
        report_quarter: The reporting period (default ``"Q1"``).

    Returns:
        A dict with three keys:
          - ``analysis``: a single-paragraph human-readable string.
          - ``suppliers``: a list of synthetic supplier records (3 entries
            for ``"tier-1 suppliers"``; 1 for any other scope).
          - ``metrics``: structured metrics (counts).

    Determinism: identical inputs yield identical outputs byte-for-byte.
    """
    if "tier-1" in scope.lower():
        suppliers = [
            {"name": "Acme Components", "tier": 1, "status": "active"},
            {"name": "Bravo Logistics", "tier": 1, "status": "active"},
            {"name": "Cypress Materials", "tier": 1, "status": "active"},
        ]
    else:
        suppliers = [{"name": "Generic Supplier", "tier": 0, "status": "active"}]
    analysis = (
        f"{report_quarter} supplier analysis for {scope}: "
        f"{len(suppliers)} active supplier(s) in scope; "
        "no termination flags."
    )
    return {
        "analysis": analysis,
        "suppliers": suppliers,
        "metrics": {
            "scope_tokens": len(scope.split()),
            "supplier_count": len(suppliers),
            "termination_flags": 0,
        },
    }


def view_audit_stub(
    *,
    canonical_session_id: str,
    event_classes: tuple[str, ...] = (
        "principal-resolution",
        "capability-authz",
        "elevation",
        "resource-acquisition",
    ),
) -> dict[str, Any]:
    """Return a deterministic audit-trail view for either exemplar.

    Used by ``examples/<exemplar>/agent.py`` for ``message_type=view_audit``.
    The shape mirrors the §5 audit-trail discipline: one entry per event
    class, each with a fixed-shape record. Real audit storage is out of
    Phase 10 scope (A4); this stub demonstrates the *contract*, not the
    *content*.

    Args:
        canonical_session_id: The session whose audit trail is being viewed.
                              Reflected back into each entry.
        event_classes: The event classes to include (defaults to the four §5
                       event classes Phase 9 R3.5 looks for).

    Returns:
        A dict with two keys:
          - ``session_id``: the canonical_session_id reflected back.
          - ``entries``: an ordered list of audit records, one per class.

    Determinism: identical inputs yield identical outputs byte-for-byte.
    """
    entries = [
        {
            "event_class": cls,
            "session_id": canonical_session_id,
            "outcome": "permitted",
            "ordinal": idx,
        }
        for idx, cls in enumerate(event_classes)
    ]
    return {"session_id": canonical_session_id, "entries": entries}


__all__ = [
    "research_suppliers_stub",
    "summarize_q1_stub",
    "view_audit_stub",
]
