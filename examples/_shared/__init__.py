"""Shared support module for the Phase 10 example agents.

Pre-landed by the Phase 10 orchestrator (plan A13). Sub-agents 10.1
(finance-analyst) and 10.2 (supplier-researcher) import from here; neither
sub-agent modifies this package.

Public re-exports:
  - ``ExemplarHandler`` / ``HandleMessageContext`` — the abstract base each
    exemplar's handler subclasses.
  - ``summarize_q1_stub``, ``research_suppliers_stub``, ``view_audit_stub``
    — pure-function stubs each exemplar uses to produce deterministic output.
  - Port + scope-URL constants — both exemplars import from here so that
    cross-references in their manifests use byte-identical values.

Plan: plan/phase-10-exemplars-docs-packaging.md A13 / §4 module layout.
"""

from examples._shared.handler_base import (
    ExemplarApp,
    ExemplarHandler,
    HandleMessageContext,
    build_exemplar_app,
    run_exemplar_main,
)
from examples._shared.stubs import (
    research_suppliers_stub,
    summarize_q1_stub,
    view_audit_stub,
)
from examples._shared.urls import (
    FINANCE_ANALYST_AGENT_ID,
    FINANCE_ANALYST_PORT,
    FINANCE_ANALYST_SCOPE_TEMPLATE,
    SUPPLIER_RESEARCHER_AGENT_ID,
    SUPPLIER_RESEARCHER_PORT,
    SUPPLIER_RESEARCHER_SCOPE_TEMPLATE,
    finance_analyst_scope,
    supplier_researcher_scope,
)

__all__ = [
    "FINANCE_ANALYST_AGENT_ID",
    "FINANCE_ANALYST_PORT",
    "FINANCE_ANALYST_SCOPE_TEMPLATE",
    "SUPPLIER_RESEARCHER_AGENT_ID",
    "SUPPLIER_RESEARCHER_PORT",
    "SUPPLIER_RESEARCHER_SCOPE_TEMPLATE",
    "ExemplarApp",
    "ExemplarHandler",
    "HandleMessageContext",
    "build_exemplar_app",
    "finance_analyst_scope",
    "run_exemplar_main",
    "research_suppliers_stub",
    "summarize_q1_stub",
    "supplier_researcher_scope",
    "view_audit_stub",
]
