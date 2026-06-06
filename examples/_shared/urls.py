"""URL / port constants shared by the Phase 10 example agents.

Both exemplars (``examples/finance-analyst`` and
``examples/supplier-researcher``) reference each other via the
``relationships.peer.scope`` / ``relationships.client.scope`` manifest fields.
Those scope URLs are the externally-visible endpoints under the OpenAPI
channel. To prevent port-divergence between sub-agents 10.1 and 10.2,
both manifests and every test fixture import from this module.

Port assignment (plan A6, A29):
  - finance-analyst   : 18080
  - supplier-researcher: 18081

The interop test's ``unused_tcp_port`` fixture (per ST-026) overrides
these defaults at runtime so concurrent test workers do not collide;
the constants below are the *documented* defaults that flow into the
quickstart command lines and the docs.

Plan: plan/phase-10-exemplars-docs-packaging.md A13 / §4 module layout.
"""

from __future__ import annotations

FINANCE_ANALYST_PORT: int = 18080
"""Default OpenAPI bind port for the finance-analyst exemplar."""

SUPPLIER_RESEARCHER_PORT: int = 18081
"""Default OpenAPI bind port for the supplier-researcher exemplar."""

FINANCE_ANALYST_AGENT_ID: str = "finance-analyst"
"""Manifest ``agent_id`` for the finance-analyst exemplar."""

SUPPLIER_RESEARCHER_AGENT_ID: str = "supplier-researcher"
"""Manifest ``agent_id`` for the supplier-researcher exemplar."""

FINANCE_ANALYST_SCOPE_TEMPLATE: str = "http://{host}:{port}/agents/finance-analyst/v1/"
"""Scope URL template for the finance-analyst openapi channel.

Format with ``host`` and ``port`` to render. Defaults: host=localhost,
port=FINANCE_ANALYST_PORT.
"""

SUPPLIER_RESEARCHER_SCOPE_TEMPLATE: str = "http://{host}:{port}/agents/supplier-researcher/v1/"
"""Scope URL template for the supplier-researcher openapi channel.

Format with ``host`` and ``port`` to render. Defaults: host=localhost,
port=SUPPLIER_RESEARCHER_PORT.
"""


def finance_analyst_scope(host: str = "localhost", port: int | None = None) -> str:
    """Return the finance-analyst openapi scope URL with ``host`` / ``port``.

    Defaults to ``http://localhost:18080/agents/finance-analyst/v1/``.
    """
    return FINANCE_ANALYST_SCOPE_TEMPLATE.format(
        host=host, port=port if port is not None else FINANCE_ANALYST_PORT
    )


def supplier_researcher_scope(host: str = "localhost", port: int | None = None) -> str:
    """Return the supplier-researcher openapi scope URL with ``host`` / ``port``.

    Defaults to ``http://localhost:18081/agents/supplier-researcher/v1/``.
    """
    return SUPPLIER_RESEARCHER_SCOPE_TEMPLATE.format(
        host=host, port=port if port is not None else SUPPLIER_RESEARCHER_PORT
    )


__all__ = [
    "FINANCE_ANALYST_AGENT_ID",
    "FINANCE_ANALYST_PORT",
    "FINANCE_ANALYST_SCOPE_TEMPLATE",
    "SUPPLIER_RESEARCHER_AGENT_ID",
    "SUPPLIER_RESEARCHER_PORT",
    "SUPPLIER_RESEARCHER_SCOPE_TEMPLATE",
    "finance_analyst_scope",
    "supplier_researcher_scope",
]
