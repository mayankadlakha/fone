"""Centralized logger hierarchy for P3394 (Phase 12 logging hygiene).

Plan: plan/phase-12-auth-uplift.md §"Logging hygiene".

## Hierarchy

All loggers are children of the ``p3394`` root logger. The hierarchy is:

  p3394                       — root; rarely used directly
  p3394.audit.outbound        — per-call audit lines for outbound HTTP calls
  p3394.audit.inbound         — per-call audit lines for inbound HTTP requests
  p3394.auth                  — auth events: extractor failures, JWKS misses,
                                pin mismatches, principal/rules load, rate-limit
                                events. High signal — never default-muted.
  p3394.session               — session store, bootstrap, lifecycle, cascade
  p3394.cli                   — operator-facing CLI events (serve boot, warnings)
  p3394.adapter.openapi       — OpenAPI adapter events that are not auth or audit
  p3394.manifest              — manifest load / validate events

## Operator control

Operators can mute high-volume audit logs without touching auth:

  # Python logging.config or a logging.ini:
  logging.getLogger("p3394.audit").setLevel(logging.WARNING)  # silence audit
  logging.getLogger("p3394.auth").setLevel(logging.INFO)       # keep auth

Because ``p3394.audit`` is the parent of both ``p3394.audit.outbound`` and
``p3394.audit.inbound``, one ``setLevel`` silences both channels.

## Usage

Instead of ``logging.getLogger(__name__)``, import ``get_logger`` and pass the
canonical category string:

  from p3394.logging import get_logger
  _LOG = get_logger("p3394.auth")

For module-internal debug noise that an operator would never want to filter
independently, continue to use ``logging.getLogger(__name__)`` directly — this
module only centralises *operator-relevant* categories.

## No new dependencies

Plain stdlib ``logging`` only. No structlog, no loguru.
"""

from __future__ import annotations

import logging

__all__ = [
    "AUDIT_INBOUND",
    "AUDIT_OUTBOUND",
    "AUTH",
    "ADAPTER_OPENAPI",
    "CLI",
    "MANIFEST",
    "SESSION",
    "get_logger",
]

# ---------------------------------------------------------------------------
# Canonical category name constants
# ---------------------------------------------------------------------------

AUDIT_OUTBOUND: str = "p3394.audit.outbound"
"""Per-call audit lines for outbound HTTP calls."""

AUDIT_INBOUND: str = "p3394.audit.inbound"
"""Per-call audit lines for inbound HTTP requests."""

AUTH: str = "p3394.auth"
"""Auth events: extractor failures, JWKS misses, pin mismatches,
principal/relationship-rules load outcomes, rate-limit events.

High signal — operators should never silence this below WARNING in production.
Phase 13 signing events land here as well.
"""

SESSION: str = "p3394.session"
"""Session store / canonical-id / bootstrap / lifecycle / cascade events."""

CLI: str = "p3394.cli"
"""Operator-facing CLI output: serve boot, mode=none banners, config warnings."""

ADAPTER_OPENAPI: str = "p3394.adapter.openapi"
"""OpenAPI adapter events that are not auth or audit (e.g. shutdown teardown)."""

MANIFEST: str = "p3394.manifest"
"""Manifest load and validate events."""


# ---------------------------------------------------------------------------
# Public helper
# ---------------------------------------------------------------------------


def get_logger(category: str) -> logging.Logger:
    """Return the stdlib Logger for the given P3394 category.

    Args:
        category: One of the ``p3394.*`` constants exported by this module
            (``AUTH``, ``SESSION``, ``CLI``, ``ADAPTER_OPENAPI``,
            ``MANIFEST``, ``AUDIT_OUTBOUND``, ``AUDIT_INBOUND``).
            Custom sub-categories are also accepted; they inherit level and
            handlers from the nearest ancestor in the hierarchy.

    Returns:
        A :class:`logging.Logger` instance.  The same instance is returned on
        every call for the same *category* (stdlib singleton guarantee).

    Example::

        from p3394.logging import get_logger, AUTH
        _LOG = get_logger(AUTH)
        _LOG.warning("JWKS-KID-MISS: kid=%r not found in keyset", kid)
    """
    return logging.getLogger(category)
