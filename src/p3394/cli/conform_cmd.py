"""``fone conform`` subcommand — thin wrapper around the harness.

# Spec: specs/06-conformance-levels.md
# Plan: plan/phase-09-conformance-harness.md §6 task 3-4 (orchestrator post-merge)

This module is the SYNC shell wrapper for the conformance harness's
async core (``p3394.conformance.harness.cli_verb.run_main``).  Per A26
the wrapper invokes ``asyncio.run`` exactly once at the entry point;
the harness itself is async-native and does not call ``asyncio.run``.

Unlike the other CLI command modules (``manifest_cmd``, ``serve_cmd``,
``invoke_cmd``, ``openapi_cmd``) the ``conform`` verb does NOT register
an argparse subparser — argparse's subparsers eagerly consume unknown
flags like ``--target`` before they can reach the harness's own parser.
``main.py`` instead intercepts ``conform`` and forwards the residual
argv to ``run`` here, which calls the harness's async entry point.

CLI contract:
  fone conform --target <path-or-url> [options]

Options pass through to ``cli_verb.parse_argv``; see that module for
the canonical list (--level, --include-areas, --exclude-areas,
--no-dynamic, --json, --bearer-token, --bearer-token-from,
--mtls-cert, --mtls-key, --manifest-version).

Exit codes (plan §1 Objective):
  0  conformant: verified_level >= requested_level
  1  non-conformant: verified_level < requested_level
  2  target unreachable / discovery failed
  3  CLI usage error
"""

from __future__ import annotations

import asyncio

from p3394.conformance.harness.cli_verb import run_main

__all__ = ["run"]


def run(argv: list[str]) -> int:
    """Synchronous entry point invoked by ``main.py``.

    Wraps the harness's async ``run_main`` with exactly one
    ``asyncio.run`` per A26 / ST-018.

    Args:
        argv: Residual argv after the ``conform`` verb is stripped.

    Returns:
        Exit code per plan §1 Objective.
    """
    return asyncio.run(run_main(argv))
