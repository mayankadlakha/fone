"""Entry point for the ``fone`` console script.

# Spec: specs/02-channel-and-channel-adapter.md
# Plan: plan/phase-02-manifest.md §5.4 (sub-agent 2.4)

Subcommand registry (Phase 2):
  manifest  — agent manifest commands (loader, invariant checker, report).
  version   — print the package version and exit 0.

Unknown subcommands print "not yet implemented (Phase N)" and exit 0, preserving
the Phase 0 placeholder behaviour so that later phases can claim their slots
without breaking existing callers.

Design decisions:
  A7:  stdlib argparse only — no click, no typer.
  A10: Imports only from stdlib, p3394.__version__, p3394.cli.manifest_cmd.
  A12: Public surface lives here and in manifest_cmd/report. __init__.py
       is untouched; orchestrator consolidates re-exports post-merge.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable

import p3394
import p3394.cli.arena_cmd as arena_cmd
import p3394.cli.conform_cmd as conform_cmd
import p3394.cli.invoke_cmd as invoke_cmd
import p3394.cli.keys_cmd as keys_cmd
import p3394.cli.manifest_cmd as manifest_cmd
import p3394.cli.openapi_cmd as openapi_cmd
import p3394.cli.peers_cmd as peers_cmd
import p3394.cli.principals_cmd as principals_cmd
import p3394.cli.relationships_cmd as relationships_cmd
import p3394.cli.serve_cmd as serve_cmd
from p3394.cli.operator import (
    register_available,
    register_discover,
    register_lifecycle,
    register_operator_manifest,
    register_reply,
)

__all__ = ["main"]

# Type alias for subcommand handler functions.
_Handler = Callable[[argparse.Namespace], int]


def main() -> None:  # pragma: no cover — argparse setup is glue; exit paths are tested
    """Dispatch ``fone`` subcommands.

    Wired by ``[project.scripts] fone = "p3394.cli.main:main"`` in
    pyproject.toml.

    Exit codes are set by the dispatched subcommand (see each command module
    for their documented exit-code table).  Unknown subcommands exit 0 with a
    "not yet implemented" notice so that future phase stubs do not break
    existing tooling.
    """
    sys.exit(_run(sys.argv[1:]))


def _run(argv: list[str]) -> int:
    """Parse *argv* and dispatch to the appropriate subcommand handler.

    Separated from ``main()`` so tests can call this directly without
    ``sys.exit`` being invoked.

    Args:
        argv: Argument list (typically ``sys.argv[1:]``).

    Returns:
        Integer exit code.
    """
    parser = argparse.ArgumentParser(
        prog="fone",
        description="P3394 v0.9.0 reference CLI — operator and developer interface.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    # Register the manifest subcommand group (Phase 2). Phase 11 attaches its
    # ``load`` / ``active`` / ``unload`` sibling verbs via the ``extend`` hook.
    manifest_cmd.register(subparsers, extend=register_operator_manifest)

    # Register the serve + invoke verbs (Phase 4)
    serve_cmd.register(subparsers)
    invoke_cmd.register(subparsers)

    # Register the openapi verb group (Phase 5)
    openapi_cmd.register(subparsers)

    # Register the arena verb group (Phase 15)
    arena_cmd.register(subparsers)

    # Register the peers subcommand group (Phase M step 1)
    peers_cmd.register(subparsers)

    # Register the keys subcommand group (Phase 13 item 1)
    keys_cmd.register(subparsers)

    # Register the principals and relationships subcommand groups (Phase M step 5)
    principals_cmd.register(subparsers)
    relationships_cmd.register(subparsers)

    # Register the operator-loop top-level verbs (Phase 11):
    # start, stop, status, available, reply, discover.
    register_lifecycle(subparsers)
    register_available(subparsers)
    register_reply(subparsers)
    register_discover(subparsers)

    # NOTE: the `conform` verb is NOT registered as an argparse subparser.
    # It owns its own argument parser (in p3394.conformance.harness.cli_verb)
    # and we forward argv to it directly — argparse's subparsers eagerly
    # consume unknown flags like ``--target`` instead of treating them as
    # forwardable arguments.  Intercepting ``conform`` before parse_args
    # avoids that.

    # Register the version subcommand (inline — trivial)
    version_parser = subparsers.add_parser(  # noqa: F841 — used via parse_args dispatch
        "version",
        help="Print the fone package version and exit.",
    )
    version_parser.set_defaults(func=_version_command)

    # Intercept unknown subcommands before argparse can reject them.
    # argparse's subparsers reject unrecognised positional tokens even with
    # parse_known_args, so we pre-screen the first non-flag token instead.
    _KNOWN_COMMANDS = {
        "manifest",
        "serve",
        "invoke",
        "openapi",
        "arena",
        "conform",
        "version",
        # Phase M step 1: peer wallet CRUD.
        "peers",
        # Phase 13 item 1: signing key CRUD.
        "keys",
        # Phase M step 5: principal registry and relationship rules CRUD.
        "principals",
        "relationships",
        # Phase 11 operator-loop verbs.
        "start",
        "stop",
        "status",
        "available",
        "reply",
        "discover",
        "-h",
        "--help",
    }
    first_token = next((a for a in argv if not a.startswith("-")), None)
    if first_token is not None and first_token not in _KNOWN_COMMANDS:
        print("fone: not yet implemented (Phase N)")
        return 0

    # Phase 9: ``conform`` owns its own argparse instance — forward the
    # residual argv directly so flags like ``--target`` survive intact.
    if first_token == "conform":
        # Strip the verb from argv before forwarding; preserve any
        # leading flags (none expected — main parser has no flags).
        first_idx = argv.index("conform")
        forwarded = argv[first_idx + 1 :]
        return conform_cmd.run(forwarded)

    args = parser.parse_args(argv)

    if args.command is None:
        # No subcommand given — print top-level help and exit 0.
        parser.print_help()
        return 0

    if not hasattr(args, "func"):  # pragma: no cover — future-phase safety net
        # Subcommand parsed but no handler registered yet — e.g. a future phase
        # adds a subparser without a func default.
        print(f"fone {args.command}: not yet implemented (Phase N)")
        return 0

    handler: _Handler = args.func
    return handler(args)


def _version_command(args: argparse.Namespace) -> int:
    """Print the package version.

    Args:
        args: Unused parsed namespace.

    Returns:
        0 always.
    """
    print(p3394.__version__)
    return 0


if __name__ == "__main__":  # pragma: no cover
    main()
