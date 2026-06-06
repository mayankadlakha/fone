"""``fone openapi`` verb group (Phase 5, sub-agent 5.5).

Adds two sub-verbs:

  fone openapi emit <manifest> [--output PATH] [--server URL]
                                        [--pretty | --compact]
      Walk the manifest and write an OpenAPI 3.1 JSON document to PATH
      (or stdout).  Exit 0 on success, 1 on DOC- violation, 2 on I/O
      failure.

  fone openapi serve <manifest> [--host HOST] [--port PORT]
                                         [--workers N] [--registry M:C]
      Thin alias for ``fone serve --openapi <manifest>``.
      Delegates to 5.2's ``OpenApiUvicornRunner``; does NOT duplicate the
      runner.  Exit 0 on clean uvicorn shutdown, 2 on construction failure.

Plan: plan/phase-05-openapi.md §3 A18, §5.5.
Spec: specs/02-channel-and-channel-adapter.md.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

__all__ = [
    "emit",
    "register",
    "serve",
]


# ---------------------------------------------------------------------------
# Subparser registration (pure argparse glue — A17 pragma: no cover allowed)
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]  # pragma: no cover — argparse glue
    """Register the ``openapi`` verb group onto *subparsers*.

    Two sub-verbs:
      - ``openapi emit``  — offline document emitter (DOC-003).
      - ``openapi serve`` — thin alias for ``serve --openapi`` (A18).
    """
    openapi_parser = subparsers.add_parser(
        "openapi",
        help="OpenAPI channel tools: emit a document or serve an agent over HTTP.",
        description=(
            "OpenAPI channel tools.\n\n"
            "Sub-verbs:\n"
            "  emit   Emit an OpenAPI 3.1 JSON document from a manifest.\n"
            "  serve  Run an agent over HTTP (alias for 'serve --openapi').\n\n"
            "Exit codes:\n"
            "  0  Success.\n"
            "  1  DOC- violation (emit only).\n"
            "  2  I/O failure or construction failure."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    openapi_subs = openapi_parser.add_subparsers(
        dest="openapi_verb",
        metavar="<verb>",
    )

    # ---- openapi emit -------------------------------------------------------
    emit_parser = openapi_subs.add_parser(
        "emit",
        help="Emit an OpenAPI 3.1 JSON document from a manifest.",
        description=(
            "Walk the manifest's capability declarations and emit an OpenAPI 3.1\n"
            "JSON document. Paths include /m, /p, /z, /healthz, /readyz,\n"
            "/.well-known/p3394-manifest, plus one POST /<name> per declared\n"
            "capability.\n\n"
            "Exit codes:\n"
            "  0  Document written successfully.\n"
            "  1  DOC- violation (missing capability schema, etc.).\n"
            "  2  I/O failure (unwritable output path, unreadable manifest)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    emit_parser.add_argument(
        "manifest",
        metavar="<manifest>",
        help="Path to the agent manifest (yaml / yml / json).",
    )
    emit_parser.add_argument(
        "--output",
        dest="output",
        metavar="PATH",
        default=None,
        help="Write the document to PATH instead of stdout.",
    )
    emit_parser.add_argument(
        "--server",
        dest="server",
        metavar="URL",
        default=None,
        help=(
            "Override the servers[0].url field. Default: derived from the "
            "openapi channel tuple's scope."
        ),
    )
    _pretty_group = emit_parser.add_mutually_exclusive_group()
    _pretty_group.add_argument(
        "--pretty",
        dest="pretty",
        action="store_true",
        default=True,
        help="Emit indented JSON (default).",
    )
    _pretty_group.add_argument(
        "--compact",
        dest="pretty",
        action="store_false",
        help="Emit compact JSON with no whitespace.",
    )
    emit_parser.set_defaults(func=_dispatch_emit)

    # ---- openapi serve -------------------------------------------------------
    serve_parser = openapi_subs.add_parser(
        "serve",
        help="Run an agent over HTTP (thin alias for 'serve --openapi').",
        description=(
            "Start the OpenAPI FastAPI channel under uvicorn. Thin alias for\n"
            "  fone serve --openapi <manifest> [flags]\n\n"
            "Blocks until uvicorn shuts down.\n\n"
            "Exit codes:\n"
            "  0  Clean uvicorn shutdown.\n"
            "  2  Construction or I/O failure."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    serve_parser.add_argument(
        "manifest",
        metavar="<manifest>",
        help="Path to the agent manifest (yaml / yml / json).",
    )
    serve_parser.add_argument(
        "--host",
        dest="host",
        metavar="HOST",
        default="127.0.0.1",
        help="Uvicorn bind host (default: 127.0.0.1).",
    )
    serve_parser.add_argument(
        "--port",
        dest="port",
        type=int,
        metavar="PORT",
        default=8000,
        help="Uvicorn bind port (default: 8000).",
    )
    serve_parser.add_argument(
        "--workers",
        dest="workers",
        type=int,
        metavar="N",
        default=1,
        help="Uvicorn worker count (default: 1).",
    )
    serve_parser.add_argument(
        "--registry",
        dest="registry",
        metavar="MODULE:CALLABLE",
        default=None,
        help=(
            "Dotted Python path to a no-arg callable returning a "
            "PrincipalMappingRegistry. Default: a development-mode registry "
            "(emits CLI-100-W at startup; do not deploy without --registry)."
        ),
    )
    serve_parser.set_defaults(func=_dispatch_serve)

    # If the user types ``openapi`` without a sub-verb, print help and exit 2.
    openapi_parser.set_defaults(func=_dispatch_openapi_root)


def _dispatch_emit(args: argparse.Namespace) -> int:  # pragma: no cover — asyncio glue
    """Sync entry point for ``openapi emit``."""
    return asyncio.run(emit(args))


def _dispatch_serve(args: argparse.Namespace) -> int:  # pragma: no cover — asyncio glue
    """Sync entry point for ``openapi serve``."""
    return _serve_sync(args)


def _dispatch_openapi_root(args: argparse.Namespace) -> int:  # pragma: no cover — argparse glue
    """Called when ``openapi`` is invoked without a sub-verb."""
    del args
    print(
        "fone openapi: a sub-verb is required. Run 'fone openapi --help' for usage.",
        file=sys.stderr,
    )
    return 2


# ---------------------------------------------------------------------------
# emit()
# ---------------------------------------------------------------------------


async def emit(args: argparse.Namespace) -> int:
    """Walk the manifest and write an OpenAPI 3.1 JSON document.

    Exits 0 on success, 1 on DOC- violation, 2 on I/O failure.
    """
    from p3394.manifest import ManifestLoadError, load_manifest

    manifest_path = Path(args.manifest)
    try:
        manifest = load_manifest(manifest_path)
    except (ManifestLoadError, Exception) as exc:
        print(f"fone openapi emit: cannot load manifest: {exc}", file=sys.stderr)
        return 2

    output_path: Path | None = Path(args.output) if getattr(args, "output", None) else None
    server_url: str | None = getattr(args, "server", None)
    pretty: bool = getattr(args, "pretty", True)

    try:
        from p3394.adapters.openapi.document import emit_openapi_document

        document = emit_openapi_document(
            manifest,
            output=output_path,
            server_url=server_url,
            pretty=pretty,
        )
    except ValueError as exc:
        msg = str(exc)
        if msg.startswith("DOC-001") or msg.startswith("DOC-002"):
            # DOC-001 → exit 1 (schema violation); DOC-002 → exit 2 (I/O).
            if msg.startswith("DOC-002"):
                print(f"fone openapi emit: {exc}", file=sys.stderr)
                return 2
            print(f"fone openapi emit: {exc}", file=sys.stderr)
            return 1
        print(f"fone openapi emit: unexpected error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:  # pragma: no cover — defensive; DOC-002 wraps OSError in ValueError
        print(f"fone openapi emit: I/O error: {exc}", file=sys.stderr)
        return 2

    if output_path is None:
        # Write to stdout.
        sys.stdout.write(document)
        if not document.endswith("\n"):  # pragma: no branch — json.dumps never appends "\n"
            sys.stdout.write("\n")

    return 0


# ---------------------------------------------------------------------------
# serve() — thin alias for serve --openapi (A18)
# ---------------------------------------------------------------------------


async def serve(args: argparse.Namespace) -> int:
    """Start the OpenAPI channel under uvicorn.

    This is a thin alias: it constructs a Namespace compatible with
    ``serve_cmd.serve`` (with ``openapi=True``) and delegates.  No
    duplication of the uvicorn runner (A18 / plan §5.5).

    Exits 0 on clean uvicorn shutdown, 2 on construction failure.
    """
    try:
        from p3394.cli.serve_cmd import serve as _serve_impl
    except ImportError as exc:  # pragma: no cover — gated by Phase 5 landing
        print(
            f"fone openapi serve: serve_cmd not available: {exc}",
            file=sys.stderr,
        )
        return 2

    # Build a Namespace that serve_cmd.serve understands.
    serve_args = argparse.Namespace(
        manifest=args.manifest,
        openapi=True,
        host=getattr(args, "host", "127.0.0.1"),
        port=getattr(args, "port", 8000),
        workers=getattr(args, "workers", 1),
        registry=getattr(args, "registry", None),
        quiet=False,
    )
    return await _serve_impl(serve_args)


def _serve_sync(args: argparse.Namespace) -> int:
    """Start the OpenAPI server from the sync argparse dispatch path.

    ``uvicorn.run`` manages its own event loop.  Keep the real CLI dispatch
    synchronous so it matches ``fone serve --openapi`` and does not call the
    uvicorn runner from inside ``asyncio.run``.
    """
    try:
        from p3394.cli.serve_cmd import _serve_openapi
    except ImportError as exc:  # pragma: no cover — gated by Phase 5 landing
        print(
            f"fone openapi serve: serve_cmd not available: {exc}",
            file=sys.stderr,
        )
        return 2

    serve_args = argparse.Namespace(
        manifest=args.manifest,
        openapi=True,
        host=getattr(args, "host", "127.0.0.1"),
        port=getattr(args, "port", 8000),
        workers=getattr(args, "workers", 1),
        registry=getattr(args, "registry", None),
        quiet=False,
    )
    return _serve_openapi(serve_args, Path(serve_args.manifest))
