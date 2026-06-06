"""Console entry point for the standalone ``arena`` runtime."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pydantic import ValidationError

from p3394.manifest import ManifestLoadError, load_manifest

from .server import StoreUriError, build_arena_app, parse_arena_store_uri

__all__ = ["main", "run"]


def main() -> None:  # pragma: no cover - console glue
    sys.exit(run(sys.argv[1:]))


def run(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="arena", description="P3394 Arena service runtime.")
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    init = subparsers.add_parser("init", help="Validate and initialize an Arena manifest.")
    init.add_argument("manifest", metavar="<manifest>")
    init.add_argument("--arena-store", default="memory", metavar="STORE")
    init.set_defaults(func=_cmd_init)

    serve = subparsers.add_parser("serve", help="Serve an Arena over the OpenAPI adapter.")
    serve.add_argument("manifest", metavar="<manifest>")
    serve.add_argument("--host", default="127.0.0.1", metavar="HOST")
    serve.add_argument("--port", default=8090, type=int, metavar="PORT")
    serve.add_argument("--workers", default=1, type=int, metavar="N")
    serve.add_argument("--arena-store", default="memory", metavar="STORE")
    serve.add_argument("--session-store", default="memory", metavar="STORE")
    serve.add_argument("--server-secret-from", default="env", metavar="SOURCE")
    serve.add_argument("--principals-file", default=None, metavar="PATH")
    serve.add_argument("--rules-file", default=None, metavar="PATH")
    serve.set_defaults(func=_cmd_serve)

    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    return args.func(args)


def _cmd_init(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    try:
        manifest = load_manifest(manifest_path)
        parse_arena_store_uri(args.arena_store)
    except (ManifestLoadError, ValidationError) as exc:
        print(f"arena init: cannot load manifest: {exc}", file=sys.stderr)
        return 2
    except StoreUriError as exc:
        print(f"arena init: {exc}", file=sys.stderr)
        return 2

    manifest_label = manifest.channels[0].id
    print(
        f"arena init: manifest={manifest_path} channel={manifest_label} "
        f"arena_store={args.arena_store}"
    )
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    try:
        app, token_extractor = build_arena_app(
            Path(args.manifest),
            arena_store_uri=args.arena_store,
            session_store_uri=args.session_store,
            server_secret_from=args.server_secret_from,
            principals_file=Path(args.principals_file) if args.principals_file else None,
            rules_file=Path(args.rules_file) if args.rules_file else None,
        )
    except (ManifestLoadError, ValidationError, StoreUriError, RuntimeError, ValueError) as exc:
        print(f"arena serve: {exc}", file=sys.stderr)
        return 2

    try:
        from p3394.adapters.openapi.app import OpenApiUvicornRunner
    except ImportError as exc:
        print(f"arena serve: OpenAPI runtime unavailable: {exc}", file=sys.stderr)
        return 2

    print(
        f"arena serve: starting uvicorn on {args.host}:{args.port} "
        f"arena_store={args.arena_store} session_store={args.session_store}",
        file=sys.stderr,
    )
    runner = OpenApiUvicornRunner(
        app,
        host=args.host,
        port=args.port,
        workers=args.workers,
        token_extractor=token_extractor,
    )
    return runner.run()  # pragma: no cover - blocks until server shutdown


if __name__ == "__main__":  # pragma: no cover
    main()
