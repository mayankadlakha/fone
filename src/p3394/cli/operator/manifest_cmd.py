"""``fone manifest load|active|unload`` (Phase 11 §6.1–§6.3).

Adds three subcommands to the existing ``manifest`` group:

  - ``manifest load <path> [-y/--yes]`` — copy the validated manifest into
    ``.p3394/active.yaml`` and write ``.p3394/active.meta.json``.
  - ``manifest active`` — print the currently-active manifest's metadata.
  - ``manifest unload`` — remove the active manifest (refused if daemon running).

The new verbs live in their own module to avoid touching the locked Phase 2
``manifest validate`` surface in ``src/p3394/cli/manifest_cmd.py`` (the parent
``manifest`` parser is registered there; we add child parsers via the verb
registrar that ``main.py`` now hooks).

Plan: plan/phase-11-operator-loop.md §6.1 / §6.2 / §6.3 / A14 / A15.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import yaml
from pydantic import ValidationError

from p3394.manifest import AgentManifest
from p3394.manifest.invariants import InvariantSeverity, check_invariants
from p3394.manifest.loader import (
    ManifestFormat,
    ManifestLoadError,
    load_manifest,
    load_manifest_from_string,
)
from p3394.operator.pid import clean_stale
from p3394.operator.state_dir import StateDirLayout, ensure_state_dir

__all__ = ["register"]


def register(manifest_subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    """Attach the operator-loop manifest verbs to *manifest_subparsers*.

    *manifest_subparsers* is the inner ``add_subparsers()`` action returned
    by the ``manifest`` parser in ``p3394.cli.manifest_cmd.register``.
    """
    load_parser = manifest_subparsers.add_parser(
        "load",
        help="Load <path> as the active manifest under .p3394/.",
        description=(
            "Validate <path> and copy it into .p3394/active.yaml so subsequent "
            "'fone' commands (start, invoke, available, reply) can use it "
            "without repeating the path. Also writes .p3394/active.meta.json "
            "with the source path, load timestamp, and resolved agent ID.\n\n"
            "If a manifest is already loaded, prompts for confirmation unless "
            "-y/--yes is supplied. Refuses to swap while the daemon is running "
            "if the new openapi scope differs from the current — run "
            "'fone stop' first in that case."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    load_parser.add_argument(
        "path",
        metavar="<path>",
        help="Path to a manifest file (.yaml, .yml, or .json).",
    )
    load_parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        default=False,
        help="Skip the replace-existing-active-manifest confirmation prompt.",
    )
    load_parser.set_defaults(func=_cmd_load)

    active_parser = manifest_subparsers.add_parser(
        "active",
        help="Show the currently-active manifest (or 'No active manifest.').",
        description=(
            "Print the agent ID, source path, and load timestamp recorded in "
            ".p3394/active.meta.json, or report that no manifest is currently "
            "loaded."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    active_parser.set_defaults(func=_cmd_active)

    unload_parser = manifest_subparsers.add_parser(
        "unload",
        help="Remove the active manifest (refused if the daemon is running).",
        description=(
            "Delete .p3394/active.yaml and .p3394/active.meta.json so no "
            "manifest is active. Refused while the operator-loop daemon is "
            "running — run 'fone stop' first."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    unload_parser.set_defaults(func=_cmd_unload)

    channel_parser = manifest_subparsers.add_parser(
        "channel",
        help="Update channels in the active manifest.",
        description="Update channel fields in .p3394/active.yaml.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    channel_sub = channel_parser.add_subparsers(dest="channel_action", metavar="<action>")
    channel_parser.set_defaults(func=_channel_help(channel_parser))

    channel_set_parser = channel_sub.add_parser(
        "set",
        help="Set scope and issuer for a channel in the active manifest.",
        description=(
            "Update one channel in .p3394/active.yaml, then validate the rewritten "
            "manifest before replacing the file."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    channel_set_parser.add_argument(
        "--active",
        action="store_true",
        required=True,
        help="Update .p3394/active.yaml. Required to make the mutation explicit.",
    )
    channel_set_parser.add_argument(
        "--channel",
        required=True,
        metavar="<channel-id>",
        help="Manifest channel id to update.",
    )
    channel_set_parser.add_argument(
        "--scope",
        required=True,
        metavar="<scope>",
        help="New channel scope. HTTPS URLs are normalized with one trailing slash.",
    )
    channel_set_parser.add_argument(
        "--issuer",
        required=True,
        metavar="<issuer>",
        help="New security.inbound.issuer value for the selected channel.",
    )
    channel_set_parser.set_defaults(func=_cmd_channel_set)

    public_url_parser = manifest_subparsers.add_parser(
        "public-url",
        help="Update the active OpenAPI manifest channel to a public tunnel URL.",
        description=(
            "Workshop-friendly alias for quick tunnels. Updates the active manifest's "
            "OpenAPI channel scope to <tunnel-url>/, updates a URL-shaped inbound "
            "issuer when it is tied to the previous channel URL, and prints the "
            "verification URLs."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    public_url_parser.add_argument(
        "tunnel_url",
        metavar="<tunnel-url>",
        help="Public HTTPS base URL, e.g. https://name.trycloudflare.com.",
    )
    public_url_parser.add_argument(
        "--channel",
        default=None,
        metavar="<channel-id>",
        help="OpenAPI channel id to update. Required when multiple OpenAPI channels exist.",
    )
    public_url_parser.add_argument(
        "--issuer",
        default="same",
        metavar="same|<issuer>",
        help=(
            "Issuer update policy. Default 'same': update issuer to the public base URL "
            "only when the old issuer was URL-shaped and tied to the previous channel URL."
        ),
    )
    public_url_parser.add_argument(
        "--restart",
        action="store_true",
        default=False,
        help=(
            "Restart the operator-loop daemon after updating the active manifest "
            "when it is running."
        ),
    )
    public_url_parser.set_defaults(func=_cmd_public_url)


# ---------------------------------------------------------------------------
# manifest load
# ---------------------------------------------------------------------------


def _cmd_load(args: argparse.Namespace) -> int:
    """Implementation for ``fone manifest load``."""
    src = Path(args.path)
    if not src.exists() or not src.is_file():
        print(
            f"Manifest path '{src}' not found or unreadable.",
            file=sys.stderr,
        )
        return 2

    try:
        manifest = load_manifest(src)
    except (ManifestLoadError, ValidationError) as exc:
        print(f"manifest load: cannot load manifest: {exc}", file=sys.stderr)
        return 1

    violations = check_invariants(manifest)
    errors = [v for v in violations if v.severity == InvariantSeverity.ERROR]
    warnings = [v for v in violations if v.severity == InvariantSeverity.WARNING]
    for warning in warnings:
        print(f"warning: {warning.code} {warning.message}", file=sys.stderr)
    if errors:
        for error in errors:
            print(f"error: {error.code} {error.message}", file=sys.stderr)
        print("Manifest has ERROR-severity invariant violations; not loaded.", file=sys.stderr)
        return 1

    layout = ensure_state_dir(Path.cwd())

    # If a manifest is already active, ask for confirmation (unless --yes).
    if layout.active_yaml.exists():
        existing_meta = _read_meta(layout)
        existing_id = existing_meta.get("agent_id", "<unknown>") if existing_meta else "<unknown>"
        existing_src = (
            existing_meta.get("source_path", "<unknown>") if existing_meta else "<unknown>"
        )
        if not args.yes:
            prompt = (
                f"An active manifest is already loaded: '{existing_id}' "
                f"from '{existing_src}'. Replace it with '{src}'? [y/N]"
            )
            try:
                answer = _confirm(prompt)
            except _AmbiguousIntent:
                print("Ambiguous response; not loading.", file=sys.stderr)
                return 0
            if not answer:
                return 0
        # Refuse the swap if the daemon is running and openapi scope changed.
        if _daemon_alive(layout):
            old_scope = _first_openapi_scope_from_yaml(layout.active_yaml)
            new_scope = _first_openapi_scope(manifest)
            if old_scope is not None and new_scope is not None and old_scope != new_scope:
                print(
                    "Cannot replace active manifest while server is running and "
                    "the new openapi scope differs from the current. "
                    "Run 'fone stop' first.",
                    file=sys.stderr,
                )
                return 1

    # Copy + write meta.
    shutil.copyfile(src, layout.active_yaml)
    agent_id = _first_channel_id(manifest)
    meta = {
        "source_path": str(src.resolve()),
        "loaded_at": datetime.now(tz=UTC).isoformat(),
        "agent_id": agent_id,
    }
    layout.active_meta_json.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Loaded '{agent_id}' as active manifest.")
    return 0


# ---------------------------------------------------------------------------
# manifest active
# ---------------------------------------------------------------------------


def _cmd_active(args: argparse.Namespace) -> int:
    """Implementation for ``fone manifest active``."""
    del args
    layout = ensure_state_dir(Path.cwd())
    if not layout.active_meta_json.exists():
        print("No active manifest. Use 'fone manifest load <path>' to load one.")
        return 0
    meta = _read_meta(layout)
    if meta is None:
        print(
            "Active manifest metadata is unreadable. Re-run 'fone manifest load <path>' to repair.",
            file=sys.stderr,
        )
        return 1
    print(f"Active manifest: {meta.get('agent_id', '<unknown>')}")
    print(f"  Source path:  {meta.get('source_path', '<unknown>')}")
    print(f"  Loaded at:    {meta.get('loaded_at', '<unknown>')}")
    return 0


# ---------------------------------------------------------------------------
# manifest unload
# ---------------------------------------------------------------------------


def _cmd_unload(args: argparse.Namespace) -> int:
    """Implementation for ``fone manifest unload``."""
    del args
    layout = ensure_state_dir(Path.cwd())
    if _daemon_alive(layout):
        print(
            "Cannot unload manifest while server is running. Run 'fone stop' first.",
            file=sys.stderr,
        )
        return 1
    meta = _read_meta(layout)
    agent_id = meta.get("agent_id", "<unknown>") if meta else "<unknown>"
    layout.active_yaml.unlink(missing_ok=True)
    layout.active_meta_json.unlink(missing_ok=True)
    print(f"Unloaded active manifest '{agent_id}'.")
    return 0


# ---------------------------------------------------------------------------
# manifest channel set / public-url
# ---------------------------------------------------------------------------


def _cmd_channel_set(args: argparse.Namespace) -> int:
    """Implementation for ``fone manifest channel set --active ...``."""
    if not args.active:
        print("--active is required.", file=sys.stderr)
        return 1
    layout = ensure_state_dir(Path.cwd())
    try:
        old, new = _update_active_manifest_channel(
            layout,
            channel_id=args.channel,
            scope=_normalize_scope(args.scope),
            issuer=args.issuer,
        )
    except _ManifestUpdateError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    _print_update_summary(layout, args.channel, old, new)
    return 0


def _cmd_public_url(args: argparse.Namespace) -> int:
    """Implementation for ``fone manifest public-url``."""
    layout = ensure_state_dir(Path.cwd())
    try:
        base_url = _normalize_public_base_url(args.tunnel_url)
        channel_id, channel = _select_openapi_channel(layout, args.channel)
        old_scope = str(channel.get("scope", ""))
        issuer = _resolve_public_url_issuer(
            requested=args.issuer,
            old_scope=old_scope,
            new_base_url=base_url,
            channel=channel,
        )
        old, new = _update_active_manifest_channel(
            layout,
            channel_id=channel_id,
            scope=f"{base_url}/",
            issuer=issuer,
        )
    except _ManifestUpdateError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    _print_update_summary(layout, channel_id, old, new)
    print(f"Verify manifest: {base_url}/.well-known/p3394-manifest")
    print(f"Verify JWKS:     {base_url}/.well-known/jwks.json")

    if args.restart:
        return _restart_daemon_if_running(layout, base_url)

    if _daemon_alive(layout):
        print(f"Next: fone stop && fone start --public-url {base_url}")
    else:
        print(
            "Restart or reload the serving process if it loaded the manifest at startup."
        )
    return 0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _AmbiguousIntent(RuntimeError):
    """Raised when stdin is closed in non-tty mode without --yes."""


class _ManifestUpdateError(RuntimeError):
    """Raised when an active manifest cannot be safely updated."""


class _ChannelHelpAction:
    """Fallback handler: print the channel subparser's help and exit 0."""

    def __init__(self, parser: argparse.ArgumentParser) -> None:
        self._parser = parser

    def __call__(self, args: argparse.Namespace) -> int:  # pragma: no cover
        self._parser.print_help()
        return 0


def _channel_help(parser: argparse.ArgumentParser) -> _ChannelHelpAction:
    return _ChannelHelpAction(parser)


def _confirm(prompt: str) -> bool:
    """Interactively confirm with [y/N]. Raises ``_AmbiguousIntent`` on EOF."""
    print(prompt, end=" ", flush=True)
    try:
        answer = input().strip().lower()
    except EOFError as exc:
        raise _AmbiguousIntent from exc
    return answer in {"y", "yes"}


def _first_channel_id(manifest: AgentManifest) -> str:
    if not manifest.channels:
        return "<unknown>"
    return manifest.channels[0].id


def _first_openapi_scope(manifest: AgentManifest) -> str | None:
    for ch in manifest.channels:
        if ch.channel == "openapi":
            return ch.scope
    return None


def _first_openapi_scope_from_yaml(path: Path) -> str | None:
    """Read the manifest from disk and return its first openapi channel scope."""
    try:
        manifest = load_manifest(path)
    except (ManifestLoadError, ValidationError):
        return None
    return _first_openapi_scope(manifest)


def _read_meta(layout: StateDirLayout) -> dict[str, str] | None:
    if not layout.active_meta_json.exists():
        return None
    try:
        raw = json.loads(layout.active_meta_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    return {str(k): str(v) for k, v in raw.items()}


def _daemon_alive(layout: StateDirLayout) -> bool:
    """Return True iff the PID file points to a live Python process (A9)."""
    pid = clean_stale(layout.server_pid)
    return pid is not None


def _read_active_manifest_document(layout: StateDirLayout) -> tuple[dict[str, Any], dict[str, Any]]:
    if not layout.active_yaml.exists():
        raise _ManifestUpdateError(
            "No active manifest. Use 'fone manifest load <path>' to load one."
        )
    try:
        raw = yaml.safe_load(layout.active_yaml.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise _ManifestUpdateError(f"Cannot read active manifest: {exc}") from exc
    if not isinstance(raw, dict):
        raise _ManifestUpdateError("Active manifest must be a YAML mapping.")
    if list(raw.keys()) == ["agent_manifest"]:
        root = raw.get("agent_manifest")
        if not isinstance(root, dict):
            raise _ManifestUpdateError("agent_manifest must be a YAML mapping.")
        return raw, root
    return raw, raw


def _openapi_channels(root: dict[str, Any]) -> list[dict[str, Any]]:
    channels = root.get("channels")
    if not isinstance(channels, list):
        raise _ManifestUpdateError("Active manifest has no channels list.")
    openapi: list[dict[str, Any]] = []
    for channel in channels:
        if isinstance(channel, dict) and channel.get("channel") == "openapi":
            openapi.append(channel)
    return openapi


def _select_openapi_channel(
    layout: StateDirLayout,
    requested_channel_id: str | None,
) -> tuple[str, dict[str, Any]]:
    _raw, root = _read_active_manifest_document(layout)
    openapi = _openapi_channels(root)
    if requested_channel_id is not None:
        for channel in openapi:
            if channel.get("id") == requested_channel_id:
                return requested_channel_id, channel
        raise _ManifestUpdateError(
            f"Channel '{requested_channel_id}' is not an OpenAPI channel in the active manifest."
        )
    if not openapi:
        raise _ManifestUpdateError("Active manifest has no OpenAPI channel to update.")
    if len(openapi) > 1:
        ids = ", ".join(str(ch.get("id", "<unknown>")) for ch in openapi)
        raise _ManifestUpdateError(
            "Active manifest has multiple OpenAPI channels; pass --channel. "
            f"OpenAPI channels: {ids}"
        )
    channel_id = openapi[0].get("id")
    if not isinstance(channel_id, str) or not channel_id:
        raise _ManifestUpdateError("Selected OpenAPI channel has no valid id.")
    return channel_id, openapi[0]


def _update_active_manifest_channel(
    layout: StateDirLayout,
    *,
    channel_id: str,
    scope: str,
    issuer: str | None,
) -> tuple[dict[str, str | None], dict[str, str | None]]:
    raw, root = _read_active_manifest_document(layout)
    channel = _find_channel(root, channel_id)
    if str(channel.get("channel")) != "openapi":
        raise _ManifestUpdateError(
            f"Channel '{channel_id}' is not an OpenAPI channel; refusing to update it."
        )

    inbound = _ensure_inbound_security(channel)
    old = {
        "scope": _string_or_none(channel.get("scope")),
        "issuer": _string_or_none(inbound.get("issuer")),
    }
    channel["scope"] = scope
    if issuer is not None:
        inbound["issuer"] = issuer
    new = {
        "scope": _string_or_none(channel.get("scope")),
        "issuer": _string_or_none(inbound.get("issuer")),
    }

    rendered = yaml.safe_dump(raw, sort_keys=False, allow_unicode=False)
    _validate_manifest_source(rendered)
    _write_active_manifest_atomically(layout.active_yaml, rendered)
    return old, new


def _find_channel(root: dict[str, Any], channel_id: str) -> dict[str, Any]:
    channels = root.get("channels")
    if not isinstance(channels, list):
        raise _ManifestUpdateError("Active manifest has no channels list.")
    for channel in channels:
        if isinstance(channel, dict) and channel.get("id") == channel_id:
            return channel
    raise _ManifestUpdateError(f"Channel '{channel_id}' is not present in the active manifest.")


def _ensure_inbound_security(channel: dict[str, Any]) -> dict[str, Any]:
    security = channel.get("security")
    if security is None:
        security = {}
        channel["security"] = security
    if not isinstance(security, dict):
        raise _ManifestUpdateError("Selected channel security block must be a mapping.")
    inbound = security.get("inbound")
    if inbound is None:
        inbound = {}
        security["inbound"] = inbound
    if not isinstance(inbound, dict):
        raise _ManifestUpdateError("Selected channel security.inbound block must be a mapping.")
    return inbound


def _validate_manifest_source(source: str) -> None:
    try:
        manifest = load_manifest_from_string(source, format=ManifestFormat.YAML)
    except (ManifestLoadError, ValidationError) as exc:
        raise _ManifestUpdateError(
            f"Updated manifest failed schema validation; active manifest was not changed: {exc}"
        ) from exc
    violations = check_invariants(manifest)
    errors = [v for v in violations if v.severity == InvariantSeverity.ERROR]
    if errors:
        details = "; ".join(f"{err.code} {err.message}" for err in errors)
        raise _ManifestUpdateError(
            "Updated manifest failed invariant validation; active manifest was not changed: "
            f"{details}"
        )


def _write_active_manifest_atomically(path: Path, source: str) -> None:
    with tempfile.NamedTemporaryFile(
        "w",
        encoding="utf-8",
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as fh:
        tmp_path = Path(fh.name)
        fh.write(source)
    try:
        tmp_path.replace(path)
    except OSError as exc:
        tmp_path.unlink(missing_ok=True)
        raise _ManifestUpdateError(f"Cannot replace active manifest: {exc}") from exc


def _normalize_scope(scope: str) -> str:
    parsed = urlparse(scope)
    if parsed.scheme in {"http", "https"}:
        base = _normalize_url(scope, require_https=False)
        return f"{base}/"
    return scope


def _normalize_public_base_url(url: str) -> str:
    return _normalize_url(url, require_https=True)


def _normalize_url(url: str, *, require_https: bool) -> str:
    parsed = urlparse(url.strip())
    if require_https and parsed.scheme != "https":
        raise _ManifestUpdateError("Public tunnel URL must be an HTTPS URL.")
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise _ManifestUpdateError(f"Invalid URL: {url!r}")
    path = parsed.path.rstrip("/")
    return urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))


def _resolve_public_url_issuer(
    *,
    requested: str,
    old_scope: str,
    new_base_url: str,
    channel: dict[str, Any],
) -> str | None:
    if requested != "same":
        return requested
    inbound = _inbound_security(channel)
    old_issuer = inbound.get("issuer") if inbound is not None else None
    if not isinstance(old_issuer, str):
        return None
    try:
        normalized_old_issuer = _normalize_url(old_issuer, require_https=False)
        normalized_old_scope = _normalize_url(old_scope, require_https=False)
    except _ManifestUpdateError:
        return None
    if normalized_old_issuer == normalized_old_scope:
        return new_base_url
    return None


def _inbound_security(channel: dict[str, Any]) -> dict[str, Any] | None:
    security = channel.get("security")
    if not isinstance(security, dict):
        return None
    inbound = security.get("inbound")
    if not isinstance(inbound, dict):
        return None
    return inbound


def _string_or_none(value: Any) -> str | None:  # noqa: ANN401
    return value if isinstance(value, str) else None


def _print_update_summary(
    layout: StateDirLayout,
    channel_id: str,
    old: dict[str, str | None],
    new: dict[str, str | None],
) -> None:
    print(f"Updated active manifest: {layout.active_yaml}")
    print(f"Channel: {channel_id}")
    print(f"Scope:  {old['scope'] or '<unset>'} -> {new['scope'] or '<unset>'}")
    if old["issuer"] == new["issuer"]:
        print(f"Issuer: {new['issuer'] or '<unset>'} (unchanged)")
    else:
        print(f"Issuer: {old['issuer'] or '<unset>'} -> {new['issuer'] or '<unset>'}")


def _restart_daemon_if_running(layout: StateDirLayout, public_url: str) -> int:
    if not _daemon_alive(layout):
        print("No running daemon to restart.")
        print("Restart or reload the serving process if it loaded the manifest at startup.")
        return 0

    from p3394.cli.operator.lifecycle_cmd import cmd_start, cmd_stop

    stop_rc = cmd_stop(argparse.Namespace(force=False))
    if stop_rc != 0:
        return stop_rc
    return cmd_start(
        argparse.Namespace(
            host="127.0.0.1",
            port=8080,
            public_url=public_url,
            enable_elevation=False,
        )
    )
