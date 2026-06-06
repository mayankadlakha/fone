"""``fone discover <url>`` (Phase 11 §6.9).

GET ``<url>/.well-known/p3394-manifest``, validate the response, print a
human-readable summary, and cache the manifest to ``.p3394/peers/<host>.yaml``.

Plan: plan/phase-11-operator-loop.md §6.9 / A14.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

import httpx
import yaml
from pydantic import ValidationError

from p3394.manifest import AgentManifest
from p3394.manifest.invariants import InvariantSeverity, check_invariants
from p3394.operator.state_dir import ensure_state_dir

__all__ = ["register"]


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    """Register ``discover`` onto the top-level subparsers."""
    parser = subparsers.add_parser(
        "discover",
        help="GET <url>/.well-known/p3394-manifest, validate, summarise, cache.",
        description=(
            "Fetch a peer agent's manifest from "
            "<url>/.well-known/p3394-manifest, validate it against the "
            "manifest schema and invariant checks, print a single-screen "
            "summary (agent ID, conformance level, channels, capabilities), "
            "and cache the manifest under .p3394/peers/<host>.yaml for later "
            "reference.\n\n"
            "Exit codes:\n"
            "  0  Manifest fetched, validated, and cached.\n"
            "  1  Network error, non-2xx response, or schema / invariant failure."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "url",
        metavar="<url>",
        help="Peer agent base URL (the /.well-known/p3394-manifest path is appended).",
    )
    parser.set_defaults(func=cmd_discover)


def cmd_discover(args: argparse.Namespace) -> int:
    """Implementation for ``fone discover``."""
    base_url = args.url.rstrip("/")
    well_known = f"{base_url}/.well-known/p3394-manifest"
    try:
        response = httpx.get(well_known, timeout=10.0)
    except httpx.RequestError as exc:
        print(f"discover: request failed: {exc}", file=sys.stderr)
        return 1
    if response.status_code // 100 != 2:
        print(
            f"discover: GET {well_known} returned HTTP {response.status_code}",
            file=sys.stderr,
        )
        return 1

    raw_text = response.text
    try:
        raw = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        print(f"discover: response is not valid YAML/JSON: {exc}", file=sys.stderr)
        return 1
    manifest_raw = _manifest_payload(raw)
    try:
        manifest = AgentManifest.model_validate(manifest_raw)
    except ValidationError as exc:
        print(f"discover: manifest failed schema validation: {exc}", file=sys.stderr)
        return 1
    violations = check_invariants(manifest)
    errors = [v for v in violations if v.severity == InvariantSeverity.ERROR]
    if errors:
        for error in errors:
            print(f"error: {error.code} {error.message}", file=sys.stderr)
        return 1

    layout = ensure_state_dir(Path.cwd())
    host_part = urlparse(args.url).hostname or "unknown-host"
    safe_host = re.sub(r"[^A-Za-z0-9._-]+", "_", host_part)
    cache_path = layout.peers / f"{safe_host}.yaml"
    cache_body = yaml.safe_dump(
        manifest.model_dump(mode="json", by_alias=True, exclude_none=True),
        allow_unicode=True,
        sort_keys=False,
    )
    cache_path.write_text(cache_body, encoding="utf-8")

    print(_summarise(manifest, base_url, cache_path))
    return 0


def _manifest_payload(raw: object) -> object:
    """Return the manifest object from raw or wrapped discovery responses."""
    if isinstance(raw, dict) and isinstance(raw.get("manifest"), dict):
        return raw["manifest"]
    return raw


def _summarise(manifest: AgentManifest, base_url: str, cache_path: Path) -> str:
    """Return a human-friendly summary block."""
    declarations = manifest.capability.declarations if manifest.capability else []
    decl_names = [getattr(d, "name", str(d)) for d in declarations]
    lines = [f"Discovered manifest from {base_url}"]
    lines.append(f"  Agent ID:   {manifest.channels[0].id if manifest.channels else '<none>'}")
    if manifest.conformance is not None:
        level = getattr(manifest.conformance, "p3394_level", None) or "<unset>"
        lines.append(f"  Conformance: {level}")
    lines.append(f"  Channels:    {len(manifest.channels)}")
    for ch in manifest.channels:
        lines.append(f"    - {ch.channel}: {ch.scope}")
    lines.append(f"  Capabilities: {', '.join(decl_names) if decl_names else '<none>'}")
    lines.append(f"  Cached:      {cache_path}")
    return "\n".join(lines)
