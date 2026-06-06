"""``fone manifest`` subcommand group.

# Spec: specs/01-agent-manifest.md
# Plan: plan/phase-02-manifest.md §5.4 (sub-agent 2.4)

Design decisions (from plan/phase-02-manifest.md §3):
  A7:  CLI contract: exit 0 = pass, exit 1 = validation failure, exit 2 = I/O
       or parse failure.  Both human and --json output go to stdout; exit-2
       errors go to stderr.
  A8:  Manifest loading is synchronous.
  A10: Imports only from stdlib, pydantic, p3394.manifest.*, p3394.conformance.*,
       p3394.cli.report.

CLI contract (§5.4 A7):
  fone manifest validate <path> [--json] [--strict] [--format yaml|json]

  --json   Emit ManifestValidationReport JSON to stdout instead of human report.
  --strict Promote WARNING-severity violations to outcome=FAIL (exit 1).
  --format Force the loader's format rather than sniffing the extension.

Exit codes:
  0  Manifest parsed and passed all invariants (warnings OK unless --strict).
  1  Parsed but ≥1 invariant violation caused failure.
  2  Could not be read or parsed (I/O or YAML/JSON syntax error).
"""

from __future__ import annotations

import argparse
import contextlib
import sys
from collections.abc import Callable
from pathlib import Path

from pydantic import ValidationError

from p3394.cli.report import ManifestValidationReport, ReportOutcome, render_human, render_json
from p3394.conformance.declaration import ConformanceDeclaration, missing_for_level
from p3394.manifest.invariants import InvariantSeverity, check_invariants
from p3394.manifest.loader import ManifestFormat, ManifestLoadError, load_manifest

__all__ = [
    "register",
    "validate",
]


# ---------------------------------------------------------------------------
# Subparser registration
# ---------------------------------------------------------------------------


def register(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    *,
    extend: Callable[[argparse._SubParsersAction[argparse.ArgumentParser]], None] | None = None,
) -> None:
    """Register the ``manifest`` subcommand group onto *subparsers*.

    Adds:
      manifest          — group (no-op if invoked directly)
      manifest validate — the primary validation subcommand

    Args:
        subparsers: The ``_SubParsersAction`` returned by
            ``ArgumentParser.add_subparsers()``.
        extend: Optional callback invoked with the inner manifest
            subparsers action so other phases (e.g. Phase 11 operator-loop)
            can attach sibling verbs without modifying this module's
            primary surface.
    """
    manifest_parser = subparsers.add_parser(
        "manifest",
        help="Commands for working with agent manifests.",
        description=(
            "Agent manifest commands.\n"
            "Validate a manifest, or load / inspect / unload an active manifest "
            "for the operator-loop daemon."
        ),
    )
    manifest_sub = manifest_parser.add_subparsers(
        dest="manifest_action",
        metavar="<action>",
    )
    # Default: print help when 'manifest' is called without a subcommand
    manifest_parser.set_defaults(func=_manifest_help(manifest_parser))

    # manifest validate
    validate_parser = manifest_sub.add_parser(
        "validate",
        help="Validate a manifest file.",
        description=(
            "Load an agent manifest from disk and statically validate it "
            "against the schema and invariant checks.\n\n"
            "Exit codes:\n"
            "  0  Manifest passed all invariants.\n"
            "  1  One or more invariant violations found.\n"
            "  2  File could not be read or parsed."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    validate_parser.add_argument(
        "path",
        metavar="<path>",
        help="Path to the manifest file (.yaml, .yml, or .json).",
    )
    validate_parser.add_argument(
        "--json",
        dest="json",
        action="store_true",
        default=False,
        help="Emit a machine-readable ManifestValidationReport JSON instead of the human report.",
    )
    validate_parser.add_argument(
        "--strict",
        dest="strict",
        action="store_true",
        default=False,
        help="Treat WARNING-severity violations as errors (promotes outcome to FAIL).",
    )
    validate_parser.add_argument(
        "--format",
        dest="format",
        choices=["yaml", "json"],
        default=None,
        metavar="yaml|json",
        help=(
            "Force the file format instead of sniffing from the extension. "
            "Required when the file has an unrecognised extension."
        ),
    )
    validate_parser.set_defaults(func=validate)

    if extend is not None:
        extend(manifest_sub)


class _ManifestHelpAction:
    """Fallback handler: print the manifest subparser's help and exit 0."""

    def __init__(self, parser: argparse.ArgumentParser) -> None:
        self._parser = parser

    def __call__(self, args: argparse.Namespace) -> int:  # pragma: no cover
        self._parser.print_help()
        return 0


def _manifest_help(parser: argparse.ArgumentParser) -> _ManifestHelpAction:
    """Return a callable that prints *parser*'s help and exits 0."""
    return _ManifestHelpAction(parser)


# ---------------------------------------------------------------------------
# validate command
# ---------------------------------------------------------------------------


def validate(args: argparse.Namespace) -> int:
    """Execute ``manifest validate``.

    Performs the full validation pipeline:
      1. load_manifest(path, format) — ManifestLoadError → exit 2.
      2. check_invariants(manifest)
      3. ConformanceDeclaration.from_manifest(manifest)
      4. missing_for_level(manifest, declaration.p3394_level)
      5. Build ManifestValidationReport (outcome depends on violations + --strict).
      6. Render and print the report.
      7. Return exit code (0 = pass, 1 = fail, 2 = I/O error).

    Args:
        args: Parsed CLI namespace.  Expected attributes:
            path (str), json (bool), strict (bool), format (str | None).

    Returns:
        Integer exit code (0, 1, or 2).
    """
    path = Path(args.path)

    # Step 1: resolve format override
    fmt: ManifestFormat | None = None
    if args.format is not None:
        fmt = ManifestFormat(args.format)

    # Step 2: load the manifest
    # ManifestLoadError wraps both I/O failures (OSError, FileNotFoundError) and
    # YAML/JSON parse errors, so a single except clause covers all exit-2 cases.
    # ValidationError is raised by Pydantic when the document is structurally
    # invalid (wrong types, extra fields, etc.); it also produces exit 2.
    try:
        manifest = load_manifest(path, format=fmt)
    except ManifestLoadError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except ValidationError as exc:
        print(f"manifest validate: schema validation error in {path}:\n{exc}", file=sys.stderr)
        return 2

    # Step 3: run invariant checks
    violations = check_invariants(manifest)

    # Step 4: build conformance declaration (best-effort; may fail if the
    # conformance block itself is malformed, but that would have been caught
    # by Pydantic during load — so this should always succeed here)
    declaration: ConformanceDeclaration | None = None
    with contextlib.suppress(ValidationError, ValueError):
        declaration = ConformanceDeclaration.from_manifest(manifest)

    # Step 5: compute missing sections
    missing: list[str] = []
    if declaration is not None:
        missing = missing_for_level(manifest, declaration.p3394_level)

    # Step 6: determine outcome
    has_error = any(v.severity == InvariantSeverity.ERROR for v in violations)
    has_warning = any(v.severity == InvariantSeverity.WARNING for v in violations)
    outcome = (
        ReportOutcome.FAIL if has_error or (args.strict and has_warning) else ReportOutcome.PASS
    )

    # Step 7: build report
    report = ManifestValidationReport(
        manifest_path=str(path),
        outcome=outcome,
        violations=violations,
        conformance=declaration,
        missing_sections_for_declared_level=missing,
    )

    # Step 8: render and print
    if args.json:
        print(render_json(report), end="")
    else:
        print(render_human(report))

    # Step 9: return exit code
    return 0 if outcome == ReportOutcome.PASS else 1
