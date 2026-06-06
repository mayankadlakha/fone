"""CLI verb inner async entry point for ``fone conform``.

# Spec: specs/06-conformance-levels.md
# Plan: plan/phase-09-conformance-harness.md §5.6, §1 Objective, A26

This module is the *async core* of the ``conform`` CLI verb.  The thin
synchronous wrapper (``src/p3394/cli/conform_cmd.py``) is the orchestrator's
post-merge task (§6 task 3–4).  This module is imported there; it does NOT
import from ``p3394.cli`` (A16: no upstream import from CLI layer).

A26: exactly ONE ``asyncio.run`` at the entry point.  The sync caller
(``conform_cmd.py``) calls ``asyncio.run(run_main(argv))``.  This module is
fully async-native; it does NOT call ``asyncio.run`` internally.

Exit codes (plan §1 Objective):
  0  — verified_level >= requested_level (conformant at requested or higher).
  1  — verified_level < requested_level (non-conformant; report written).
  2  — target unreachable / discovery failed.
  3  — CLI usage error.

Rendering (--json flag):
  JSON output: the full ``ConformanceReport`` JSON (via ``render_json``).
  Markdown output (default): compact human summary (via ``render_markdown``).
  When rendering Markdown without --json, the JSON is also written to a
  sidecar file in the system temp directory.

Runner stub path (plan §5.6 note):
  Because 9.4/9.5/9.6 are running in parallel and the runner's dispatch table
  is wired by the orchestrator post-merge (§6 task 1), ``run_main`` exercises
  the stub-runner path: the runner returns an ``ErrorDisposition`` with
  ``harness_dispatch_table_empty``.  Tests for ``run_main`` therefore assert
  stub-runner behaviour (exit code 2 for error disposition).  Post-merge
  wiring will flip to full conformance checking.

  Choice rationale: path (a) — stub-runner — is simpler and matches the
  pre-land contract; it avoids monkey-patching the runner for tests that
  would break if the dispatch table is later populated.  See stack post
  ST-038 for details.
"""

from __future__ import annotations

import argparse
import contextlib
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from p3394.conformance.declaration import ConformanceLevel
from p3394.conformance.harness.report import (
    ConformanceReport,
    ErrorDisposition,
    NonConformantDisposition,
    Status,
)
from p3394.conformance.harness.runner import ConformanceRunner
from p3394.conformance.harness.target import LocalManifestTarget, RemoteHttpTarget

__all__ = [
    "ConformArgs",
    "parse_argv",
    "render_json",
    "render_markdown",
    "run_main",
]

# ---------------------------------------------------------------------------
# Exit codes (plan §1 Objective).
# ---------------------------------------------------------------------------

_EXIT_CONFORMANT: int = 0
_EXIT_NON_CONFORMANT: int = 1
_EXIT_UNREACHABLE: int = 2
_EXIT_USAGE_ERROR: int = 3

_SIDECAR_DIR_NAME: str = "p3394-conformance-reports"

# ---------------------------------------------------------------------------
# ConformArgs dataclass — parsed CLI arguments.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ConformArgs:
    """Parsed arguments for the ``conform`` CLI verb."""

    target: str
    level: ConformanceLevel
    include_areas: list[str]
    exclude_areas: list[str]
    run_dynamic: bool
    output_json: bool
    bearer_token: str | None
    bearer_token_from: str | None
    mtls_cert: str | None
    mtls_key: str | None
    manifest_version: str | None


# ---------------------------------------------------------------------------
# Argument parser.
# ---------------------------------------------------------------------------

_LEVEL_CHOICES: dict[str, ConformanceLevel] = {
    "minimal": ConformanceLevel.MINIMAL,
    "standard": ConformanceLevel.STANDARD,
    "advanced": ConformanceLevel.ADVANCED,
}


def parse_argv(argv: list[str]) -> ConformArgs:
    """Parse CLI arguments for the ``conform`` verb.

    Args:
        argv: Argument list (without the program name or subcommand token).

    Returns:
        A ``ConformArgs`` dataclass.

    Raises:
        SystemExit(3): on usage error (argparse calls sys.exit).
    """
    parser = argparse.ArgumentParser(
        prog="fone conform",
        description=(
            "Verify the conformance of a local manifest or remote agent and "
            "emit a conformance report.\n\n"
            "Exit codes:\n"
            "  0  Conformant: verified_level >= --level.\n"
            "  1  Non-conformant: verified_level < --level.\n"
            "  2  Target unreachable or discovery failed.\n"
            "  3  CLI usage error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        exit_on_error=False,
    )
    parser.add_argument(
        "--target",
        required=True,
        metavar="PATH_OR_URL",
        help="Path to a local manifest YAML/JSON, or HTTP(S) URL of a remote agent.",
    )
    parser.add_argument(
        "--level",
        choices=list(_LEVEL_CHOICES.keys()),
        default="standard",
        help="Requested conformance level (default: standard).",
    )
    parser.add_argument(
        "--include-areas",
        nargs="*",
        metavar="AREA",
        default=[],
        help="Restrict checks to these §-areas (e.g. §1 §3).",
    )
    parser.add_argument(
        "--exclude-areas",
        nargs="*",
        metavar="AREA",
        default=[],
        help="Exclude these §-areas from the run.",
    )
    parser.add_argument(
        "--no-dynamic",
        action="store_true",
        default=False,
        help="Skip dynamic probes (static-only mode).",
    )
    parser.add_argument(
        "--json",
        dest="output_json",
        action="store_true",
        default=False,
        help="Print the ConformanceReport JSON to stdout.",
    )
    parser.add_argument(
        "--bearer-token",
        metavar="TOKEN",
        default=None,
        help="Bearer token for remote targets.",
    )
    parser.add_argument(
        "--bearer-token-from",
        metavar="ENV_VAR",
        default=None,
        help="Read bearer token from this environment variable.",
    )
    parser.add_argument(
        "--mtls-cert",
        metavar="PATH",
        default=None,
        help="Path to mTLS client certificate.",
    )
    parser.add_argument(
        "--mtls-key",
        metavar="PATH",
        default=None,
        help="Path to mTLS client private key.",
    )
    parser.add_argument(
        "--manifest-version",
        metavar="VERSION",
        default=None,
        help="Expected manifest version string (for remote target validation).",
    )

    try:
        ns = parser.parse_args(argv)
    except argparse.ArgumentError as exc:
        print(f"Usage error: {exc}", file=sys.stderr)
        sys.exit(_EXIT_USAGE_ERROR)

    return ConformArgs(
        target=ns.target,
        level=_LEVEL_CHOICES[ns.level],
        include_areas=ns.include_areas or [],
        exclude_areas=ns.exclude_areas or [],
        run_dynamic=not ns.no_dynamic,
        output_json=ns.output_json,
        bearer_token=ns.bearer_token,
        bearer_token_from=ns.bearer_token_from,
        mtls_cert=ns.mtls_cert,
        mtls_key=ns.mtls_key,
        manifest_version=ns.manifest_version,
    )


# ---------------------------------------------------------------------------
# Target construction helper.
# ---------------------------------------------------------------------------


def _build_target(args: ConformArgs) -> LocalManifestTarget | RemoteHttpTarget:
    """Construct the appropriate ConformanceTarget from parsed args.

    Local paths (not starting with http:// or https://) → LocalManifestTarget.
    Remote URLs (http:// or https://) → RemoteHttpTarget.
    """
    t = args.target
    if t.startswith("http://") or t.startswith("https://"):
        # Remote target — bearer token resolution.
        bearer: str | None = args.bearer_token
        if bearer is None and args.bearer_token_from is not None:
            import os

            bearer = os.environ.get(args.bearer_token_from)
        return RemoteHttpTarget(
            url=t,
            bearer_token=bearer,
        )
    else:
        return LocalManifestTarget(manifest_path=Path(t))


# ---------------------------------------------------------------------------
# Rendering helpers.
# ---------------------------------------------------------------------------


def render_json(report: ConformanceReport) -> str:
    """Serialize the report to a JSON string (canonical, sorted keys).

    Uses Pydantic v2's model_dump_json for deterministic serialisation
    (per ST-028: never .dict(); use model_dump_json).
    """
    return report.model_dump_json(indent=2)


def render_markdown(report: ConformanceReport) -> str:
    """Render the report as a human-readable Markdown summary.

    Includes:
      - Header with target, requested level, and timestamp.
      - Summary line (verified_level and disposition kind).
      - Per-area findings table (code, status, severity, summary).
      - Footer with claimed_level vs verified_level comparison.
    """
    lines: list[str] = []
    tm = report.target_metadata
    disp = report.disposition

    lines.append("# P3394 Conformance Report")
    lines.append("")
    lines.append(f"**Target:** `{tm.target_ref}`")
    req_level_str = f"{int(report.requested_level)} ({report.requested_level.name})"
    lines.append(f"**Requested Level:** {req_level_str}")
    lines.append(f"**Run At:** {tm.invoked_at.isoformat()}")
    lines.append("")

    # Disposition summary.
    if isinstance(disp, ErrorDisposition):
        lines.append("## Result: ERROR")
        lines.append("")
        lines.append(f"> {disp.message}")
    elif isinstance(disp, NonConformantDisposition):
        vl = int(disp.verified_level) if disp.verified_level is not None else "None"
        lines.append("## Result: NON-CONFORMANT")
        lines.append("")
        lines.append(f"> verified_level={vl}, failure_count={disp.failure_count}")
    else:
        # ConformantDisposition
        lines.append(f"## Result: CONFORMANT at Level {int(disp.level)} ({disp.level.name})")

    lines.append("")

    # Level comparison.
    claimed = int(report.claimed_level) if report.claimed_level is not None else "None"
    verified = int(report.verified_level) if report.verified_level is not None else "None"
    lines.append(f"| Claimed Level | Verified Level |\n| --- | --- |\n| {claimed} | {verified} |")
    lines.append("")

    # Findings table.
    lines.append("## Findings")
    lines.append("")
    lines.append("| Code | Status | Severity | Summary |")
    lines.append("| --- | --- | --- | --- |")
    for f in report.findings:
        status_icon = {
            Status.PASS: "PASS",
            Status.FAIL: "FAIL",
            Status.SKIP: "SKIP",
            Status.ERROR: "ERROR",
        }.get(f.status, f.status)
        summary = f.summary.replace("|", "\\|")
        lines.append(f"| `{f.code}` | {status_icon} | {f.severity} | {summary} |")

    lines.append("")
    lines.append(f"*Report schema version: {report.report_schema_version}*")
    lines.append(f"*Harness version: {tm.harness_version}*")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Exit code computation.
# ---------------------------------------------------------------------------


def _exit_code_for(report: ConformanceReport) -> int:
    """Compute the exit code from the report.

    Per plan §1:
      0 — verified_level >= requested_level.
      1 — verified_level < requested_level (non-conformant).
      2 — error_during_verification.
    """
    disp = report.disposition
    if isinstance(disp, ErrorDisposition):
        return _EXIT_UNREACHABLE
    if isinstance(disp, NonConformantDisposition):
        # Non-conformant could mean verified < requested OR None.
        vl = disp.verified_level
        if vl is None or vl < report.requested_level:
            return _EXIT_NON_CONFORMANT
        # verified >= requested → conformant at this level.
        return _EXIT_CONFORMANT
    # ConformantDisposition
    if report.verified_level is not None and report.verified_level >= report.requested_level:
        return _EXIT_CONFORMANT
    return _EXIT_NON_CONFORMANT


# ---------------------------------------------------------------------------
# Main async entry point.
# ---------------------------------------------------------------------------


async def run_main(argv: list[str]) -> int:
    """Parse argv, construct target, run runner, render and output report.

    A26: this function is called from within a single ``asyncio.run`` at the
    CLI entry point.  It does NOT call ``asyncio.run`` itself.

    Args:
        argv: Argument list (without program name or subcommand token).

    Returns:
        Exit code (0, 1, 2, or 3).
    """
    # Parse args.
    try:
        args = parse_argv(argv)
    except SystemExit as exc:
        return _EXIT_USAGE_ERROR if exc.code != 0 else 0

    # Construct target.
    try:
        target = _build_target(args)
    except Exception as exc:
        print(f"Error: cannot construct target: {exc}", file=sys.stderr)
        return _EXIT_UNREACHABLE

    # Run the runner.
    runner = ConformanceRunner()
    try:
        report = await runner.run(
            target,
            args.level,
            include_areas=args.include_areas or None,
            exclude_areas=args.exclude_areas or None,
            run_dynamic=args.run_dynamic,
        )
    except Exception as exc:
        print(f"Error: runner raised: {exc}", file=sys.stderr)
        return _EXIT_UNREACHABLE
    finally:
        with contextlib.suppress(Exception):
            await target.close()

    # Compute exit code.
    exit_code = _exit_code_for(report)

    # Render and output.
    if args.output_json:
        print(render_json(report))
    else:
        print(render_markdown(report))
        # Write JSON sidecar.
        ts = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%SZ")
        sidecar_dir = Path(tempfile.gettempdir()) / _SIDECAR_DIR_NAME
        sidecar = sidecar_dir / f"conformance-report-{ts}.json"
        try:
            sidecar_dir.mkdir(parents=True, exist_ok=True)
            sidecar.write_text(render_json(report), encoding="utf-8")
            print(f"\nJSON report written to: {sidecar}", file=sys.stderr)
        except OSError:
            pass

    return exit_code
