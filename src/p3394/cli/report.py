"""Structured report model and renderers for ``fone manifest validate``.

# Spec: specs/01-agent-manifest.md, specs/06-conformance-levels.md
# Plan: plan/phase-02-manifest.md §5.4 (sub-agent 2.4)

Design decisions (from plan/phase-02-manifest.md §3):
  A1:  ManifestValidationReport is a Pydantic v2 BaseModel (extra="forbid").
  A7:  One subcommand, two output modes: human (TTY-colourised) and --json
       (stable, machine-readable).  Both print to stdout.
  A10: Imports only from stdlib, pydantic, p3394.conformance.*, p3394.manifest.*.

Stability contract:
  ManifestValidationReport.schema_version == "1.0.0".  Fields MUST NOT be
  removed without bumping schema_version.  Phase 9's conformance harness shells
  out to ``fone manifest validate --json`` and parses this object.
"""

from __future__ import annotations

import json
import sys
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from p3394.conformance.declaration import ConformanceDeclaration
from p3394.manifest.invariants import InvariantSeverity, InvariantViolation

__all__ = [
    "ReportOutcome",
    "ManifestValidationReport",
    "render_human",
    "render_json",
]

# ---------------------------------------------------------------------------
# ANSI colour codes (terminal only)
# ---------------------------------------------------------------------------

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_RED = "\033[31m"
_ANSI_YELLOW = "\033[33m"
_ANSI_GREEN = "\033[32m"
_ANSI_CYAN = "\033[36m"


def _color(text: str, code: str, enabled: bool) -> str:
    """Wrap *text* in an ANSI escape code when *enabled*.

    Args:
        text:    The string to colour.
        code:    An ANSI escape sequence (e.g. ``\\033[31m``).
        enabled: When False the text is returned unchanged.

    Returns:
        Coloured or plain text string.
    """
    if not enabled:
        return text
    return f"{code}{text}{_ANSI_RESET}"


# ---------------------------------------------------------------------------
# Report types
# ---------------------------------------------------------------------------


class ReportOutcome(StrEnum):
    """Outcome of a manifest validation run.

    PASS means the manifest parsed successfully and passed all invariant checks
    (possibly with warnings, unless --strict was used).
    FAIL means at least one invariant violation caused an error (or a warning
    was promoted to an error by --strict).
    """

    PASS = "pass"
    FAIL = "fail"


class ManifestValidationReport(BaseModel):
    """Structured report emitted by ``fone manifest validate --json``.

    Stable contract — Phase 9's conformance harness shells out to this CLI
    and parses the JSON.  Fields MUST NOT be removed without a schema_version
    bump.

    Spec: plan/phase-02-manifest.md §5.4, A7.
    """

    model_config = ConfigDict(extra="forbid")

    manifest_path: str
    outcome: ReportOutcome
    violations: list[InvariantViolation]
    conformance: ConformanceDeclaration | None = None  # None when parse failed
    missing_sections_for_declared_level: list[str] = Field(default_factory=list)
    schema_version: Literal["1.0.0"] = "1.0.0"


# ---------------------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------------------


def render_json(report: ManifestValidationReport) -> str:
    """Render *report* as a stable JSON string.

    Output is canonical: sorted keys, 2-space indent, terminated by a newline.
    No ANSI codes are ever included — this is a machine-readable format.

    Args:
        report: The ManifestValidationReport to serialise.

    Returns:
        JSON string terminated with a newline character.
    """
    return json.dumps(report.model_dump(mode="json"), sort_keys=True, indent=2) + "\n"


def render_human(report: ManifestValidationReport) -> str:
    """Render *report* as a human-readable summary.

    Colourised when ``sys.stdout.isatty()`` is True; plain ASCII otherwise.

    Format:
      - Header:  path, outcome, declared conformance level.
      - Table:   one row per violation (code | severity | spec citation |
                 pointer | message).
      - Trailer: missing sections if any.

    Args:
        report: The ManifestValidationReport to render.

    Returns:
        Multi-line string (no trailing newline beyond the last section).
    """
    tty = sys.stdout.isatty()
    lines: list[str] = []

    # ---- header -------------------------------------------------------------
    if report.outcome == ReportOutcome.PASS:
        outcome_str = _color("PASS", _ANSI_GREEN + _ANSI_BOLD, tty)
    else:
        outcome_str = _color("FAIL", _ANSI_RED + _ANSI_BOLD, tty)

    path_str = _color(report.manifest_path, _ANSI_CYAN, tty)
    lines.append(f"manifest validate {path_str}")
    lines.append(f"Outcome : {outcome_str}")

    if report.conformance is not None:
        level_name = report.conformance.p3394_level.name.capitalize()
        lines.append(f"Level   : {level_name} (P3394 {report.conformance.p3394_version})")
    else:
        lines.append("Level   : unknown (parse failed)")

    # ---- violations table ---------------------------------------------------
    if report.violations:
        lines.append("")
        # Column widths (fixed to keep output deterministic across platforms)
        lines.append(
            _color(
                f"{'Code':<12} {'Severity':<10} {'Citation':<28} {'Pointer':<32} Message",
                _ANSI_BOLD,
                tty,
            )
        )
        lines.append("-" * 100)
        for v in report.violations:
            if v.severity == InvariantSeverity.ERROR:
                sev_str = _color(v.severity.value.upper(), _ANSI_RED, tty)
            else:
                sev_str = _color(v.severity.value.upper(), _ANSI_YELLOW, tty)

            # truncate long fields to keep the table tidy
            citation = v.spec_citation[:26] if len(v.spec_citation) > 26 else v.spec_citation
            pointer = v.json_pointer[:30] if len(v.json_pointer) > 30 else v.json_pointer
            lines.append(f"{v.code:<12} {sev_str:<10} {citation:<28} {pointer:<32} {v.message}")
    else:
        lines.append("")
        lines.append("No violations found.")

    # ---- missing sections trailer -------------------------------------------
    if report.missing_sections_for_declared_level:
        lines.append("")
        missing_str = ", ".join(report.missing_sections_for_declared_level)
        lines.append(
            _color(
                f"Missing sections for declared level: {missing_str}",
                _ANSI_YELLOW,
                tty,
            )
        )

    return "\n".join(lines)
