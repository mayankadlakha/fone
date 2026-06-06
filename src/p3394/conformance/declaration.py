"""Conformance-declaration parser for P3394 v0.9.0 agents.

Spec: specs/06-conformance-levels.md — Conformance Declaration (Required Fields,
Optional Fields, Rules and Invariants).
Plan: plan/phase-02-manifest.md §5.3 (sub-agent 2.3).

This module is Phase 2's deliverable.  It reads a manifest's conformance block
and exposes the declaration as a typed, Phase 9-consumable object.

Design decisions (from plan/phase-02-manifest.md §3):
  A1:  Pydantic v2; JSON Schema emitted via model_json_schema(mode="validation").
  A6:  ConformanceDeclaration / ConformanceThisAgent / ConformanceLevel are
       first-class models separable from the full manifest schema.
  A7:  extra="forbid" on every model.
  A10: Imports only from stdlib, pydantic, p3394.manifest.models.  Does NOT
       import from p3394.manifest.invariants, p3394.manifest.loader,
       p3394.cli, or p3394.conformance in any other form.
  A11: Phase 9 harness (R1.x/R2.x/R3.x checkers) is NOT a Phase 2 deliverable.
       Do not add harness.py or any R-check logic here.

Invariants enforced (shape only; cumulative-level presence rules are 2.2's job):
  1. p3394_level in {1, 2, 3}       -- enforced by ConformanceLevel IntEnum.
  2. p3394_version matches semver    -- enforced by _validate_semver field_validator.
  3. normative_interface == "handle_message" -- enforced by Literal["handle_message"].
  4. this_agent.level, when present, is in {1, 2, 3} -- enforced by the IntEnum.
  5. this_agent.validated_at, when present, is ISO 8601 -- Pydantic datetime default.

NOT this module's job:
  - Cumulative-level presence rules (M-400..M-407-W) -- that is 2.2's invariant.
  - this_agent.level <= p3394_level (M-406)          -- also 2.2.
  - R1.x / R2.x / R3.x testable checks               -- Phase 9.
"""

from __future__ import annotations

import re
from datetime import datetime
from enum import IntEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator

from p3394.manifest.models import AgentManifest, missing_sections

__all__ = [
    "ConformanceLevel",
    "ConformanceThisAgent",
    "ConformanceDeclaration",
    "missing_for_level",
]

# ---------------------------------------------------------------------------
# Semver pattern (also enforced in ConformanceBlock in manifest/models.py,
# but re-stated here so this module is self-contained for Phase 9).
# ---------------------------------------------------------------------------

_SEMVER_RE: re.Pattern[str] = re.compile(r"^\d+\.\d+\.\d+$")


# ---------------------------------------------------------------------------
# ConformanceLevel — the three-tier enum from Section 6
# ---------------------------------------------------------------------------


class ConformanceLevel(IntEnum):
    """Normalised conformance levels for P3394 v0.9.0.

    Spec: specs/06-conformance-levels.md §Conformance Levels overview.

    Values:
        MINIMAL  (1): handle_message + 1 adapter + manifest + UMF.
        STANDARD (2): MINIMAL + session support + semantic-block constraints
                      + 2+ channels + 2+ relationships.
        ADVANCED (3): STANDARD + security-context policy + extension profiles
                      + delegation chain tracking.
    """

    MINIMAL = 1
    STANDARD = 2
    ADVANCED = 3


# ---------------------------------------------------------------------------
# ConformanceThisAgent — optional deployment-specific attestation block
# ---------------------------------------------------------------------------


class ConformanceThisAgent(BaseModel):
    """Deployment-specific conformance attestation details.

    Spec: specs/06-conformance-levels.md Optional Fields — this_agent.

    All four fields are optional.  When validated_at is provided it MUST be a
    valid ISO 8601 datetime (Pydantic's default datetime parser enforces this).
    When level is provided it MUST be a legal ConformanceLevel value (1–3);
    whether it is <= the declaration's p3394_level is checked by sub-agent 2.2
    (invariant M-406), not here.
    """

    model_config = ConfigDict(extra="forbid")

    level: ConformanceLevel | None = None
    validated_at: datetime | None = None
    validated_by: str | None = None
    evidence_url: str | None = None


# ---------------------------------------------------------------------------
# ConformanceDeclaration — the Phase 9-consumable conformance view
# ---------------------------------------------------------------------------


class ConformanceDeclaration(BaseModel):
    """Phase 9-consumable view of a manifest's conformance block.

    Parsing this object is Phase 2's job.
    Executing R1.x/R2.x/R3.x checks against a running agent is Phase 9's.

    Spec: specs/06-conformance-levels.md — Conformance Declaration Required
    and Optional Fields.

    Required fields:
        p3394_level:          Declared conformance level (1, 2, or 3).
        p3394_version:        Declared spec version — must match semver.
        normative_interface:  MUST be "handle_message" (Literal enforces this).

    Optional field:
        this_agent:  Deployment-specific attestation; may be None.
    """

    model_config = ConfigDict(extra="forbid")

    p3394_level: ConformanceLevel
    p3394_version: str  # validated below: must match ^\d+\.\d+\.\d+$
    normative_interface: Literal["handle_message"]
    this_agent: ConformanceThisAgent | None = None

    @field_validator("p3394_version", mode="after")
    @classmethod
    def _validate_semver(cls, v: str) -> str:
        """Enforce semver shape on p3394_version.

        The spec requires a three-part version string.  Phase 9 may tighten
        this to a known-version allowlist; Phase 2 only checks the shape.
        """
        if not _SEMVER_RE.match(v):
            raise ValueError(f"p3394_version must match \\d+\\.\\d+\\.\\d+ (semver); got: {v!r}")
        return v

    @classmethod
    def from_manifest(cls, manifest: AgentManifest) -> ConformanceDeclaration:
        """Rebuild a ConformanceDeclaration from a loaded AgentManifest.

        This is the primary integration point for Phase 9 and the CLI report
        (sub-agent 2.4).  It reads the manifest's conformance block and
        constructs a strongly-typed declaration object.

        The manifest's ConformanceThisAgent uses str | None for validated_at
        (YAML manifests store it as a string) and int | None for level.  We
        re-validate here so the richer types (datetime, ConformanceLevel) are
        enforced — any manifest that passes sub-agent 2.1's parsing will also
        pass this conversion.

        Args:
            manifest: A fully-parsed AgentManifest instance.

        Returns:
            A ConformanceDeclaration instance populated from the manifest's
            conformance block.
        """
        block = manifest.conformance
        this_agent: ConformanceThisAgent | None = None
        if block.this_agent is not None:
            raw = block.this_agent
            this_agent = ConformanceThisAgent(
                level=(ConformanceLevel(raw.level) if raw.level is not None else None),
                # manifest model stores validated_at as str; re-parse to datetime
                validated_at=(
                    datetime.fromisoformat(raw.validated_at)
                    if raw.validated_at is not None
                    else None
                ),
                validated_by=raw.validated_by,
                evidence_url=raw.evidence_url,
            )
        return cls(
            p3394_level=ConformanceLevel(block.p3394_level),
            p3394_version=block.p3394_version,
            normative_interface=block.normative_interface,
            this_agent=this_agent,
        )


# ---------------------------------------------------------------------------
# missing_for_level — presence-of-section audit (not a conformance check)
# ---------------------------------------------------------------------------


def missing_for_level(
    manifest: AgentManifest,
    level: ConformanceLevel,
) -> list[str]:
    """Return manifest section names required by *level* but absent.

    This is NOT a conformance check.  It is a presence-of-section audit that
    the CLI report (sub-agent 2.4) can cite in its human-readable header, and
    that Phase 9 can consult before running R-level checks.

    Thin wrapper around ``p3394.manifest.models.missing_sections``.  Both
    sub-agent 2.2 (which emits structured InvariantViolation records) and
    sub-agent 2.3 (this module) use the same underlying predicate so the logic
    is defined exactly once.

    Args:
        manifest: A fully-parsed AgentManifest instance.
        level:    The ConformanceLevel to audit against.

    Returns:
        Sorted list of manifest field names that are required by *level* but
        are None (absent) in the manifest.  Empty list means all required
        sections are present.
    """
    return missing_sections(manifest, int(level))
