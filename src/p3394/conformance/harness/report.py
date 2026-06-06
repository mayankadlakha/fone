"""Phase 9 conformance-report data shapes.

# Spec: specs/06-conformance-levels.md
# Plan: plan/phase-09-conformance-harness.md §3 (A1, A5, A10, A13, A20, A21, A22, A28)

Pydantic v2 models (frozen, ``extra="forbid"``) capturing the harness's
output: per-requirement findings, structured evidence, target metadata,
and the final disposition.

This module is orchestrator-pre-landed.  Sub-agents 9.1..9.6 import the
typed shapes; they do not modify this file.

Design constraints inherited from prior phases:
  A1   — Pydantic v2 is the single source of truth.
  A5   — public surface is requirement-keyed (R-codes), flat list.
  A10  — every finding may carry a structured ``evidence`` payload typed
         by a discriminated union.
  A13  — ``code`` is the §6 R-code verbatim; sub-codes are dotted (e.g.
         ``R2.5/SBV-001``).
  A20  — ``verified_level`` is computed by 9.6, not by individual checkers.
  A21  — reports carry ``report_schema_version`` for forward compat.
  A22  — JSON Schema is exported from these models post-merge.
  A28  — ``target_metadata`` is the audit context for the report.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from p3394.conformance.declaration import ConformanceLevel

__all__ = [
    "Disposition",
    "ConformantDisposition",
    "NonConformantDisposition",
    "ErrorDisposition",
    "DispositionUnion",
    "Evidence",
    "ManifestSliceEvidence",
    "EnvelopeEvidence",
    "AuditEntryEvidence",
    "RelationshipMatrixEvidence",
    "ChannelProbeEvidence",
    "TextEvidence",
    "ProbeResult",
    "RequirementCode",
    "RequirementFinding",
    "Severity",
    "Status",
    "TargetKind",
    "TargetMetadata",
    "ConformanceReport",
    "REPORT_SCHEMA_VERSION",
]


# ---------------------------------------------------------------------------
# Schema-version pin (A21).
# ---------------------------------------------------------------------------

REPORT_SCHEMA_VERSION: str = "1.0"


# ---------------------------------------------------------------------------
# Enums.
# ---------------------------------------------------------------------------


class Status(StrEnum):
    """Per-requirement evaluation outcome."""

    PASS = "pass"
    FAIL = "fail"
    SKIP = "skip"
    ERROR = "error"


class Severity(StrEnum):
    """Severity classification for a finding.

    Spec mapping:
      INFO     — informational only (e.g., under-declaration is *safe*).
      WARNING  — soft non-conformance (e.g., a SHOULD violated).
      ERROR    — hard non-conformance (a MUST violated).
    """

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class TargetKind(StrEnum):
    """The kind of target the harness probed."""

    LOCAL_MANIFEST = "local_manifest"
    REMOTE_HTTP = "remote_http"


# ---------------------------------------------------------------------------
# RequirementCode — typed wrapper around the §6 R-codes.
# ---------------------------------------------------------------------------

# Codes look like:
#   R0
#   R1.1, R1.2, R1.3, R1.4
#   R2.1..R2.6
#   R3.1..R3.5
#   R6/DECL-001 .. R6/ROLL-003
#   R2.5/SBV-001 (sub-code variant)
# Per A13, the code is the spec's normative unit; sub-codes (after a slash)
# carry the per-phase invariant taxonomy without re-numbering.
RequirementCode = Annotated[
    str,
    Field(
        pattern=r"^R[0-9]+(\.[0-9]+)?(/[A-Z]+(-[0-9]+)?)?$",
        min_length=2,
        max_length=64,
    ),
]


# ---------------------------------------------------------------------------
# Evidence — discriminated union.
# ---------------------------------------------------------------------------


class _EvidenceBase(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ManifestSliceEvidence(_EvidenceBase):
    """A slice of the manifest cited by a finding (declarative checks)."""

    kind: Literal["manifest_slice"] = "manifest_slice"
    slice: str
    path: str  # JSON-pointer-style anchor (e.g. ``$.identity``)
    value: Any  # the value at the path; any JSON-serialisable shape.


class EnvelopeEvidence(_EvidenceBase):
    """A captured UMF envelope cited by a finding (dynamic checks)."""

    kind: Literal["envelope"] = "envelope"
    direction: Literal["inbound", "outbound"]
    envelope_json: dict[str, Any]


class AuditEntryEvidence(_EvidenceBase):
    """One or more audit-trail entries cited by R3.5 findings."""

    kind: Literal["audit_entries"] = "audit_entries"
    entries: list[dict[str, Any]]


class RelationshipMatrixEvidence(_EvidenceBase):
    """Relationship × capability surface diff cited by R2.4."""

    kind: Literal["relationship_matrix"] = "relationship_matrix"
    relationships: list[str]
    capability_access_diff: list[dict[str, Any]]


class ChannelProbeEvidence(_EvidenceBase):
    """Per-channel probe outcome cited by R1.2 / R2.2."""

    kind: Literal["channel_probe"] = "channel_probe"
    channel: str
    succeeded: bool
    handle_message_invoked: bool


class TextEvidence(_EvidenceBase):
    """Free-form note cited when no structured evidence shape applies."""

    kind: Literal["text"] = "text"
    message: str


Evidence = Annotated[
    ManifestSliceEvidence
    | EnvelopeEvidence
    | AuditEntryEvidence
    | RelationshipMatrixEvidence
    | ChannelProbeEvidence
    | TextEvidence,
    Field(discriminator="kind"),
]


# ---------------------------------------------------------------------------
# ProbeResult — sidecar record for raw probe outcomes (used by checkers).
# ---------------------------------------------------------------------------


class ProbeResult(BaseModel):
    """Raw outcome of a single probe a checker drove against the target."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    succeeded: bool
    response_envelope_id: str | None = None
    error: str | None = None


# ---------------------------------------------------------------------------
# RequirementFinding.
# ---------------------------------------------------------------------------


class RequirementFinding(BaseModel):
    """One finding per Testable Requirement (R-code).

    A run produces a flat list keyed by ``code``; the runner does not
    aggregate by area at this level (per A5).  Aggregation by §-number is
    a presentation concern handled by ``render_markdown``.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    code: RequirementCode
    status: Status
    severity: Severity
    citation: str  # spec section reference, e.g. "specs/06-conformance-levels.md#R1.3"
    summary: str  # one-line human description of what was checked
    reason: str | None = None  # set when status=skip (e.g. "not_in_requested_level")
    evidence: Evidence | None = None


# ---------------------------------------------------------------------------
# Disposition — discriminated union.
# ---------------------------------------------------------------------------


class _DispositionBase(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ConformantDisposition(_DispositionBase):
    """Verified conformance at a given level."""

    kind: Literal["conformant"] = "conformant"
    level: ConformanceLevel


class NonConformantDisposition(_DispositionBase):
    """Verified non-conformance: the target failed at least one R-code."""

    kind: Literal["non_conformant"] = "non_conformant"
    verified_level: ConformanceLevel | None  # None when no level satisfied
    failure_count: int


class ErrorDisposition(_DispositionBase):
    """The harness could not complete (e.g., R0 failed, target unreachable)."""

    kind: Literal["error"] = "error"
    message: str


DispositionUnion = Annotated[
    ConformantDisposition | NonConformantDisposition | ErrorDisposition,
    Field(discriminator="kind"),
]


# Convenience alias — the public name mirrors prior-phase taxonomy.
Disposition = DispositionUnion


# ---------------------------------------------------------------------------
# TargetMetadata.
# ---------------------------------------------------------------------------


class TargetMetadata(BaseModel):
    """Audit context describing the target and harness invocation (A28)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    target_kind: TargetKind
    target_ref: str  # path or URL
    manifest_version: str | None = None
    declared_p3394_version: str | None = None
    declared_level: ConformanceLevel | None = None
    harness_version: str
    invoked_at: datetime


# ---------------------------------------------------------------------------
# ConformanceReport.
# ---------------------------------------------------------------------------


class ConformanceReport(BaseModel):
    """Top-level harness output.

    Reports are deterministic given a fixed target and fixed timestamp.
    ``report_hash`` is computed over the canonical JSON serialisation
    with ``invoked_at`` zeroed for hashing — consumers re-derive via
    :func:`compute_report_hash`.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    report_schema_version: str = REPORT_SCHEMA_VERSION
    target_metadata: TargetMetadata
    requested_level: ConformanceLevel
    claimed_level: ConformanceLevel | None
    verified_level: ConformanceLevel | None
    findings: list[RequirementFinding]
    disposition: Disposition
    report_hash: str = ""  # populated by compute_report_hash()

    def with_hash(self) -> ConformanceReport:
        """Return a copy of the report with ``report_hash`` populated."""

        return self.model_copy(update={"report_hash": compute_report_hash(self)})


def compute_report_hash(report: ConformanceReport) -> str:
    """Compute a deterministic sha256 over the report's canonical JSON.

    The ``invoked_at`` timestamp is normalised to a fixed sentinel before
    hashing so that two runs against the same target with the same findings
    produce the same hash regardless of when they ran.  This is integrity
    only (A21) — not authenticity (which is OQ-46, deferred to a post-1.0-stable release).
    """

    payload = report.model_dump(mode="json")
    # Zero the timestamp + previous hash for stable hashing.
    payload["target_metadata"]["invoked_at"] = "1970-01-01T00:00:00+00:00"
    payload["report_hash"] = ""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
