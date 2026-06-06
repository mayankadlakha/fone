"""Phase 9 conformance harness — public API.

# Spec: specs/06-conformance-levels.md
# Plan: plan/phase-09-conformance-harness.md §6 task 2 (A14)

Re-exports the harness's public surface so consumers can import the
canonical names from one place::

    from p3394.conformance.harness import (
        ConformanceRunner,
        ConformanceReport,
        ConformanceTarget,
        LocalManifestTarget,
        RemoteHttpTarget,
        RequirementFinding,
        ProbeResult,
        Evidence,
        Severity,
        Status,
        RequirementCode,
        Disposition,
    )
"""

from p3394.conformance.harness.report import (
    REPORT_SCHEMA_VERSION,
    AuditEntryEvidence,
    ChannelProbeEvidence,
    ConformanceReport,
    ConformantDisposition,
    Disposition,
    EnvelopeEvidence,
    ErrorDisposition,
    Evidence,
    ManifestSliceEvidence,
    NonConformantDisposition,
    ProbeResult,
    RelationshipMatrixEvidence,
    RequirementCode,
    RequirementFinding,
    Severity,
    Status,
    TargetKind,
    TargetMetadata,
    TextEvidence,
    compute_report_hash,
)
from p3394.conformance.harness.runner import HARNESS_VERSION, ConformanceRunner
from p3394.conformance.harness.target import (
    ConformanceTarget,
    LocalManifestTarget,
    RemoteHttpTarget,
)

__all__ = [
    # Runner.
    "ConformanceRunner",
    "HARNESS_VERSION",
    # Targets.
    "ConformanceTarget",
    "LocalManifestTarget",
    "RemoteHttpTarget",
    # Report.
    "ConformanceReport",
    "REPORT_SCHEMA_VERSION",
    "RequirementFinding",
    "RequirementCode",
    "ProbeResult",
    "Severity",
    "Status",
    "TargetKind",
    "TargetMetadata",
    # Evidence union.
    "Evidence",
    "ManifestSliceEvidence",
    "EnvelopeEvidence",
    "AuditEntryEvidence",
    "RelationshipMatrixEvidence",
    "ChannelProbeEvidence",
    "TextEvidence",
    # Disposition union.
    "Disposition",
    "ConformantDisposition",
    "NonConformantDisposition",
    "ErrorDisposition",
    # Helpers.
    "compute_report_hash",
]
