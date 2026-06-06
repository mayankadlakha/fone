"""Conformance test harness.

# Spec: specs/06-conformance-levels.md

Public API re-exports both the Phase 2 declaration parser and the
Phase 9 harness so consumers can write::

    from p3394.conformance import (
        ConformanceDeclaration,
        ConformanceLevel,
        ConformanceRunner,
        ConformanceReport,
        ConformanceTarget,
        LocalManifestTarget,
        RemoteHttpTarget,
        RequirementFinding,
    )
"""

# --- declaration --- (Phase 2 sub-agent 2.3)
from p3394.conformance.declaration import (
    ConformanceDeclaration,
    ConformanceLevel,
    ConformanceThisAgent,
    missing_for_level,
)

# --- harness (Phase 9) ---
from p3394.conformance.harness import (
    HARNESS_VERSION,
    REPORT_SCHEMA_VERSION,
    AuditEntryEvidence,
    ChannelProbeEvidence,
    ConformanceReport,
    ConformanceRunner,
    ConformanceTarget,
    ConformantDisposition,
    Disposition,
    EnvelopeEvidence,
    ErrorDisposition,
    Evidence,
    LocalManifestTarget,
    ManifestSliceEvidence,
    NonConformantDisposition,
    ProbeResult,
    RelationshipMatrixEvidence,
    RemoteHttpTarget,
    RequirementCode,
    RequirementFinding,
    Severity,
    Status,
    TargetKind,
    TargetMetadata,
    TextEvidence,
    compute_report_hash,
)

# --- schema_export --- (Phase 2 sub-agent 2.3 + Phase 9 post-merge addition)
from p3394.conformance.schema_export import (
    SCHEMAS,
    dump_all,
)

__all__ = [
    # --- Phase 2 declaration ---
    "ConformanceDeclaration",
    "ConformanceLevel",
    "ConformanceThisAgent",
    "missing_for_level",
    # --- Phase 9 harness: runner / target ---
    "ConformanceRunner",
    "HARNESS_VERSION",
    "ConformanceTarget",
    "LocalManifestTarget",
    "RemoteHttpTarget",
    # --- Phase 9 harness: report shape ---
    "ConformanceReport",
    "REPORT_SCHEMA_VERSION",
    "RequirementFinding",
    "RequirementCode",
    "ProbeResult",
    "Severity",
    "Status",
    "TargetKind",
    "TargetMetadata",
    # --- Phase 9 harness: Evidence discriminated union ---
    "Evidence",
    "ManifestSliceEvidence",
    "EnvelopeEvidence",
    "AuditEntryEvidence",
    "RelationshipMatrixEvidence",
    "ChannelProbeEvidence",
    "TextEvidence",
    # --- Phase 9 harness: Disposition discriminated union ---
    "Disposition",
    "ConformantDisposition",
    "NonConformantDisposition",
    "ErrorDisposition",
    # --- Helpers ---
    "compute_report_hash",
    # --- Schema export ---
    "SCHEMAS",
    "dump_all",
]
