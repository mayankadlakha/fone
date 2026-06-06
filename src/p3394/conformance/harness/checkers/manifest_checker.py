"""§1 manifest checker — static conformance checks against the manifest.

# Spec: specs/06-conformance-levels.md R1.3, R2.4, R2.6, R3.2, R3.3, R3.4
# Plan: plan/phase-09-conformance-harness.md §5.1

Static-only checker: calls ``target.discover_manifest()`` and reads from the
parsed manifest.  Does NOT call ``target.send_envelope`` or session helpers.

R-codes covered (all declarative slices):
  R1.3   — Manifest declares ≥1 channel tuple with non-empty (id, scope, channel).
  R2.4   — Manifest declares ≥2 relationships with distinct capability_access.
  R2.6   — Manifest declares session.mode in {stateless, session, persistent}.
             (declarative slice only; the dynamic slice belongs to 9.3/9.4)
  R3.2   — When claiming Level 3: manifest declares security_context_policy with
             ≥2 levels AND elevation_constraints.{max_elevation_per_session,
             elevation_timeout_ms, cooldown_after_failure_ms, non_escalation_invariant}.
  R3.3   — When claiming Level 3: manifest declares ≥1 extension_profiles entry
             with (name, version, hook_points[*], compatibility.min_p3394_version).
  R3.4   — When claiming Level 3: manifest declares delegation surface — ≥1
             relationship with a delegation_policy declared.

Cumulative-level dispatch rule (A6):
  requested_level=MINIMAL  → run R1.3; skip R2.x and R3.x.
  requested_level=STANDARD → run R1.3, R2.4, R2.6; skip R3.x.
  requested_level=ADVANCED → run all six.
  Skipped R-codes are emitted with status=SKIP, reason="not_in_requested_level".

Under-declaration note (plan §5.1):
  The checker reports what the manifest DECLARES, irrespective of the conformance
  block's p3394_level.  If the manifest declares a full Level 3 structure but
  claims Level 2, R3.x findings are still ``pass`` — the §6 sub-agent (9.6) will
  note the mismatch.  This checker does NOT decide level; it only emits findings.
"""

from __future__ import annotations

from typing import Any

from p3394.conformance.declaration import ConformanceLevel
from p3394.conformance.harness.report import (
    ManifestSliceEvidence,
    RelationshipMatrixEvidence,
    RequirementFinding,
    Severity,
    Status,
)
from p3394.conformance.harness.target import ConformanceTarget
from p3394.manifest.models import AgentManifest, CapabilityAccessRules, RelationshipDeclaration

__all__ = ["ManifestChecker"]

# ---------------------------------------------------------------------------
# Citation strings — canonically repo-rooted spec references (A13).
# ---------------------------------------------------------------------------

_CITE_R1_3 = "specs/06-conformance-levels.md#R1.3"
_CITE_R2_4 = "specs/06-conformance-levels.md#R2.4"
_CITE_R2_6 = "specs/06-conformance-levels.md#R2.6"
_CITE_R3_2 = "specs/06-conformance-levels.md#R3.2"
_CITE_R3_3 = "specs/06-conformance-levels.md#R3.3"
_CITE_R3_4 = "specs/06-conformance-levels.md#R3.4"


# ---------------------------------------------------------------------------
# ManifestChecker.
# ---------------------------------------------------------------------------


class ManifestChecker:
    """Verifies §1 manifest claims required by each conformance level.

    Static-only checker — does not exercise the agent. Reads the target's
    discovered manifest and validates that the manifest's declared shape
    matches what the conformance level requires.
    """

    async def run(
        self,
        target: ConformanceTarget,
        requested_level: ConformanceLevel,
    ) -> list[RequirementFinding]:
        """Return findings for R1.3, R2.4, R2.6-decl, R3.2-decl, R3.3-decl, R3.4-decl.

        For requested_level=MINIMAL: only R1.3.
        For requested_level=STANDARD: R1.3 + R2.4 + R2.6-decl.
        For requested_level=ADVANCED: all six.

        Higher-level R-codes that are NOT in the requested level are emitted
        with status=skip, reason="not_in_requested_level".
        """
        manifest = await target.discover_manifest()
        findings: list[RequirementFinding] = []

        # R1.3 — always run (Level 1+).
        findings.append(_check_r1_3(manifest))

        # R2.4, R2.6 — Level 2+ only.
        if requested_level >= ConformanceLevel.STANDARD:
            findings.append(_check_r2_4(manifest))
            findings.append(_check_r2_6_decl(manifest))
        else:
            findings.append(_skip("R2.4", _CITE_R2_4, "Relationship-based capability mapping"))
            findings.append(
                _skip(
                    "R2.6",
                    _CITE_R2_6,
                    "Session support with correlation_id (declarative slice)",
                )
            )

        # R3.2, R3.3, R3.4 — Level 3+ only.
        if requested_level >= ConformanceLevel.ADVANCED:
            findings.append(_check_r3_2_decl(manifest))
            findings.append(_check_r3_3_decl(manifest))
            findings.append(_check_r3_4_decl(manifest))
        else:
            findings.append(
                _skip(
                    "R3.2",
                    _CITE_R3_2,
                    "Security context elevation protocol (declarative slice)",
                )
            )
            findings.append(
                _skip("R3.3", _CITE_R3_3, "Extension profile support (declarative slice)")
            )
            findings.append(
                _skip(
                    "R3.4",
                    _CITE_R3_4,
                    "Delegation chain provenance tracking (declarative slice)",
                )
            )

        return findings


# ---------------------------------------------------------------------------
# Per-requirement check helpers.
# ---------------------------------------------------------------------------


def _skip(code: str, citation: str, summary: str) -> RequirementFinding:
    """Emit a skip finding for a requirement not in the requested level (A6)."""
    return RequirementFinding(
        code=code,
        status=Status.SKIP,
        severity=Severity.INFO,
        citation=citation,
        summary=summary,
        reason="not_in_requested_level",
    )


def _check_r1_3(manifest: AgentManifest) -> RequirementFinding:
    """R1.3: Manifest declares ≥1 channel tuple with non-empty (id, scope, channel).

    Spec: specs/06-conformance-levels.md R1.3 — "manifest containing at least
    one channel declaration with the tuple structure (id, scope, channel)".

    The Phase 2 model enforces min_length=1 on channels (invariant 1), id, scope,
    and principal_source.  The only field without a min_length constraint is
    ``channel`` (typed ChannelKind | str).  A manifest with channel="" parses but
    fails this check.
    """
    valid_channels = [ch for ch in manifest.channels if str(ch.channel) != ""]
    channel_values: list[dict[str, Any]] = [
        {"id": ch.id, "scope": ch.scope, "channel": str(ch.channel)} for ch in manifest.channels
    ]
    if valid_channels:
        return RequirementFinding(
            code="R1.3",
            status=Status.PASS,
            severity=Severity.INFO,
            citation=_CITE_R1_3,
            summary="Manifest declares ≥1 channel tuple with valid (id, scope, channel)",
            evidence=ManifestSliceEvidence(
                slice="identity",
                path="$.channels",
                value=channel_values,
            ),
        )
    return RequirementFinding(
        code="R1.3",
        status=Status.FAIL,
        severity=Severity.ERROR,
        citation=_CITE_R1_3,
        summary="Manifest has no channel tuple with a non-empty channel field",
        evidence=ManifestSliceEvidence(
            slice="identity",
            path="$.channels",
            value=channel_values,
        ),
    )


def _capability_access_key(rel: RelationshipDeclaration) -> frozenset[str] | str:
    """Normalise a relationship's capability_access to a hashable form.

    Returns the string "all" for the literal ``"all"`` access or a frozenset of
    included capability names for CapabilityAccessRules.  Excluded-only rules
    return a frozenset with a sentinel prefix to distinguish them from include
    rules with the same names.
    """
    ca = rel.capability_access
    if ca == "all":
        return "all"
    if isinstance(ca, CapabilityAccessRules):
        if ca.include is not None:
            return frozenset(ca.include)
        if ca.exclude is not None:
            # Sentinel prefix so {exclude:[A]} != {include:[A]}.
            return frozenset(f"!{x}" for x in ca.exclude)
    # Fallback: treat as opaque string.  Should not happen with extra="forbid".
    return str(ca)  # pragma: no cover


def _check_r2_4(manifest: AgentManifest) -> RequirementFinding:
    """R2.4: Manifest declares ≥2 relationships with distinct capability_access.

    Spec: specs/06-conformance-levels.md R2.4 — "MUST declare at least two
    distinct relationship types with different capability access profiles".

    Two relationships are considered to have the same capability access profile
    when their normalised capability_access keys are equal (per _capability_access_key).
    """
    relationships = manifest.relationships
    keys = [_capability_access_key(r) for r in relationships]
    unique_keys = set(keys)

    diff_data: list[dict[str, Any]] = [{"key": str(k), "count": keys.count(k)} for k in unique_keys]

    # Need ≥2 relationships AND ≥2 distinct keys.
    if len(relationships) >= 2 and len(unique_keys) >= 2:
        return RequirementFinding(
            code="R2.4",
            status=Status.PASS,
            severity=Severity.INFO,
            citation=_CITE_R2_4,
            summary=(
                f"Manifest declares {len(relationships)} relationships with "
                f"{len(unique_keys)} distinct capability_access profiles"
            ),
            evidence=RelationshipMatrixEvidence(
                relationships=[r.name for r in relationships],
                capability_access_diff=diff_data,
            ),
        )
    if len(relationships) < 2:
        reason_msg = (
            f"Manifest declares only {len(relationships)} relationship(s); ≥2 required for R2.4"
        )
    else:
        reason_msg = (
            f"Manifest declares {len(relationships)} relationships but all "
            "have identical capability_access profiles"
        )
    return RequirementFinding(
        code="R2.4",
        status=Status.FAIL,
        severity=Severity.ERROR,
        citation=_CITE_R2_4,
        summary=reason_msg,
        evidence=RelationshipMatrixEvidence(
            relationships=[r.name for r in relationships],
            capability_access_diff=diff_data,
        ),
    )


def _check_r2_6_decl(manifest: AgentManifest) -> RequirementFinding:
    """R2.6-decl: Manifest declares session.mode in {stateless, session, persistent}.

    Spec: specs/06-conformance-levels.md R2.6 — "MUST support session correlation
    ... The agent MUST support at least the stateless or session lifecycle mode."

    The Phase 2 model names the field ``session.mode`` (the spec uses ``lifecycle``
    as shorthand in informal contexts).  Valid values are the three SessionMode
    enum values.
    """
    if manifest.session is None:
        return RequirementFinding(
            code="R2.6",
            status=Status.FAIL,
            severity=Severity.ERROR,
            citation=_CITE_R2_6,
            summary="Manifest does not declare a session block (session.mode absent)",
            evidence=ManifestSliceEvidence(
                slice="session.lifecycle",
                path="$.session",
                value=None,
            ),
        )
    mode_obj = manifest.session.mode
    mode_value = str(mode_obj.value) if hasattr(mode_obj, "value") else str(mode_obj)
    return RequirementFinding(
        code="R2.6",
        status=Status.PASS,
        severity=Severity.INFO,
        citation=_CITE_R2_6,
        summary=f"Manifest declares session.mode={mode_value!r}",
        evidence=ManifestSliceEvidence(
            slice="session.lifecycle",
            path="$.session.mode",
            value=mode_value,
        ),
    )


def _check_r3_2_decl(manifest: AgentManifest) -> RequirementFinding:
    """R3.2-decl: Manifest declares security_context_policy with ≥2 levels
    and complete elevation_constraints.

    Spec: specs/06-conformance-levels.md R3.2 — "MUST support session-level
    security context with at least two elevation levels ... MUST enforce at least:
    max_elevation_per_session, elevation_timeout_ms, cooldown_after_failure_ms."

    Declarative slice: verifies the manifest block is present and well-formed.
    The dynamic probe (does the elevation protocol work at runtime?) belongs to 9.5.
    """
    scp = manifest.security_context_policy
    if scp is None:
        return RequirementFinding(
            code="R3.2",
            status=Status.FAIL,
            severity=Severity.ERROR,
            citation=_CITE_R3_2,
            summary="Manifest does not declare security_context_policy (required at Level 3)",
            evidence=ManifestSliceEvidence(
                slice="security_context_policy",
                path="$.security_context_policy",
                value=None,
            ),
        )

    # ≥2 security context levels.
    level_count = len(scp.levels)
    failures: list[str] = []
    if level_count < 2:
        failures.append(f"security_context_policy.levels has {level_count} entry (≥2 required)")

    # Elevation constraints: all four fields must be declared.
    ec = scp.elevation_constraints
    if ec is None:
        failures.append("security_context_policy.elevation_constraints is absent")
    else:
        if ec.max_elevation_per_session is None:
            failures.append("elevation_constraints.max_elevation_per_session is absent")
        if ec.elevation_timeout_ms is None:
            failures.append("elevation_constraints.elevation_timeout_ms is absent")
        if ec.cooldown_after_failure_ms is None:
            failures.append("elevation_constraints.cooldown_after_failure_ms is absent")
        if ec.non_escalation_invariant is not True:
            failures.append("elevation_constraints.non_escalation_invariant is not true")

    ec_dump = (
        scp.elevation_constraints.model_dump() if scp.elevation_constraints is not None else None
    )
    scp_data: dict[str, Any] = {
        "levels": list(scp.levels.keys()),
        "elevation_constraints": ec_dump,
    }
    if failures:
        return RequirementFinding(
            code="R3.2",
            status=Status.FAIL,
            severity=Severity.ERROR,
            citation=_CITE_R3_2,
            summary="; ".join(failures),
            evidence=ManifestSliceEvidence(
                slice="security_context_policy",
                path="$.security_context_policy",
                value=scp_data,
            ),
        )
    return RequirementFinding(
        code="R3.2",
        status=Status.PASS,
        severity=Severity.INFO,
        citation=_CITE_R3_2,
        summary=(
            f"Manifest declares security_context_policy with {level_count} levels "
            "and complete elevation_constraints"
        ),
        evidence=ManifestSliceEvidence(
            slice="security_context_policy",
            path="$.security_context_policy",
            value=scp_data,
        ),
    )


def _check_r3_3_decl(manifest: AgentManifest) -> RequirementFinding:
    """R3.3-decl: Manifest declares ≥1 extension_profiles entry.

    Spec: specs/06-conformance-levels.md R3.3 — "MUST declare and load at least
    one extension profile with defined hook points, schema reference, and
    compatibility metadata."

    Declarative slice: verifies the manifest block is present and non-empty.
    The runtime hook-execution check belongs to 9.5.

    Note on schema_reference: the spec mentions "schema reference" but the Phase 2
    model uses ``schema_ref`` (optional).  The plan requires the entry to have
    (name, version, hook_points[*], schema_reference, status); since schema_ref
    and status are optional in the Pydantic model, we accept entries without them
    here (the Phase 2 model is the canonical shape per A24, and the checker does
    not add manifest schema requirements).
    """
    eps = manifest.extension_profiles
    if eps is None or len(eps) == 0:
        return RequirementFinding(
            code="R3.3",
            status=Status.FAIL,
            severity=Severity.ERROR,
            citation=_CITE_R3_3,
            summary="Manifest does not declare any extension_profiles (required at Level 3)",
            evidence=ManifestSliceEvidence(
                slice="extension_profiles",
                path="$.extension_profiles",
                value=None,
            ),
        )

    # Verify ≥1 entry has at minimum (name, version, hook_points with ≥1 entry,
    # compatibility.min_p3394_version).  status and schema_ref are optional per model.
    valid_entries: list[dict[str, Any]] = []
    for ep in eps:
        if ep.name and ep.version and ep.hook_points and ep.compatibility.min_p3394_version:
            valid_entries.append(
                {
                    "profile_id": ep.profile_id,
                    "name": ep.name,
                    "version": ep.version,
                    "hook_points": len(ep.hook_points),
                    "status": str(ep.status) if ep.status is not None else None,
                }
            )

    ep_data: list[dict[str, Any]] = [
        {"profile_id": ep.profile_id, "name": ep.name, "version": ep.version} for ep in eps
    ]
    if valid_entries:
        return RequirementFinding(
            code="R3.3",
            status=Status.PASS,
            severity=Severity.INFO,
            citation=_CITE_R3_3,
            summary=(
                f"Manifest declares {len(eps)} extension profile(s); "
                f"{len(valid_entries)} with name, version, hook_points, and compatibility"
            ),
            evidence=ManifestSliceEvidence(
                slice="extension_profiles",
                path="$.extension_profiles",
                value=ep_data,
            ),
        )
    return RequirementFinding(
        code="R3.3",
        status=Status.FAIL,
        severity=Severity.ERROR,
        citation=_CITE_R3_3,
        summary=(
            "Manifest declares extension_profiles but no entry has the required "
            "fields (name, version, hook_points[*], compatibility.min_p3394_version)"
        ),
        evidence=ManifestSliceEvidence(
            slice="extension_profiles",
            path="$.extension_profiles",
            value=ep_data,
        ),
    )


def _check_r3_4_decl(manifest: AgentManifest) -> RequirementFinding:
    """R3.4-decl: Manifest declares delegation surface.

    Spec: specs/06-conformance-levels.md R3.4 — "delegation context MUST
    propagate: original_principal, original_relationship, and the ordered
    delegation_chain."

    Declarative slice: verifies the manifest declares a delegation surface by
    checking that ≥1 relationship has a ``delegation_policy`` declared (per the
    Phase 2 model's RelationshipDeclaration.delegation_policy field).  The plan
    also allows ``delegation_context.allowed: true`` at the manifest root, but the
    Phase 2 manifest model has no such root-level field — delegation is always
    relationship-gated.

    The dynamic probe (does delegation_context propagate correctly at runtime?)
    belongs to 9.5.
    """
    relationships_with_delegation = [
        r for r in manifest.relationships if r.delegation_policy is not None
    ]

    rel_data: list[dict[str, Any]] = [
        {
            "name": r.name,
            "has_delegation_policy": r.delegation_policy is not None,
            "delegation_policy": (
                r.delegation_policy.model_dump() if r.delegation_policy is not None else None
            ),
        }
        for r in manifest.relationships
    ]

    if relationships_with_delegation:
        return RequirementFinding(
            code="R3.4",
            status=Status.PASS,
            severity=Severity.INFO,
            citation=_CITE_R3_4,
            summary=(
                f"Manifest declares delegation_policy on "
                f"{len(relationships_with_delegation)} relationship(s): "
                + ", ".join(r.name for r in relationships_with_delegation)
            ),
            evidence=ManifestSliceEvidence(
                slice="delegation_policy",
                path="$.relationships[*].delegation_policy",
                value=rel_data,
            ),
        )
    return RequirementFinding(
        code="R3.4",
        status=Status.FAIL,
        severity=Severity.ERROR,
        citation=_CITE_R3_4,
        summary=(
            "Manifest does not declare a delegation surface (no relationship has delegation_policy)"
        ),
        evidence=ManifestSliceEvidence(
            slice="delegation_policy",
            path="$.relationships[*].delegation_policy",
            value=rel_data,
        ),
    )
