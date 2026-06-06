"""§6 declaration + level-roll-up checker — sub-agent 9.6.

# Spec: specs/06-conformance-levels.md — Conformance Declaration, Rules and
#        Invariants (lines 157-185)
# Plan: plan/phase-09-conformance-harness.md §5.6

Two-phase checker:

  Phase A (run_pre):
    - R0/INTF-001: Send a minimal UMF envelope; assert handle_message accepts.
      If R0 fails the harness short-circuits to error_during_verification.
    - R6/DECL-001: Manifest conformance block parses via Phase 2 parser.
    - R6/DECL-002: Required fields present (p3394_level, p3394_version,
      normative_interface).
    - R6/DECL-003: normative_interface == "handle_message".
    - R6/DECL-004: this_agent.level <= p3394_level (M-406 repeated for
      harness clarity).
    - R6/DECL-005: Missing conformance block → verified_level=None,
      claimed_level=None, non_conformant.

  Phase B (roll_up):
    - R6/ROLL-001: Cumulative-level rule — verified_level = max N such that
      every R{1..N}.x finding is `pass` (or `skip` with reason
      `not_in_requested_level`).
    - R6/ROLL-002: Under-declaration — emit INFO finding when
      verified_level > claimed_level (safe but noteworthy).
    - R6/ROLL-003: Over-declaration — emit ERROR finding when
      claimed_level > verified_level (conformance violation).
    - Compute final Disposition.

Design decisions inherited:
  A1  — Pydantic v2 source of truth.
  A4  — Async for I/O (run_pre touches target); sync for aggregation (roll_up).
  A6  — Cumulative dispatch: skip reason 'not_in_requested_level' treated as
         not-failing (operator restricted scope).
  A9  — Phase 2 parser is the SINGLE source of declaration parsing.
  A20 — verified_level is computed HERE, not by individual area checkers.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from p3394.conformance.declaration import (
    ConformanceDeclaration,
    ConformanceLevel,
)
from p3394.conformance.harness.report import (
    ConformantDisposition,
    Disposition,
    EnvelopeEvidence,
    ManifestSliceEvidence,
    NonConformantDisposition,
    RequirementFinding,
    Severity,
    Status,
    TextEvidence,
)
from p3394.conformance.harness.target import ConformanceTarget
from p3394.manifest.models import AgentManifest
from p3394.umf.envelope import UmfEnvelope

__all__ = ["DeclarationChecker"]

# ---------------------------------------------------------------------------
# Citation strings (A13).
# ---------------------------------------------------------------------------

_CITE_R0 = "specs/06-conformance-levels.md#The-Normative-Interface"
_CITE_DECL_001 = "specs/06-conformance-levels.md#R6/DECL-001"
_CITE_DECL_002 = "specs/06-conformance-levels.md#R6/DECL-002"
_CITE_DECL_003 = "specs/06-conformance-levels.md#R6/DECL-003"
_CITE_DECL_004 = "specs/06-conformance-levels.md#R6/DECL-004"
_CITE_DECL_005 = "specs/06-conformance-levels.md#R6/DECL-005"
_CITE_ROLL_001 = "specs/06-conformance-levels.md#R6/ROLL-001"
_CITE_ROLL_002 = "specs/06-conformance-levels.md#R6/ROLL-002"
_CITE_ROLL_003 = "specs/06-conformance-levels.md#R6/ROLL-003"

# ---------------------------------------------------------------------------
# R-code constants (for referencing in findings and tests).
# ---------------------------------------------------------------------------

_R0 = "R0"
_DECL_001 = "R6/DECL-001"
_DECL_002 = "R6/DECL-002"
_DECL_003 = "R6/DECL-003"
_DECL_004 = "R6/DECL-004"
_DECL_005 = "R6/DECL-005"
_ROLL_001 = "R6/ROLL-001"
_ROLL_002 = "R6/ROLL-002"
_ROLL_003 = "R6/ROLL-003"

# ---------------------------------------------------------------------------
# Level-to-R-code mapping (cumulative, A6).
# ---------------------------------------------------------------------------

# For each level N, the set of R-code prefixes that are *required* to pass.
# This is the canonical source of truth for roll_up.
# R2.1 and R3.1 are aggregate codes ("all Level-1 requirements" / "all
# Level-2 requirements") per spec §6 lines 99 + 133.  They are NOT
# standalone checks — they are satisfied automatically by the cumulative
# inclusion of the previous level's R-codes in this dict.  Including
# them here would force every roll-up to fail because no checker emits
# an R2.1 / R3.1 finding.
_LEVEL_RCODES: dict[int, list[str]] = {
    1: ["R1.1", "R1.2", "R1.3", "R1.4"],
    2: ["R1.1", "R1.2", "R1.3", "R1.4", "R2.2", "R2.3", "R2.4", "R2.5", "R2.6"],
    3: [
        "R1.1",
        "R1.2",
        "R1.3",
        "R1.4",
        "R2.2",
        "R2.3",
        "R2.4",
        "R2.5",
        "R2.6",
        "R3.2",
        "R3.3",
        "R3.4",
        "R3.5",
    ],
}


def _build_probe_envelope() -> UmfEnvelope:
    """Build a minimal conformance probe envelope for R0/INTF-001."""
    return UmfEnvelope(
        message_id=str(uuid.uuid4()),
        sender="p3394-conformance-probe@harness.internal",
        recipient="target-agent",
        message_type="request.handle_message",
        content_type="application/json",
        body={"task": "r0_normative_interface_probe"},
        correlation_id=str(uuid.uuid4()),
        timestamp=datetime.now(tz=UTC),
    )


def _finding_skip(code: str, citation: str, summary: str, reason: str) -> RequirementFinding:
    """Return a SKIP finding."""
    return RequirementFinding(
        code=code,
        status=Status.SKIP,
        severity=Severity.INFO,
        citation=citation,
        summary=summary,
        reason=reason,
    )


# Skip reasons that indicate "this check is not applicable here" rather
# than "the target failed to satisfy this".  Findings carrying these
# reasons do NOT block parent-R-code satisfaction in the cumulative-
# level rule.  Each addition is justified by either a plan-§ note or a
# stack post that documents the escalation.
_NON_FAILING_SKIP_REASONS: frozenset[str] = frozenset(
    {
        "not_in_requested_level",
        # Plan §5.3 + ST-037: in-process schemathesis wiring is escalated
        # to orchestrator post-merge; UMF-FUZZ is annotated "(Optional,
        # dynamic-only)" in the plan — its SKIP must not block R1.4.
        "schemathesis_in_process_not_yet_wired",
        "target_has_no_openapi_channel",
    }
)


def _is_not_failing(finding: RequirementFinding) -> bool:
    """Return True if a finding does NOT block level satisfaction.

    Per A6 and plan §5.6 roll_up contract:
      - pass          → not failing.
      - skip with a reason in ``_NON_FAILING_SKIP_REASONS`` → not failing
        (operator restricted scope, optional sub-check escalated, or
        target capability genuinely absent).
      - fail / error  → failing.
      - skip with any OTHER reason (e.g. 'audit_capability_not_discoverable')
        → failing (the check was attempted and could not be completed —
        the spec's cumulative rule applies).
    """
    return finding.status == Status.PASS or (
        finding.status == Status.SKIP and finding.reason in _NON_FAILING_SKIP_REASONS
    )


class DeclarationChecker:
    """Verifies §6 conformance declaration shape and computes verified_level.

    Two phases:
      Phase A (run_pre): parses manifest's conformance block; validates
        required fields; emits R0 (synthetic normative-interface check by
        attempting a probe envelope via the target).
      Phase B (roll_up): receives all findings from 9.1..9.5 (plus 9.6's own
        run_pre findings); applies cumulative-level rule; computes
        verified_level; emits the final disposition.

    Usage::

        checker = DeclarationChecker()
        pre_findings = await checker.run_pre(target, requested_level)
        # ... other area checkers run ...
        all_findings = pre_findings + other_findings
        verified_level, disposition = checker.roll_up(all_findings, declaration)
    """

    async def run_pre(
        self,
        target: ConformanceTarget,
        requested_level: ConformanceLevel,
    ) -> list[RequirementFinding]:
        """Phase A: R0 probe + declaration parsing.

        Emits findings for R0/INTF-001, R6/DECL-001 through R6/DECL-005.

        If R0 fails (target does not accept a minimal UMF envelope), the
        run SHOULD halt with error_during_verification (caller's responsibility
        per the runner contract).

        Args:
            target: The target to probe (R0 dynamic) and read manifest from.
            requested_level: The level the operator wants verified.

        Returns:
            List of RequirementFinding for R0 and R6/DECL-* codes.
        """
        del requested_level  # DECL checks are level-agnostic; included always.

        findings: list[RequirementFinding] = []

        # -- R0/INTF-001: Normative interface probe (dynamic). ----------------
        r0_finding = await self._check_r0(target)
        findings.append(r0_finding)

        # If R0 fails, the declaration checks are still attempted (they are
        # static / manifest-level), but the runner may choose to halt.
        # The plan says "if fails, run halts" — that is the runner's decision.

        # -- Discover manifest for declaration checks. -----------------------
        try:
            manifest = await target.discover_manifest()
        except Exception as exc:
            # Cannot discover manifest — emit error findings for all DECL codes.
            err_evidence = TextEvidence(
                message=f"manifest discovery failed: {exc}",
            )
            for code, cite, summary in [
                (_DECL_001, _CITE_DECL_001, "conformance block parses via Phase 2 parser"),
                (_DECL_002, _CITE_DECL_002, "required fields present"),
                (_DECL_003, _CITE_DECL_003, "normative_interface == 'handle_message'"),
                (_DECL_004, _CITE_DECL_004, "this_agent.level <= p3394_level"),
                (_DECL_005, _CITE_DECL_005, "conformance block present"),
            ]:
                findings.append(
                    RequirementFinding(
                        code=code,
                        status=Status.ERROR,
                        severity=Severity.ERROR,
                        citation=cite,
                        summary=summary,
                        reason="manifest_discovery_failed",
                        evidence=err_evidence,
                    )
                )
            return findings

        # -- R6/DECL-001..005: Declaration shape checks (static). ----------------
        decl_findings = self._check_declaration(manifest)
        findings.extend(decl_findings)

        return findings

    async def _check_r0(self, target: ConformanceTarget) -> RequirementFinding:
        """R0/INTF-001: Send a minimal UMF envelope; assert handle_message accepts.

        Per plan §5.6: "Synthesised; if fails, run halts with
        error_during_verification."
        """
        probe = _build_probe_envelope()
        try:
            response = await target.send_envelope(probe)
            # Verify that the response is a UmfEnvelope (not None, not an error).
            if not isinstance(response, UmfEnvelope):
                return RequirementFinding(
                    code=_R0,
                    status=Status.FAIL,
                    severity=Severity.ERROR,
                    citation=_CITE_R0,
                    summary="handle_message normative interface: target must accept UMF",
                    reason="response_not_umf_envelope",
                    evidence=TextEvidence(
                        message=(f"Expected UmfEnvelope response, got {type(response).__name__}"),
                    ),
                )
            return RequirementFinding(
                code=_R0,
                status=Status.PASS,
                severity=Severity.INFO,
                citation=_CITE_R0,
                summary="handle_message normative interface: target accepts UMF",
                evidence=EnvelopeEvidence(
                    direction="outbound",
                    envelope_json=probe.model_dump(mode="json"),
                ),
            )
        except Exception as exc:
            return RequirementFinding(
                code=_R0,
                status=Status.ERROR,
                severity=Severity.ERROR,
                citation=_CITE_R0,
                summary="handle_message normative interface: probe failed with exception",
                reason="probe_exception",
                evidence=TextEvidence(
                    message=f"R0 probe raised: {type(exc).__name__}: {exc}",
                ),
            )

    def _check_declaration(
        self,
        manifest: AgentManifest,
    ) -> list[RequirementFinding]:
        """R6/DECL-001 through R6/DECL-005: static declaration shape checks.

        Returns a list of five findings (one per DECL code).
        """
        findings: list[RequirementFinding] = []

        # Check whether the conformance block exists at all (DECL-005).
        # AgentManifest.conformance is a required field in the Pydantic model;
        # by definition any loaded AgentManifest has a conformance block.
        # DECL-005 fires when the caller simulates a missing-block scenario via
        # a patched manifest or a custom target.
        # Here we check by attempting to parse via the Phase 2 parser.

        try:
            decl = ConformanceDeclaration.from_manifest(manifest)
        except (AttributeError, ValueError, Exception) as exc:
            # DECL-001 fail: parser raised.
            decl_001 = RequirementFinding(
                code=_DECL_001,
                status=Status.FAIL,
                severity=Severity.ERROR,
                citation=_CITE_DECL_001,
                summary="conformance block parses via Phase 2 parser",
                reason="parse_failed",
                evidence=TextEvidence(
                    message=f"ConformanceDeclaration.from_manifest raised: {exc}",
                ),
            )
            findings.append(decl_001)
            # If parsing fails, DECL-002/003/004 cannot be checked.
            for code, cite, summary in [
                (_DECL_002, _CITE_DECL_002, "required fields present"),
                (_DECL_003, _CITE_DECL_003, "normative_interface == 'handle_message'"),
                (_DECL_004, _CITE_DECL_004, "this_agent.level <= p3394_level"),
            ]:
                findings.append(
                    RequirementFinding(
                        code=code,
                        status=Status.SKIP,
                        severity=Severity.INFO,
                        citation=cite,
                        summary=summary,
                        reason="decl_001_failed",
                    )
                )
            # DECL-005: parsing failed implies the block is structurally broken.
            findings.append(
                RequirementFinding(
                    code=_DECL_005,
                    status=Status.FAIL,
                    severity=Severity.ERROR,
                    citation=_CITE_DECL_005,
                    summary="conformance block present and parseable",
                    reason="parse_failed",
                ),
            )
            return findings

        # DECL-001 pass.
        findings.append(
            RequirementFinding(
                code=_DECL_001,
                status=Status.PASS,
                severity=Severity.INFO,
                citation=_CITE_DECL_001,
                summary="conformance block parses via Phase 2 parser",
                evidence=ManifestSliceEvidence(
                    slice="conformance",
                    path="$.agent_manifest.conformance",
                    value={
                        "p3394_level": int(decl.p3394_level),
                        "p3394_version": decl.p3394_version,
                        "normative_interface": decl.normative_interface,
                    },
                ),
            )
        )

        # DECL-002: required fields (p3394_level, p3394_version, normative_interface).
        # If the parser succeeded, all required fields are present (Pydantic enforces).
        findings.append(
            RequirementFinding(
                code=_DECL_002,
                status=Status.PASS,
                severity=Severity.INFO,
                citation=_CITE_DECL_002,
                summary=(
                    "required fields present: p3394_level, p3394_version, normative_interface"
                ),
                evidence=ManifestSliceEvidence(
                    slice="conformance",
                    path="$.agent_manifest.conformance",
                    value={
                        "p3394_level": int(decl.p3394_level),
                        "p3394_version": decl.p3394_version,
                        "normative_interface": decl.normative_interface,
                    },
                ),
            )
        )

        # DECL-003: normative_interface == "handle_message".
        # Pydantic's Literal["handle_message"] enforces this; if parser passed, it's correct.
        findings.append(
            RequirementFinding(
                code=_DECL_003,
                status=Status.PASS,
                severity=Severity.INFO,
                citation=_CITE_DECL_003,
                summary="normative_interface == 'handle_message'",
                evidence=ManifestSliceEvidence(
                    slice="conformance.normative_interface",
                    path="$.agent_manifest.conformance.normative_interface",
                    value=decl.normative_interface,
                ),
            )
        )

        # DECL-004: this_agent.level <= p3394_level (M-406).
        findings.append(self._check_decl_004(decl))

        # DECL-005: conformance block is present (it parsed successfully).
        findings.append(
            RequirementFinding(
                code=_DECL_005,
                status=Status.PASS,
                severity=Severity.INFO,
                citation=_CITE_DECL_005,
                summary="conformance block present and parseable",
                evidence=ManifestSliceEvidence(
                    slice="conformance",
                    path="$.agent_manifest.conformance",
                    value={"p3394_level": int(decl.p3394_level)},
                ),
            )
        )

        return findings

    def _check_decl_004(
        self,
        decl: ConformanceDeclaration,
    ) -> RequirementFinding:
        """R6/DECL-004: this_agent.level <= p3394_level (M-406)."""
        if decl.this_agent is None or decl.this_agent.level is None:
            # No this_agent.level to compare — pass (the field is optional).
            return RequirementFinding(
                code=_DECL_004,
                status=Status.PASS,
                severity=Severity.INFO,
                citation=_CITE_DECL_004,
                summary="this_agent.level <= p3394_level (no this_agent.level declared)",
                reason="this_agent_level_not_declared",
            )

        this_level = decl.this_agent.level
        p3394_level = decl.p3394_level

        if this_level <= p3394_level:
            return RequirementFinding(
                code=_DECL_004,
                status=Status.PASS,
                severity=Severity.INFO,
                citation=_CITE_DECL_004,
                summary=f"this_agent.level ({int(this_level)}) <= p3394_level ({int(p3394_level)})",
                evidence=ManifestSliceEvidence(
                    slice="conformance.this_agent",
                    path="$.agent_manifest.conformance.this_agent",
                    value={"level": int(this_level), "p3394_level": int(p3394_level)},
                ),
            )
        else:
            return RequirementFinding(
                code=_DECL_004,
                status=Status.FAIL,
                severity=Severity.ERROR,
                citation=_CITE_DECL_004,
                summary=(
                    f"this_agent.level ({int(this_level)}) > p3394_level ({int(p3394_level)})"
                    " — violates M-406"
                ),
                reason="this_agent_level_above_p3394_level",
                evidence=ManifestSliceEvidence(
                    slice="conformance.this_agent",
                    path="$.agent_manifest.conformance.this_agent",
                    value={"level": int(this_level), "p3394_level": int(p3394_level)},
                ),
            )

    def roll_up(
        self,
        all_findings: list[RequirementFinding],
        declaration: ConformanceDeclaration | None,
    ) -> tuple[ConformanceLevel | None, Disposition]:
        """Phase B: Compute verified_level and emit the final disposition.

        Roll-up rule (A20, plan §5.6):
          verified_level = max N in {1, 2, 3} such that every R-code in
          _LEVEL_RCODES[N] matches a finding with status=PASS (or status=SKIP
          with reason='not_in_requested_level').

          If no level satisfies this: verified_level = None (non-conformant).

        ROLL-002 (under-declaration): when verified_level > claimed_level →
          INFO finding emitted (safe but noteworthy).

        ROLL-003 (over-declaration): when claimed_level > verified_level →
          ERROR finding emitted (conformance violation).

        The ROLL-001 finding is always emitted summarising the roll-up result.

        Args:
            all_findings: Flat list of RequirementFinding from all area checkers
                plus run_pre (R0, DECL-*).
            declaration: The ConformanceDeclaration parsed from the manifest, or
                None when the conformance block was missing (DECL-005 case).

        Returns:
            Tuple of (verified_level, disposition) where disposition is one of
            ConformantDisposition, NonConformantDisposition, or ErrorDisposition.
        """
        extra_findings: list[RequirementFinding] = []

        # Compute verified_level: max N where every required R-code in
        # _LEVEL_RCODES[N] is satisfied.  A required code (e.g. "R1.4")
        # is satisfied iff (a) at least one matching finding is PASS
        # AND (b) no matching finding is FAIL or ERROR.  SKIP findings
        # do not satisfy a code on their own — without positive
        # evidence (a PASS) the harness has no basis to claim the
        # requirement is met.
        #
        # This semantic correctly handles two key cases:
        #   1. Operator restricted scope: at requested STANDARD,
        #      R3.x come back as SKIP/not_in_requested_level → R3.x are
        #      not satisfied → verified_level capped at 2.  The plan's
        #      under-declaration scenario (verified > claimed) only
        #      surfaces when the operator requests at least the claimed
        #      level.
        #   2. Optional sub-codes (e.g. R1.4/UMF-FUZZ SKIP/
        #      schemathesis_in_process_not_yet_wired): the sibling sub-
        #      codes (UMF-001..003) PASS, so R1.4 is satisfied.
        # Sub-codes are matched by prefix per A13.
        def _level_satisfied(n: int) -> bool:
            for prefix in _LEVEL_RCODES[n]:
                matches = [
                    f for f in all_findings if f.code == prefix or f.code.startswith(prefix + "/")
                ]
                if not matches:
                    return False
                if any(m.status in (Status.FAIL, Status.ERROR) for m in matches):
                    return False
                if not any(m.status == Status.PASS for m in matches):
                    return False
            return True

        verified_level: ConformanceLevel | None = None
        for n in (3, 2, 1):
            if _level_satisfied(n):
                verified_level = ConformanceLevel(n)
                break

        # ROLL-001: always emit a finding summarising the roll-up result.
        roll_001 = RequirementFinding(
            code=_ROLL_001,
            status=Status.PASS,
            severity=Severity.INFO,
            citation=_CITE_ROLL_001,
            summary=(
                f"cumulative-level roll-up: verified_level="
                f"{int(verified_level) if verified_level is not None else 'None'}"
            ),
            evidence=TextEvidence(
                message=(
                    f"verified_level={verified_level!r}; findings_evaluated={len(all_findings)}"
                ),
            ),
        )
        extra_findings.append(roll_001)

        # Claimed level from declaration (None when block absent).
        claimed_level = declaration.p3394_level if declaration is not None else None

        # ROLL-002: under-declaration (verified > claimed → INFO, safe).
        if (
            verified_level is not None
            and claimed_level is not None
            and verified_level > claimed_level
        ):
            extra_findings.append(
                RequirementFinding(
                    code=_ROLL_002,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    citation=_CITE_ROLL_002,
                    summary=(
                        f"under-declaration: verified_level={int(verified_level)} > "
                        f"claimed_level={int(claimed_level)}; under-declaration is safe"
                    ),
                    evidence=TextEvidence(
                        message=(
                            f"Agent satisfies Level {int(verified_level)} but only "
                            f"claims Level {int(claimed_level)}. "
                            "Under-declaration is safe per §6 Rules and Invariants."
                        ),
                    ),
                )
            )
        else:
            extra_findings.append(
                _finding_skip(
                    _ROLL_002,
                    _CITE_ROLL_002,
                    "under-declaration check",
                    "no_under_declaration",
                )
            )

        # ROLL-003: over-declaration (claimed > verified → ERROR).
        if (
            verified_level is not None
            and claimed_level is not None
            and claimed_level > verified_level
        ) or (verified_level is None and claimed_level is not None):
            # Over-declaration: agent claims a level it does not satisfy.
            eff_verified = int(verified_level) if verified_level is not None else 0
            eff_claimed = int(claimed_level) if claimed_level is not None else 0
            failure_count = sum(1 for f in all_findings if f.status in (Status.FAIL, Status.ERROR))
            extra_findings.append(
                RequirementFinding(
                    code=_ROLL_003,
                    status=Status.FAIL,
                    severity=Severity.ERROR,
                    citation=_CITE_ROLL_003,
                    summary=(
                        f"over-declaration: claimed_level={eff_claimed} > "
                        f"verified_level={eff_verified}; "
                        "agent failed ≥1 R-code at or below claimed level"
                    ),
                    reason="over_declaration",
                    evidence=TextEvidence(
                        message=(
                            f"claimed_level={eff_claimed}, "
                            f"verified_level={eff_verified}, "
                            f"failure_count={failure_count}"
                        ),
                    ),
                )
            )
        else:
            extra_findings.append(
                _finding_skip(
                    _ROLL_003,
                    _CITE_ROLL_003,
                    "over-declaration check",
                    "no_over_declaration",
                )
            )

        # Compute disposition.
        failure_count = sum(1 for f in all_findings if f.status in (Status.FAIL, Status.ERROR))

        disposition: Disposition
        if claimed_level is None:
            # Missing conformance block (DECL-005 case): the spec mandates
            # that absence of the conformance block means non-conformant at any
            # level (§6 Rules and Invariants line 181).  This overrides any
            # per-R-code finding results.
            disposition = NonConformantDisposition(
                verified_level=verified_level,
                failure_count=failure_count,
            )
        elif verified_level is not None and verified_level >= claimed_level:
            # verified_level satisfies (or exceeds) the declared level.
            disposition = ConformantDisposition(level=verified_level)
        else:
            # Either verified_level is None (no level passed) or
            # verified_level < claimed_level (over-declaration).
            disposition = NonConformantDisposition(
                verified_level=verified_level,
                failure_count=failure_count,
            )

        return verified_level, disposition
