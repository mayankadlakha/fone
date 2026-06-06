"""ConformanceRunner — dispatches area checkers and rolls up findings.

# Spec: specs/06-conformance-levels.md
# Plan: plan/phase-09-conformance-harness.md §3 (A4, A5, A6, A8, A20, A26) + §6

Post-merge contract: the dispatch table is wired in execution order
(plan §6 task 1):

  9.6 pre-checker  → R0 (synthetic interface) + R6/DECL-* parsing
                     If R0 fails the run halts with
                     ``error_during_verification`` (no level claimable
                     without the normative interface).
  9.1 manifest     → R1.3, R2.4, R2.6-decl, R3.2-decl, R3.3-decl, R3.4-decl
  9.2 adapter      → R1.2, R2.2, R2.3, R2.5
  9.3 UMF          → R1.1, R1.4, R2.6-dynamic
  9.4 session      → R2.6 + Phase-7 nesting / cascade / pass-through / archival
  9.5 security     → R2.4-dynamic, R3.2, R3.3, R3.4, R3.5
  9.6 roll-up      → cumulative-level rule → verified_level + Disposition;
                     emits R6/ROLL-001..003

Per A6 (cumulative dispatch) the runner does NOT silently skip a
higher level's requirements when a lower level is requested — area
checkers themselves emit ``status=skip, reason='not_in_requested_level'``
for higher-level R-codes; the report then carries those skip findings
so the consumer can see exactly which checks ran and why.

Per A20 the runner does NOT compute ``verified_level`` itself —
``DeclarationChecker.roll_up`` is the single source of truth.

Per A26 the runner is async-native; the CLI verb wraps with one
``asyncio.run`` at the entry point.

Per A11 the ``--no-dynamic`` flag (``run_dynamic=False``) skips
schemathesis-style dynamic probes inside ``UmfChecker``; static
checkers are unaffected.

Filter semantics:
  ``include_areas`` — when set, restrict to these §-areas
    (``["§1", "§2", "§3", "§4", "§5"]``).  When unset (None), all
    area checkers run.
  ``exclude_areas`` — inverse; subtracts from the included set.
  Filters apply BEFORE checker invocation; excluded areas yield no
  findings (not even SKIP) so the report stays a clean record of what
  the operator asked for.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from p3394.conformance.declaration import (
    ConformanceDeclaration,
    ConformanceLevel,
)
from p3394.conformance.harness.checkers.adapter_checker import AdapterChecker
from p3394.conformance.harness.checkers.declaration_checker import DeclarationChecker
from p3394.conformance.harness.checkers.manifest_checker import ManifestChecker
from p3394.conformance.harness.checkers.security_checker import SecurityChecker
from p3394.conformance.harness.checkers.session_checker import SessionChecker
from p3394.conformance.harness.checkers.umf_checker import UmfChecker
from p3394.conformance.harness.report import (
    ConformanceReport,
    ErrorDisposition,
    RequirementFinding,
    Severity,
    Status,
    TargetKind,
    TargetMetadata,
    TextEvidence,
)

if TYPE_CHECKING:
    from p3394.conformance.harness.target import ConformanceTarget

__all__ = [
    "ConformanceRunner",
    "HARNESS_VERSION",
]


HARNESS_VERSION: str = "0.12.0"

_LOG = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# ROLL-* citation strings (mirrored from declaration_checker for the runner's
# own ROLL findings; A20 keeps roll_up as the source of truth for verified_level
# and disposition, but the ROLL-001..003 *findings* surface in the report and
# must be built somewhere the runner can reach).  Mirroring is acceptable here
# because (a) the citations are spec strings, (b) the logic is small, and (c)
# this avoids monkey-patching the checker — see plan §6 task 1.
# ---------------------------------------------------------------------------

_CITE_ROLL_001 = "specs/06-conformance-levels.md#R6/ROLL-001"
_CITE_ROLL_002 = "specs/06-conformance-levels.md#R6/ROLL-002"
_CITE_ROLL_003 = "specs/06-conformance-levels.md#R6/ROLL-003"


class ConformanceRunner:
    """Run the harness end-to-end against a ``ConformanceTarget``.

    Public surface:

      ``run(target, requested_level, *, include_areas, exclude_areas, run_dynamic)``
          Discover the manifest, run the §6 pre-checker (R0 + DECL-*),
          dispatch each area checker for the R-codes covered by
          ``requested_level`` (A6, cumulative), collect findings, hand
          them to the §6 declaration checker for roll-up (A20), and
          return a ``ConformanceReport``.

    The runner is owned by the orchestrator (plan §7).  Sub-agents do
    not register their checkers here — the dispatch table is wired in
    Phase C consolidation as a single atomic edit.
    """

    def __init__(self, *, harness_version: str = HARNESS_VERSION) -> None:
        self._harness_version = harness_version
        # Dispatch table: stable §-area key → checker instance.  Each
        # checker exposes async ``run(target, requested_level)`` returning
        # ``list[RequirementFinding]``; UmfChecker additionally accepts a
        # ``run_fuzz=True`` keyword.  Order is preserved for run-order
        # determinism.
        self._declaration: DeclarationChecker = DeclarationChecker()
        self._manifest: ManifestChecker = ManifestChecker()
        self._adapter: AdapterChecker = AdapterChecker()
        self._umf: UmfChecker = UmfChecker()
        self._session: SessionChecker = SessionChecker()
        self._security: SecurityChecker = SecurityChecker()

    @property
    def harness_version(self) -> str:
        return self._harness_version

    @property
    def dispatch_table_empty(self) -> bool:
        """Always False post-merge; kept as a back-compat property."""
        return False

    async def run(
        self,
        target: ConformanceTarget,
        requested_level: ConformanceLevel,
        *,
        include_areas: list[str] | None = None,
        exclude_areas: list[str] | None = None,
        run_dynamic: bool = True,
    ) -> ConformanceReport:
        """Discover, dispatch, roll up.  Returns the populated report.

        Args:
            target: The ``ConformanceTarget`` to probe.
            requested_level: The level the operator wants verified.
            include_areas: When set, restrict to these §-areas (e.g.
                ``["§1", "§3"]``).  When None, all areas run.
            exclude_areas: Inverse of ``include_areas``; subtracts.
            run_dynamic: When False, dynamic probes (schemathesis fuzz
                inside §3) are skipped.  Static checks unaffected.

        Returns:
            A ``ConformanceReport`` whose ``report_hash`` field is
            populated.
        """

        # ---- Discovery ------------------------------------------------
        try:
            manifest = await target.discover_manifest()
        except Exception as exc:
            _LOG.warning("conformance run: discover_manifest failed: %s", exc)
            target_metadata = self._build_target_metadata(target, None)
            return self._build_error_report(
                target_metadata=target_metadata,
                requested_level=requested_level,
                claimed_level=None,
                message=f"target unreachable: discover_manifest failed: {exc}",
            )

        target_metadata = self._build_target_metadata(target, manifest)

        # ---- Phase A: 9.6 pre-checker (R0 + DECL-*) -------------------
        try:
            pre_findings = await self._declaration.run_pre(target, requested_level)
        except Exception as exc:
            _LOG.exception("conformance run: declaration pre-check raised")
            return self._build_error_report(
                target_metadata=target_metadata,
                requested_level=requested_level,
                claimed_level=self._claimed_level_from(manifest),
                message=f"declaration pre-check raised: {exc}",
            )

        all_findings: list[RequirementFinding] = list(pre_findings)

        # If R0 failed, halt with error_during_verification per §6 line 67.
        r0_finding = next((f for f in pre_findings if f.code == "R0"), None)
        if r0_finding is not None and r0_finding.status in (Status.FAIL, Status.ERROR):
            return ConformanceReport(
                target_metadata=target_metadata,
                requested_level=requested_level,
                claimed_level=self._claimed_level_from(manifest),
                verified_level=None,
                findings=all_findings,
                disposition=ErrorDisposition(
                    message=(
                        "R0/INTF-001 failed: target does not implement the "
                        "normative interface; no conformance level can be claimed"
                    ),
                ),
            ).with_hash()

        # ---- Phase B: dispatch §-area checkers ------------------------
        include_set = set(include_areas) if include_areas is not None else None
        exclude_set = set(exclude_areas) if exclude_areas is not None else set[str]()

        # Stable run order: §1 → §2 → §3 → §4 → §5.  Coroutines are
        # constructed lazily inside the loop body so skipped areas do not
        # leak un-awaited coroutine warnings.
        for area in ("§1", "§2", "§3", "§4", "§5"):
            if include_set is not None and area not in include_set:
                continue
            if area in exclude_set:
                continue
            try:
                if area == "§1":
                    area_findings = await self._manifest.run(target, requested_level)
                elif area == "§2":
                    area_findings = await self._adapter.run(target, requested_level)
                elif area == "§3":
                    area_findings = await self._umf.run(
                        target, requested_level, run_fuzz=run_dynamic
                    )
                elif area == "§4":
                    area_findings = await self._session.run(target, requested_level)
                else:  # area == "§5"
                    area_findings = await self._security.run(target, requested_level)
            except Exception as exc:
                _LOG.exception("conformance run: %s checker raised", area)
                area_findings = [
                    RequirementFinding(
                        code="R0",
                        status=Status.ERROR,
                        severity=Severity.ERROR,
                        citation=f"runner: {area} checker raised",
                        summary=f"{area} checker raised an exception",
                        reason=f"checker_raised: {type(exc).__name__}",
                        evidence=TextEvidence(message=str(exc)),
                    )
                ]
            all_findings.extend(area_findings)

        # ---- Phase C: 9.6 roll-up -------------------------------------
        declaration: ConformanceDeclaration | None = None
        try:
            declaration = ConformanceDeclaration.from_manifest(manifest)
        except (AttributeError, ValueError):
            declaration = None

        verified_level, disposition = self._declaration.roll_up(all_findings, declaration)

        # Surface ROLL-001/002/003 findings.  ``roll_up`` builds these
        # internally but does not return them (its public contract is
        # narrower); the runner re-derives the same logic so the report
        # carries the findings the consumer expects.
        roll_findings = self._build_roll_findings(
            all_findings=all_findings,
            verified_level=verified_level,
            declaration=declaration,
        )
        all_findings.extend(roll_findings)

        claimed_level = declaration.p3394_level if declaration is not None else None

        report = ConformanceReport(
            target_metadata=target_metadata,
            requested_level=requested_level,
            claimed_level=claimed_level,
            verified_level=verified_level,
            findings=all_findings,
            disposition=disposition,
        )
        return report.with_hash()

    # ------------------------------------------------------------------
    # Helpers.
    # ------------------------------------------------------------------

    @staticmethod
    def _build_roll_findings(
        all_findings: list[RequirementFinding],
        verified_level: ConformanceLevel | None,
        declaration: ConformanceDeclaration | None,
    ) -> list[RequirementFinding]:
        """Build R6/ROLL-001..003 findings (A20).

        Mirrors ``DeclarationChecker.roll_up``'s internal logic for the
        ROLL findings; ``roll_up`` returns ``(verified_level, disposition)``
        and discards its own ``extra_findings`` list, so the runner
        re-derives them here.
        """
        claimed_level = declaration.p3394_level if declaration is not None else None
        findings: list[RequirementFinding] = []

        # ROLL-001: always emit a summary finding.
        findings.append(
            RequirementFinding(
                code="R6/ROLL-001",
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
        )

        # ROLL-002: under-declaration → INFO when verified > claimed.
        if (
            verified_level is not None
            and claimed_level is not None
            and verified_level > claimed_level
        ):
            findings.append(
                RequirementFinding(
                    code="R6/ROLL-002",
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
            findings.append(
                RequirementFinding(
                    code="R6/ROLL-002",
                    status=Status.SKIP,
                    severity=Severity.INFO,
                    citation=_CITE_ROLL_002,
                    summary="under-declaration check",
                    reason="no_under_declaration",
                )
            )

        # ROLL-003: over-declaration → ERROR when claimed > verified
        # (or claimed_level is set but verified_level is None).
        is_over_declaration = (
            verified_level is not None
            and claimed_level is not None
            and claimed_level > verified_level
        ) or (verified_level is None and claimed_level is not None)
        if is_over_declaration:
            eff_verified = int(verified_level) if verified_level is not None else 0
            eff_claimed = int(claimed_level) if claimed_level is not None else 0
            failure_count = sum(1 for f in all_findings if f.status in (Status.FAIL, Status.ERROR))
            findings.append(
                RequirementFinding(
                    code="R6/ROLL-003",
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
            findings.append(
                RequirementFinding(
                    code="R6/ROLL-003",
                    status=Status.SKIP,
                    severity=Severity.INFO,
                    citation=_CITE_ROLL_003,
                    summary="over-declaration check",
                    reason="no_over_declaration",
                )
            )

        return findings

    def _build_error_report(
        self,
        *,
        target_metadata: TargetMetadata,
        requested_level: ConformanceLevel,
        claimed_level: ConformanceLevel | None,
        message: str,
    ) -> ConformanceReport:
        """Compose an ``error_during_verification`` report.

        Used when discovery fails or the pre-checker raises an
        unexpected exception.  The report carries no findings — the
        operator sees the disposition message and takes action.
        """
        return ConformanceReport(
            target_metadata=target_metadata,
            requested_level=requested_level,
            claimed_level=claimed_level,
            verified_level=None,
            findings=[],
            disposition=ErrorDisposition(message=message),
        ).with_hash()

    @staticmethod
    def _claimed_level_from(manifest: object) -> ConformanceLevel | None:
        """Best-effort extraction of the manifest's claimed level.

        Returns None when the manifest carries no conformance block.
        """
        try:
            decl = ConformanceDeclaration.from_manifest(manifest)  # type: ignore[arg-type]
        except (AttributeError, ValueError):
            return None
        return decl.p3394_level

    def _build_target_metadata(
        self,
        target: ConformanceTarget,
        manifest: object | None,
    ) -> TargetMetadata:
        """Compose the audit context for the report (A28)."""

        from p3394.conformance.harness.target import (
            LocalManifestTarget,
            RemoteHttpTarget,
        )

        if isinstance(target, LocalManifestTarget):
            target_kind = TargetKind.LOCAL_MANIFEST
            target_ref = str(target.manifest_path)
        elif isinstance(target, RemoteHttpTarget):
            target_kind = TargetKind.REMOTE_HTTP
            target_ref = target.url
        else:  # pragma: no cover - extension point for future targets.
            target_kind = TargetKind.LOCAL_MANIFEST
            target_ref = "<unknown>"

        version = getattr(manifest, "version", None) if manifest is not None else None
        decl_level = self._claimed_level_from(manifest) if manifest is not None else None
        decl_p3394_version: str | None = None
        if manifest is not None:
            try:
                decl = ConformanceDeclaration.from_manifest(manifest)  # type: ignore[arg-type]
                decl_p3394_version = decl.p3394_version
            except (AttributeError, ValueError):
                pass

        return TargetMetadata(
            target_kind=target_kind,
            target_ref=target_ref,
            manifest_version=version if isinstance(version, str) else None,
            declared_p3394_version=decl_p3394_version,
            declared_level=decl_level,
            harness_version=self._harness_version,
            invoked_at=datetime.now(tz=UTC),
        )
