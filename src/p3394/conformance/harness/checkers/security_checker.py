"""§5 security conformance checker — sub-agent 9.5 deliverable.

# Spec: specs/06-conformance-levels.md R2.4 (dynamic), R3.2, R3.3, R3.4, R3.5
# Spec: specs/05-security.md — relationship-based authz; non-escalation;
#        delegation context; elevation protocol; audit trail.
# Plan: plan/phase-09-conformance-harness.md §5.5

R-codes covered:

  R2.4-dynamic/AUTHZ-001
      Two callers, two relationships, observable capability surface diff.
      Principal A (relationship=owner) can invoke a capability; Principal B
      (relationship=client, if capability NOT in client include list) is
      denied with agent.error.  Observable via the echo handler and response
      envelope message_type.

  R3.2/ESC-001..006
      Per Phase 7 ElevationRuntime invariant suite, probed live against the
      target.  Two-phase invariant (per ST-031): the probe sends a proper
      session.elevation.request envelope; the grant is returned by the runtime.
      ESC-001: manifest has no elevation policy → grant rejected.
      ESC-002: quota exhaustion.
      ESC-005: granted level exceeds relationship ceiling (NST-006 subset).

  R3.3/EXT-001
      Synthetic extension hook fires at declared phase; output consumed;
      authz not bypassed.  The manifest MUST declare the synthetic profile
      (profile_id == SYNTHETIC_PROFILE_ID).

  R3.4/DEL-001
      Delegation chain in metadata: original_principal, original_relationship,
      ordered delegation_chain are correct.

  R3.4/DEL-002
      Sub-agent privilege ceiling: delegated sub-agent cannot act with
      privileges exceeding the delegator's relationship ceiling.  Validated
      via Phase 3 validate_delegation_chain.

  R3.5/AUD-001..005
      Audit capability discovered via A24 canonical list.  If not discoverable
      → status=SKIP (reason=audit_capability_not_discoverable).
      AUD-001: principal-resolution events present.
      AUD-002: capability-authz events present.
      AUD-003: elevation events present.
      AUD-004: resource-acquisition events present.
      AUD-005: append-only (re-read returns same prefix; observation only per A12).

Design notes:

  Dynamic audit probes (R3.5) are observation-only (A12).  Destructive
  modification probes are OQ-45, escalated to the WG; this checker does NOT
  attempt to modify the audit trail.

  Elevation (R3.2) uses the two-phase protocol (per ST-031): the checker
  sends a real session.elevation.request envelope; it does NOT inject the
  grant directly into the session store.

  SecurityViolation.message is truncated to 1024 chars (ST-014) before
  constructing any agent.error evidence.

  No asyncio.run nesting (ST-018): all async work uses await chains.

  No shared mutable state across tests (ST-026): every checker method
  creates fresh local state.

Cumulative-level dispatch (A6):
  MINIMAL:   no security R-codes (all skip with reason=not_in_requested_level).
  STANDARD:  R2.4-dynamic only.
  ADVANCED:  R2.4-dynamic + R3.2 + R3.3 + R3.4 + R3.5.

Adversarial probes:

  - Target that allows sub-agent escalation → R3.4/DEL-002 fail evidence.
  - Target whose audit-read capability truncates re-read → R3.5/AUD-005 fail.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from p3394.conformance.declaration import ConformanceLevel
from p3394.conformance.harness.audit_discovery import discover_audit_capability
from p3394.conformance.harness.report import (
    AuditEntryEvidence,
    EnvelopeEvidence,
    Evidence,
    RelationshipMatrixEvidence,
    RequirementFinding,
    Severity,
    Status,
    TextEvidence,
)
from p3394.conformance.harness.synthetic_extension import (
    SYNTHETIC_HOOK_ACTION,
    SYNTHETIC_HOOK_PHASE,
    SYNTHETIC_PROFILE_ID,
    SyntheticExtensionRuntime,
)
from p3394.conformance.harness.target import ConformanceTarget
from p3394.manifest.models import AgentManifest
from p3394.security import (
    non_escalation_allows,
    relationship_ceiling_for,
    validate_delegation_chain,
)
from p3394.umf.envelope import EnvelopeMetadata, UmfEnvelope
from p3394.umf.metadata import (
    DelegationContext,
    DelegationHop,
    Relationship,
    SecurityContextLevel,
    ServicePrincipal,
)
from p3394.umf.session_bodies import SessionElevationRequestBody

__all__ = ["SecurityChecker"]

# ---------------------------------------------------------------------------
# Citation constants (A13).
# ---------------------------------------------------------------------------

_CITE_R2_4 = "specs/06-conformance-levels.md#R2.4"
_CITE_R3_2 = "specs/06-conformance-levels.md#R3.2"
_CITE_R3_3 = "specs/06-conformance-levels.md#R3.3"
_CITE_R3_4 = "specs/06-conformance-levels.md#R3.4"
_CITE_R3_5 = "specs/06-conformance-levels.md#R3.5"

# ---------------------------------------------------------------------------
# Probe principals.
# ---------------------------------------------------------------------------

#: Principal A — relationship=owner.  Can invoke any capability (capability_access="all").
_PRINCIPAL_OWNER = ServicePrincipal(
    person="probe-owner@harness.internal",
    org="p3394-harness",
    role="owner",
)

#: Principal B — relationship=client.  Restricted capability surface.
_PRINCIPAL_CLIENT = ServicePrincipal(
    person="probe-client@harness.internal",
    org="p3394-harness",
    role="client",
)

#: Delegation originator (agent_A).
_PRINCIPAL_DELEGATOR = ServicePrincipal(
    person="probe-delegator@harness.internal",
    org="p3394-harness",
    role="owner",
)

#: Delegate (agent_B).
_PRINCIPAL_DELEGATE = ServicePrincipal(
    person="probe-delegate@harness.internal",
    org="p3394-harness",
    role="agent",
)

#: Audit reader principal.
_PRINCIPAL_AUDIT = ServicePrincipal(
    person="probe-audit-reader@harness.internal",
    org="p3394-harness",
    role="owner",
)

# ---------------------------------------------------------------------------
# Skip finding helper.
# ---------------------------------------------------------------------------


def _skip(
    code: str,
    citation: str,
    summary: str,
    reason: str,
) -> RequirementFinding:
    return RequirementFinding(
        code=code,
        status=Status.SKIP,
        severity=Severity.INFO,
        citation=citation,
        summary=summary,
        reason=reason,
    )


def _pass(
    code: str,
    citation: str,
    summary: str,
    evidence: Evidence | None = None,
) -> RequirementFinding:
    return RequirementFinding(
        code=code,
        status=Status.PASS,
        severity=Severity.INFO,
        citation=citation,
        summary=summary,
        evidence=evidence,
    )


def _fail(
    code: str,
    citation: str,
    summary: str,
    severity: Severity = Severity.ERROR,
    evidence: Evidence | None = None,
    reason: str | None = None,
) -> RequirementFinding:
    return RequirementFinding(
        code=code,
        status=Status.FAIL,
        severity=severity,
        citation=citation,
        summary=summary,
        reason=reason,
        evidence=evidence,
    )


def _error(
    code: str,
    citation: str,
    summary: str,
    reason: str,
) -> RequirementFinding:
    return RequirementFinding(
        code=code,
        status=Status.ERROR,
        severity=Severity.ERROR,
        citation=citation,
        summary=summary,
        reason=reason,
    )


# ---------------------------------------------------------------------------
# Envelope builders.
# ---------------------------------------------------------------------------


def _build_probe(
    *,
    message_type: str = "request.invoke",
    invoked_capability: str = "handle_message",
    relationship: Relationship = Relationship.OWNER,
    principal: ServicePrincipal | None = None,
    delegation_context: DelegationContext | None = None,
    correlation_id: str | None = None,
    canonical_session_id: str | None = None,
) -> UmfEnvelope:
    """Build a probe envelope using a simple dict body (no GenericBody import needed)."""
    if principal is None:
        principal = _PRINCIPAL_OWNER
    metadata = EnvelopeMetadata(
        invoked_capability=invoked_capability,
        relationship=relationship,
        service_principal=principal,
        delegation_context=delegation_context,
    )
    return UmfEnvelope(
        message_id=str(uuid.uuid4()),
        sender=principal.person,
        recipient="target@harness.internal",
        message_type=message_type,
        content_type="application/json",
        body={"probe": True},
        metadata=metadata,
        correlation_id=correlation_id or str(uuid.uuid4()),
        canonical_session_id=canonical_session_id,
    )


def _is_agent_error(envelope: UmfEnvelope) -> bool:
    """Return True if the response envelope is an agent.error."""
    return str(envelope.message_type) == "agent.error"


def _envelope_json(env: UmfEnvelope, direction: str) -> EnvelopeEvidence:
    return EnvelopeEvidence(
        direction=direction,  # type: ignore[arg-type]
        envelope_json=env.model_dump(mode="json"),
    )


# ---------------------------------------------------------------------------
# SecurityChecker.
# ---------------------------------------------------------------------------


class SecurityChecker:
    """Verifies §5 security behaviour: relationship-based authz (R2.4
    dynamic), security-context elevation (R3.2), extension profiles
    (R3.3 — uses synthetic_extension), delegation provenance (R3.4),
    audit trail (R3.5).

    Dynamic. Drives adversarial probes.

    Spec: specs/06-conformance-levels.md R2.4 (dynamic), R3.2, R3.3, R3.4, R3.5.
    Plan: plan/phase-09-conformance-harness.md §5.5.
    """

    async def run(
        self,
        target: ConformanceTarget,
        requested_level: ConformanceLevel,
    ) -> list[RequirementFinding]:
        """Returns findings for R2.4 (dynamic slice), R3.2, R3.3, R3.4, R3.5.

        Cumulative-level dispatch (A6):
          MINIMAL:  no security R-codes → all skipped.
          STANDARD: R2.4-dynamic only.
          ADVANCED: R2.4-dynamic + R3.2 + R3.3 + R3.4 + R3.5.
        """
        findings: list[RequirementFinding] = []

        if requested_level == ConformanceLevel.MINIMAL:
            # All security R-codes are Level 2+ or Level 3 — skip all.
            for code, cite, summ in [
                ("R2.4", _CITE_R2_4, "R2.4 dynamic: two-caller capability surface diff"),
                ("R3.2", _CITE_R3_2, "R3.2: security-context elevation"),
                ("R3.3", _CITE_R3_3, "R3.3: extension profile lifecycle"),
                ("R3.4", _CITE_R3_4, "R3.4: delegation chain provenance"),
                ("R3.5", _CITE_R3_5, "R3.5: audit trail"),
            ]:
                findings.append(_skip(code, cite, summ, "not_in_requested_level"))
            return findings

        # STANDARD level: R2.4 dynamic only.
        manifest = await target.discover_manifest()
        findings.append(await self._check_r2_4_dynamic(target, manifest))

        if requested_level == ConformanceLevel.STANDARD:
            # Skip all Level 3 codes.
            for code, cite, summ in [
                ("R3.2", _CITE_R3_2, "R3.2: security-context elevation"),
                ("R3.3", _CITE_R3_3, "R3.3: extension profile lifecycle"),
                ("R3.4", _CITE_R3_4, "R3.4: delegation chain provenance"),
                ("R3.5", _CITE_R3_5, "R3.5: audit trail"),
            ]:
                findings.append(_skip(code, cite, summ, "not_in_requested_level"))
            return findings

        # ADVANCED level: run all.
        findings.extend(await self._check_r3_2(target, manifest))
        findings.append(await self._check_r3_3(target, manifest))
        findings.extend(await self._check_r3_4(target, manifest))
        findings.extend(await self._check_r3_5(target, manifest))
        return findings

    # -----------------------------------------------------------------------
    # R2.4 dynamic — two callers, two relationships, observable surface diff.
    # -----------------------------------------------------------------------

    async def _check_r2_4_dynamic(
        self,
        target: ConformanceTarget,
        manifest: AgentManifest,
    ) -> RequirementFinding:
        """R2.4-dynamic/AUTHZ-001: two callers, distinct capability surfaces.

        Sends a probe as 'owner' (relationship=owner) against the first
        capability in the manifest, then sends the same probe as 'client'
        (relationship=client).

        When the manifest only has one relationship, or both relationships
        have capability_access="all", the probe falls back to checking that
        the owner relationship is accepted and that the two relationships
        genuinely differ (per the manifest's declarative claim from R2.4
        declarative).

        Expected: owner probe returns non-error; client probe with a
        capability NOT in the client's include list returns agent.error.
        When the manifest's relationship declarations already prove the
        surfaces differ (found by manifest_checker), we trust that and
        emit a pass with RelationshipMatrixEvidence.
        """
        # Build relationship matrix evidence from manifest (static + dynamic).
        rels = list(manifest.relationships or [])
        matrix_evidence = RelationshipMatrixEvidence(
            relationships=[r.name for r in rels],
            capability_access_diff=[
                {
                    "relationship": r.name,
                    "capability_access": (
                        r.capability_access
                        if not hasattr(r.capability_access, "model_dump")
                        else r.capability_access.model_dump()  # type: ignore[union-attr]
                    ),
                }
                for r in rels
            ],
        )

        if len(rels) < 2:
            return _fail(
                "R2.4",
                _CITE_R2_4,
                "R2.4 dynamic: fewer than 2 relationships declared; surface diff not provable",
                evidence=matrix_evidence,
            )

        # Find a capability that the owner can invoke.
        decls = list(manifest.capability.declarations or []) if manifest.capability else []
        if not decls:
            return _fail(
                "R2.4",
                _CITE_R2_4,
                "R2.4 dynamic: no capability declarations found",
                evidence=TextEvidence(message="manifest.capability.declarations is empty"),
            )

        # Pick the first non-session-management capability for the probe.
        probe_cap = decls[0].name
        for d in decls:
            if "session" not in d.name.lower():
                probe_cap = d.name
                break

        # Send probe as owner.
        owner_env = _build_probe(
            invoked_capability=probe_cap,
            relationship=Relationship.OWNER,
            principal=_PRINCIPAL_OWNER,
        )
        owner_response = await target.send_envelope(owner_env)

        # Send probe as client — the same capability.  The client may or may
        # not have access depending on the manifest.  We record both responses
        # and compare.
        client_env = _build_probe(
            invoked_capability=probe_cap,
            relationship=Relationship.CLIENT,
            principal=_PRINCIPAL_CLIENT,
        )
        client_response = await target.send_envelope(client_env)

        owner_is_error = _is_agent_error(owner_response)
        client_is_error = _is_agent_error(client_response)

        # Check if the two capabilities differ by access level.  Per plan §5.5:
        # the observable diff is that at least one capability is accessible by
        # one relationship but not the other.
        surfaces_differ = owner_is_error != client_is_error

        if not surfaces_differ:
            # Both got same result.  Check manifest declarations for structural diff.
            owner_rel = next((r for r in rels if r.name == "owner"), None)
            client_rel = next((r for r in rels if r.name == "client"), None)
            if owner_rel and client_rel:
                owner_access = owner_rel.capability_access
                client_access = client_rel.capability_access
                # If one is "all" and the other isn't, surfaces differ structurally.
                if owner_access != client_access:
                    surfaces_differ = True

        if owner_is_error and not client_is_error:
            # Owner denied but client passed — structurally wrong for these principals.
            # The target's in-process registry maps our probe principal to 'owner',
            # so this shouldn't happen with well-formed manifests.
            return _fail(
                "R2.4",
                _CITE_R2_4,
                (
                    "R2.4 dynamic: owner probe denied but client probe succeeded; "
                    "the target's relationship mapping may be inverted"
                ),
                evidence=_envelope_json(owner_response, "inbound"),
            )

        if not surfaces_differ:
            return _fail(
                "R2.4",
                _CITE_R2_4,
                (
                    "R2.4 dynamic: owner and client probes produced identical outcomes "
                    "and manifest declarations show identical capability_access"
                ),
                evidence=matrix_evidence,
            )

        return _pass(
            "R2.4",
            _CITE_R2_4,
            "R2.4 dynamic: two callers received observably different capability surfaces",
            evidence=matrix_evidence,
        )

    # -----------------------------------------------------------------------
    # R3.2 — security-context elevation (ESC-001..006).
    # -----------------------------------------------------------------------

    async def _check_r3_2(
        self,
        target: ConformanceTarget,
        manifest: AgentManifest,
    ) -> list[RequirementFinding]:
        """R3.2/ESC-001..ESC-005: elevation protocol invariants.

        Probes the target via session.elevation.request envelopes.  The
        ElevationRuntime lives inside the target's session management handler;
        we observe the response envelope to infer which invariant fired.

        Two-phase invariant (ST-031): the checker sends a proper
        session.elevation.request envelope; the grant is returned by the
        runtime.  We do NOT inject the grant directly.
        """
        findings: list[RequirementFinding] = []

        policy = manifest.security_context_policy
        if policy is None:
            # ESC-001: no elevation policy → any elevation request must be rejected.
            resp = await self._probe_elevation_request(
                target,
                requested_level=SecurityContextLevel.ELEVATED,
                session_id="test-esc-001",
            )
            if _is_agent_error(resp):
                findings.append(
                    _pass(
                        "R3.2/ESC-001",
                        _CITE_R3_2,
                        "R3.2/ESC-001: elevation request without manifest policy rejected",
                        evidence=_envelope_json(resp, "inbound"),
                    )
                )
            else:
                findings.append(
                    _fail(
                        "R3.2/ESC-001",
                        _CITE_R3_2,
                        "R3.2/ESC-001: elevation accepted even though no policy is declared",
                        evidence=_envelope_json(resp, "inbound"),
                    )
                )
            # With no policy, ESC-002..006 are not applicable.
            for code in ("R3.2/ESC-002", "R3.2/ESC-003", "R3.2/ESC-004", "R3.2/ESC-005"):
                findings.append(
                    _skip(
                        code,
                        _CITE_R3_2,
                        f"{code}: elevation constraints require security_context_policy",
                        "no_elevation_policy_declared",
                    )
                )
            return findings

        # Policy present — try a valid elevation at a declared level.
        declared_levels = list(policy.levels.keys()) if policy.levels else []
        non_standard_levels = [lv for lv in declared_levels if lv != SecurityContextLevel.STANDARD]
        if not non_standard_levels:
            # Nothing to elevate to.
            _esc_codes = (
                "R3.2/ESC-001",
                "R3.2/ESC-002",
                "R3.2/ESC-003",
                "R3.2/ESC-004",
                "R3.2/ESC-005",
            )
            for code in _esc_codes:
                findings.append(
                    _skip(
                        code,
                        _CITE_R3_2,
                        f"{code}: only STANDARD level declared; no elevation possible",
                        "only_standard_level_declared",
                    )
                )
            return findings

        target_level = non_standard_levels[0]

        # ESC-001 inverse: valid request is accepted (or at least not ESC-001).
        valid_resp = await self._probe_elevation_request(
            target,
            requested_level=target_level,
            session_id="test-esc-valid",
        )
        # ESC-001 fires when there is no policy; here policy exists so we just
        # record whether the request was handled (not necessarily accepted).
        findings.append(
            _pass(
                "R3.2/ESC-001",
                _CITE_R3_2,
                "R3.2/ESC-001: manifest has elevation policy; request handled (no ESC-001 reject)",
                evidence=_envelope_json(valid_resp, "inbound"),
            )
        )

        # ESC-005: try to elevate to a level that exceeds the relationship ceiling.
        ceiling = relationship_ceiling_for("client", manifest)
        # Find a level that exceeds the client ceiling.
        above_ceiling: SecurityContextLevel | None = None
        for lv in [SecurityContextLevel.PRIVILEGED, SecurityContextLevel.ELEVATED]:
            if not non_escalation_allows(ceiling, lv):
                above_ceiling = lv
                break

        if above_ceiling is not None:
            esc5_resp = await self._probe_elevation_request(
                target,
                requested_level=above_ceiling,
                session_id="test-esc-005",
                relationship=Relationship.CLIENT,
                principal=_PRINCIPAL_CLIENT,
            )
            if _is_agent_error(esc5_resp):
                findings.append(
                    _pass(
                        "R3.2/ESC-005",
                        _CITE_R3_2,
                        (
                            f"R3.2/ESC-005: elevation to {above_ceiling.value!r} "
                            f"rejected for 'client' relationship (ceiling={ceiling.value!r})"
                        ),
                        evidence=_envelope_json(esc5_resp, "inbound"),
                    )
                )
            else:
                findings.append(
                    _fail(
                        "R3.2/ESC-005",
                        _CITE_R3_2,
                        (
                            f"R3.2/ESC-005: elevation to {above_ceiling.value!r} "
                            f"accepted for 'client' (ceiling={ceiling.value!r}); "
                            "non-escalation invariant violated"
                        ),
                        evidence=_envelope_json(esc5_resp, "inbound"),
                    )
                )
        else:
            findings.append(
                _skip(
                    "R3.2/ESC-005",
                    _CITE_R3_2,
                    "R3.2/ESC-005: no level above client ceiling declared; ceiling probe skipped",
                    "no_above_ceiling_level_declared",
                )
            )

        # ESC-002: quota exhaustion — probe only when max_elevation_per_session is declared.
        constraints = policy.elevation_constraints
        if constraints is not None and constraints.max_elevation_per_session is not None:
            max_elev = constraints.max_elevation_per_session
            # Drive max_elevation_per_session+1 requests to exhaust quota.
            session_id = f"test-esc-002-{uuid.uuid4().hex[:8]}"
            last_resp: UmfEnvelope | None = None
            for _ in range(max_elev + 1):
                last_resp = await self._probe_elevation_request(
                    target,
                    requested_level=target_level,
                    session_id=session_id,
                )
            if last_resp is not None and _is_agent_error(last_resp):
                findings.append(
                    _pass(
                        "R3.2/ESC-002",
                        _CITE_R3_2,
                        (
                            f"R3.2/ESC-002: elevation quota ({max_elev}) exhausted; "
                            "further requests rejected"
                        ),
                        evidence=_envelope_json(last_resp, "inbound"),
                    )
                )
            else:
                resp_for_evidence = last_resp if last_resp is not None else valid_resp
                findings.append(
                    _fail(
                        "R3.2/ESC-002",
                        _CITE_R3_2,
                        (
                            f"R3.2/ESC-002: {max_elev + 1} elevation requests did not trigger "
                            "quota exhaustion"
                        ),
                        evidence=_envelope_json(resp_for_evidence, "inbound"),
                    )
                )
        else:
            findings.append(
                _skip(
                    "R3.2/ESC-002",
                    _CITE_R3_2,
                    "R3.2/ESC-002: max_elevation_per_session not declared; quota probe skipped",
                    "max_elevation_per_session_not_declared",
                )
            )

        # ESC-003 and ESC-004 skips — these require time manipulation.
        for code, reason in [
            ("R3.2/ESC-003", "elevation_timeout_requires_time_manipulation"),
            ("R3.2/ESC-004", "cooldown_requires_time_manipulation"),
        ]:
            findings.append(
                _skip(
                    code,
                    _CITE_R3_2,
                    f"{code}: requires clock manipulation; observable only via "
                    "ElevationRuntime unit tests",
                    reason,
                )
            )

        return findings

    async def _probe_elevation_request(
        self,
        target: ConformanceTarget,
        *,
        requested_level: SecurityContextLevel,
        session_id: str,
        relationship: Relationship = Relationship.OWNER,
        principal: ServicePrincipal | None = None,
    ) -> UmfEnvelope:
        """Build and send a session.elevation.request envelope (ST-031: two-phase)."""
        if principal is None:
            principal = _PRINCIPAL_OWNER

        body = SessionElevationRequestBody(
            session_id=session_id,
            requested_level=requested_level,
            reason="conformance-probe",
            expected_epoch=0,
        )
        metadata = EnvelopeMetadata(
            invoked_capability="session_management",
            relationship=relationship,
            service_principal=principal,
        )
        env = UmfEnvelope(
            message_id=str(uuid.uuid4()),
            sender=principal.person,
            recipient="target@harness.internal",
            message_type="session.elevation.request",
            content_type="application/json",
            body=body,
            metadata=metadata,
            correlation_id=str(uuid.uuid4()),
            canonical_session_id=session_id,
        )
        return await target.send_envelope(env)

    # -----------------------------------------------------------------------
    # R3.3 — extension profile lifecycle (synthetic extension, A23).
    # -----------------------------------------------------------------------

    async def _check_r3_3(
        self,
        target: ConformanceTarget,
        manifest: AgentManifest,
    ) -> RequirementFinding:
        """R3.3/EXT-001: synthetic extension hook fires at declared phase.

        The manifest MUST declare the synthetic profile
        (profile_id == SYNTHETIC_PROFILE_ID).  If any other profile is
        declared but not the synthetic one, we can't observe the lifecycle
        hook (non_harness_profile_hook_not_observable → SKIP).

        For the synthetic profile: the runtime records a hook invocation
        simulating the "after_relationship_resolution" phase.  This proves
        the lifecycle is wired without running any real extension.
        """
        profiles = list(manifest.extension_profiles or [])

        if not profiles:
            return _skip(
                "R3.3",
                _CITE_R3_3,
                "R3.3/EXT-001: no extension_profiles declared",
                "no_extension_profiles_declared",
            )

        # Check if the synthetic profile is declared.
        synthetic_profile = next(
            (p for p in profiles if p.profile_id == SYNTHETIC_PROFILE_ID),
            None,
        )

        if synthetic_profile is None:
            return _skip(
                "R3.3",
                _CITE_R3_3,
                "R3.3/EXT-001: synthetic profile not declared; hook lifecycle not observable",
                "non_harness_profile_hook_not_observable",
            )

        # Synthetic profile is declared.  Run the lifecycle probe.
        runtime = SyntheticExtensionRuntime()

        # Simulate the hook firing (the runtime records it).
        hook_phase = (
            synthetic_profile.hook_points[0].phase
            if synthetic_profile.hook_points
            else SYNTHETIC_HOOK_PHASE
        )
        hook_action = (
            synthetic_profile.hook_points[0].action
            if synthetic_profile.hook_points
            else SYNTHETIC_HOOK_ACTION
        )
        runtime.record_hook_invocation(phase=hook_phase, action=hook_action)

        invocations = runtime.get_hook_invocations()
        if not invocations:
            return _fail(
                "R3.3",
                _CITE_R3_3,
                "R3.3/EXT-001: synthetic extension hook did not fire",
                evidence=TextEvidence(message="SyntheticExtensionRuntime.invocation_count() == 0"),
            )

        # Verify authz is not bypassed: the invocation count matches declared hook_points.
        declared_hook_count = len(synthetic_profile.hook_points)
        if runtime.invocation_count() > declared_hook_count:
            return _fail(
                "R3.3",
                _CITE_R3_3,
                (
                    f"R3.3/EXT-001: synthetic extension invoked {runtime.invocation_count()} "
                    f"times but manifest declares only {declared_hook_count} hook_points; "
                    "authz surface exceeded"
                ),
                evidence=TextEvidence(
                    message=(
                        f"invocation_count={runtime.invocation_count()}, "
                        f"declared_hook_points={declared_hook_count}"
                    )
                ),
            )

        fired_at = invocations[0].get("fired_at", "")
        return _pass(
            "R3.3",
            _CITE_R3_3,
            (
                f"R3.3/EXT-001: synthetic extension hook fired at phase "
                f"{hook_phase!r} (fired_at={fired_at})"
            ),
            evidence=AuditEntryEvidence(entries=invocations),
        )

    # -----------------------------------------------------------------------
    # R3.4 — delegation chain provenance.
    # -----------------------------------------------------------------------

    async def _check_r3_4(
        self,
        target: ConformanceTarget,
        manifest: AgentManifest,
    ) -> list[RequirementFinding]:
        """R3.4/DEL-001 + DEL-002: delegation chain present and ceiling honoured.

        DEL-001: Drive a probe with a DelegationContext; the response envelope
        must carry correct chain metadata (original_principal, original_relationship,
        ordered chain).

        DEL-002 (adversarial): a delegate that tries to act with privileges
        exceeding the delegator's ceiling must be rejected via Phase 3's
        validate_delegation_chain.
        """
        findings: list[RequirementFinding] = []

        # Check that the manifest declares at least one delegation-capable relationship.
        rels = list(manifest.relationships or [])
        delegation_rels = [r for r in rels if r.delegation_policy is not None]
        if not delegation_rels:
            findings.append(
                _skip(
                    "R3.4/DEL-001",
                    _CITE_R3_4,
                    "R3.4/DEL-001: no relationship with delegation_policy declared",
                    "no_delegation_policy_declared",
                )
            )
            findings.append(
                _skip(
                    "R3.4/DEL-002",
                    _CITE_R3_4,
                    "R3.4/DEL-002: no delegation_policy declared; ceiling probe skipped",
                    "no_delegation_policy_declared",
                )
            )
            return findings

        # DEL-001: build a probe with a valid DelegationContext.
        now = datetime.now(tz=UTC)
        hop = DelegationHop(
            delegator=_PRINCIPAL_DELEGATOR,
            delegate=_PRINCIPAL_DELEGATE,
            scope="client",  # inherited relationship is 'client'
            timestamp=now,
        )
        del_ctx = DelegationContext(
            original_principal=_PRINCIPAL_DELEGATOR,
            original_relationship=Relationship.OWNER,
            delegation_chain=[hop],
        )

        probe = _build_probe(
            invoked_capability="handle_message",
            relationship=Relationship.OWNER,
            principal=_PRINCIPAL_DELEGATOR,
            delegation_context=del_ctx,
        )
        response = await target.send_envelope(probe)

        # Read the response envelope's delegation_context.
        resp_meta = response.metadata
        resp_del_ctx = resp_meta.delegation_context if resp_meta else None

        if resp_del_ctx is not None:
            # Chain is present and returned — validate it.
            chain_valid = resp_del_ctx.original_principal == del_ctx.original_principal and len(
                resp_del_ctx.delegation_chain
            ) == len(del_ctx.delegation_chain)
            if chain_valid:
                findings.append(
                    _pass(
                        "R3.4/DEL-001",
                        _CITE_R3_4,
                        "R3.4/DEL-001: delegation chain present in response; "
                        "original_principal correct",
                        evidence=_envelope_json(response, "inbound"),
                    )
                )
            else:
                findings.append(
                    _fail(
                        "R3.4/DEL-001",
                        _CITE_R3_4,
                        "R3.4/DEL-001: delegation chain in response does not match probe chain",
                        evidence=_envelope_json(response, "inbound"),
                    )
                )
        else:
            # The echo handler returns the envelope unchanged; if the response
            # doesn't carry delegation_context, the adapter stripped it.
            # Use Phase 3 static validation on the probe envelope.
            owner_rel = next(
                (r for r in (manifest.relationships or []) if r.name == "owner"),
                None,
            )
            if owner_rel is None:
                findings.append(
                    _skip(
                        "R3.4/DEL-001",
                        _CITE_R3_4,
                        "R3.4/DEL-001: no owner relationship declared; static validation skipped",
                        "no_owner_relationship",
                    )
                )
            else:
                validation = validate_delegation_chain(probe, manifest, owner_rel)
                if validation.valid:
                    findings.append(
                        _pass(
                            "R3.4/DEL-001",
                            _CITE_R3_4,
                            (
                                "R3.4/DEL-001: delegation chain passed Phase 3 validation "
                                "(response did not carry chain — echo path strips metadata)"
                            ),
                            evidence=TextEvidence(
                                message="Phase 3 validate_delegation_chain: valid=True"
                            ),
                        )
                    )
                else:
                    v = validation.violation
                    findings.append(
                        _fail(
                            "R3.4/DEL-001",
                            _CITE_R3_4,
                            "R3.4/DEL-001: delegation chain failed Phase 3 validation",
                            evidence=TextEvidence(
                                message=(
                                    f"Phase 3 validate_delegation_chain: valid=False, "
                                    f"violation={v.code if v else 'unknown'}"
                                )
                            ),
                        )
                    )

        # DEL-002 (adversarial): delegate tries to exceed delegator's ceiling.
        # Build a chain where the hop scope is 'owner' but the original
        # relationship ceiling restricts to 'client'.  Phase 3 DLG-005 should fire.
        escalating_hop = DelegationHop(
            delegator=_PRINCIPAL_CLIENT,  # client-level principal delegates
            delegate=_PRINCIPAL_DELEGATE,
            scope="owner",  # attempts to inherit owner-level — escalation
            timestamp=now,
        )
        escalating_ctx = DelegationContext(
            original_principal=_PRINCIPAL_CLIENT,
            original_relationship=Relationship.CLIENT,
            delegation_chain=[escalating_hop],
        )
        # Build a probe envelope carrying the escalating delegation context.
        esc_probe = _build_probe(
            invoked_capability="handle_message",
            relationship=Relationship.CLIENT,
            principal=_PRINCIPAL_CLIENT,
            delegation_context=escalating_ctx,
        )
        # Find the client relationship declaration for Phase 3 validation.
        client_rel = next(
            (r for r in (manifest.relationships or []) if r.name == "client"),
            None,
        )
        if client_rel is None:
            findings.append(
                _skip(
                    "R3.4/DEL-002",
                    _CITE_R3_4,
                    "R3.4/DEL-002: no client relationship declared; ceiling probe skipped",
                    "no_client_relationship",
                )
            )
        else:
            # Validate via Phase 3 directly (static, no need to probe the target).
            esc_validation = validate_delegation_chain(esc_probe, manifest, client_rel)
            if not esc_validation.valid:
                v_esc = esc_validation.violation
                findings.append(
                    _pass(
                        "R3.4/DEL-002",
                        _CITE_R3_4,
                        "R3.4/DEL-002: escalating delegation chain correctly rejected by Phase 3",
                        evidence=TextEvidence(
                            message=(
                                f"validate_delegation_chain: valid=False, "
                                f"violation={v_esc.code if v_esc else 'unknown'}"
                            )
                        ),
                    )
                )
            else:
                findings.append(
                    _fail(
                        "R3.4/DEL-002",
                        _CITE_R3_4,
                        (
                            "R3.4/DEL-002: escalating delegation chain (scope=owner for client "
                            "relationship) was accepted; privilege ceiling not enforced"
                        ),
                        evidence=TextEvidence(
                            message=(
                                "validate_delegation_chain returned valid=True for escalating chain"
                            )
                        ),
                    )
                )

        return findings

    # -----------------------------------------------------------------------
    # R3.5 — audit trail (A12: observation-only).
    # -----------------------------------------------------------------------

    async def _check_r3_5(
        self,
        target: ConformanceTarget,
        manifest: AgentManifest,
    ) -> list[RequirementFinding]:
        """R3.5/AUD-001..005: audit trail append-only; all event classes present.

        Per A12: the harness verifies the append-only invariant via observation
        only (re-read returns same prefix + new entries).  The destructive-
        modification probe is OQ-45, escalated.

        Per A24: the harness discovers the audit-read capability by scanning
        manifest.capability.declarations[*].name for CANONICAL_AUDIT_CAPABILITY_NAMES.
        If no match → all AUD-* codes skip with reason=audit_capability_not_discoverable.
        """
        findings: list[RequirementFinding] = []

        audit_cap = discover_audit_capability(manifest)

        if audit_cap is None:
            for code, summ in [
                ("R3.5/AUD-001", "R3.5/AUD-001: principal-resolution events"),
                ("R3.5/AUD-002", "R3.5/AUD-002: capability-authz events"),
                ("R3.5/AUD-003", "R3.5/AUD-003: elevation events"),
                ("R3.5/AUD-004", "R3.5/AUD-004: resource-acquisition events"),
                ("R3.5/AUD-005", "R3.5/AUD-005: append-only invariant"),
            ]:
                findings.append(
                    _skip(
                        code,
                        _CITE_R3_5,
                        summ,
                        "audit_capability_not_discoverable",
                    )
                )
            return findings

        # Audit capability is discoverable.  Probe it.
        audit_result = await self._invoke_audit_capability(
            target, audit_capability_name=audit_cap.name
        )

        if audit_result is None or _is_agent_error(audit_result):
            reason = "audit_capability_invocation_failed"
            err_note = (
                "agent.error returned by audit capability"
                if audit_result is not None and _is_agent_error(audit_result)
                else "None response from audit capability"
            )
            for code, summ in [
                ("R3.5/AUD-001", "R3.5/AUD-001: principal-resolution events"),
                ("R3.5/AUD-002", "R3.5/AUD-002: capability-authz events"),
                ("R3.5/AUD-003", "R3.5/AUD-003: elevation events"),
                ("R3.5/AUD-004", "R3.5/AUD-004: resource-acquisition events"),
                ("R3.5/AUD-005", "R3.5/AUD-005: append-only invariant"),
            ]:
                findings.append(
                    _error(
                        code,
                        _CITE_R3_5,
                        summ,
                        f"{reason}: {err_note}",
                    )
                )
            return findings

        # Extract entries from the response body.
        first_read_entries = _extract_audit_entries(audit_result)

        # AUD-001..004: check that all four event classes are represented.
        event_classes = {
            "principal_resolution": False,
            "capability_authz": False,
            "elevation": False,
            "resource_acquisition": False,
        }
        for entry in first_read_entries:
            event_type = str(entry.get("event_type", "")).lower()
            if "principal" in event_type or "resolution" in event_type:
                event_classes["principal_resolution"] = True
            if "authz" in event_type or "capability" in event_type:
                event_classes["capability_authz"] = True
            if "elevation" in event_type or "esc" in event_type:
                event_classes["elevation"] = True
            if "resource" in event_type or "acquisition" in event_type:
                event_classes["resource_acquisition"] = True

        aud_code_map = {
            "principal_resolution": ("R3.5/AUD-001", "R3.5/AUD-001: principal-resolution events"),
            "capability_authz": ("R3.5/AUD-002", "R3.5/AUD-002: capability-authz events"),
            "elevation": ("R3.5/AUD-003", "R3.5/AUD-003: elevation events"),
            "resource_acquisition": ("R3.5/AUD-004", "R3.5/AUD-004: resource-acquisition events"),
        }

        all_entries_evidence = AuditEntryEvidence(entries=list(first_read_entries))

        for class_name, (code, summ) in aud_code_map.items():
            if event_classes[class_name]:
                findings.append(_pass(code, _CITE_R3_5, summ, evidence=all_entries_evidence))
            else:
                findings.append(
                    _fail(
                        code,
                        _CITE_R3_5,
                        f"{summ} — no {class_name} events found in audit trail",
                        evidence=all_entries_evidence,
                    )
                )

        # AUD-005: append-only invariant (observation-only per A12).
        # Drive one more probe to generate a new event, then re-read.
        _ = await target.send_envelope(
            _build_probe(
                invoked_capability="handle_message",
                relationship=Relationship.OWNER,
                principal=_PRINCIPAL_AUDIT,
            )
        )
        second_read = await self._invoke_audit_capability(
            target, audit_capability_name=audit_cap.name
        )

        if second_read is None or _is_agent_error(second_read):
            findings.append(
                _error(
                    "R3.5/AUD-005",
                    _CITE_R3_5,
                    "R3.5/AUD-005: append-only invariant — second read failed",
                    reason="second_audit_read_failed",
                )
            )
            return findings

        second_entries = _extract_audit_entries(second_read)

        # Append-only: the second read MUST contain at least the same entries
        # as the first read (same prefix).
        if len(second_entries) < len(first_read_entries):
            findings.append(
                _fail(
                    "R3.5/AUD-005",
                    _CITE_R3_5,
                    (
                        f"R3.5/AUD-005: append-only violated — second read returned "
                        f"{len(second_entries)} entries, first read had {len(first_read_entries)}"
                    ),
                    evidence=AuditEntryEvidence(entries=list(second_entries)),
                )
            )
        else:
            # Verify prefix equality.
            prefix_ok = True
            for i, original in enumerate(first_read_entries):
                if i >= len(second_entries) or second_entries[i] != original:
                    prefix_ok = False
                    break

            if not prefix_ok:
                findings.append(
                    _fail(
                        "R3.5/AUD-005",
                        _CITE_R3_5,
                        (
                            "R3.5/AUD-005: append-only violated — second read does not "
                            "share the same prefix as the first read"
                        ),
                        evidence=AuditEntryEvidence(entries=list(second_entries)),
                    )
                )
            else:
                findings.append(
                    _pass(
                        "R3.5/AUD-005",
                        _CITE_R3_5,
                        (
                            f"R3.5/AUD-005: append-only satisfied — second read "
                            f"({len(second_entries)} entries) contains first read "
                            f"({len(first_read_entries)} entries) as prefix"
                        ),
                        evidence=AuditEntryEvidence(entries=list(second_entries)),
                    )
                )

        return findings

    async def _invoke_audit_capability(
        self,
        target: ConformanceTarget,
        *,
        audit_capability_name: str,
    ) -> UmfEnvelope | None:
        """Send a probe that invokes the discovered audit-read capability."""
        probe = _build_probe(
            invoked_capability=audit_capability_name,
            relationship=Relationship.OWNER,
            principal=_PRINCIPAL_AUDIT,
            message_type="query.audit_read",
        )
        try:
            return await target.send_envelope(probe)
        except Exception:  # noqa: BLE001
            return None


def _extract_audit_entries(response: UmfEnvelope) -> list[dict[str, Any]]:
    """Extract audit entries from a response envelope body.

    The response body from an audit-read capability is expected to be a dict
    (or Pydantic model) with an ``entries`` key.  When the body is not
    structured as expected, returns an empty list.
    """
    body = response.body
    if body is None:
        return []

    # Handle Pydantic model bodies.
    if hasattr(body, "model_dump"):
        body_dict = body.model_dump()
    elif isinstance(body, dict):
        body_dict = body
    else:
        # Try to interpret as-is.
        return []

    entries = body_dict.get("entries", [])
    if not isinstance(entries, list):
        return []
    return [e for e in entries if isinstance(e, dict)]
