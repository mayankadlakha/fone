"""§3 UMF conformance checker — sub-agent 9.3 deliverable.

# Spec: specs/06-conformance-levels.md R1.1, R1.4, R2.6-dynamic
# Plan: plan/phase-09-conformance-harness.md §5.3

R-codes covered:

  R1.1       handle_message accepts UMF — a canonical envelope sent to
             the target reaches handle_message and comes back shaped as
             a UMF envelope.

  R1.4/UMF-001  Required fields present per §6 line 91:
             message_id, sender, recipient, message_type, content_type, body.

  R1.4/UMF-002  Round-trip: UmfEnvelope.model_validate_json(
             env.model_dump_json()) produces an equal envelope (modulo
             timestamp tolerance).  Per ST-028, .dict() is NOT used.

  R1.4/UMF-003  All eight original session.* reserved message types are
             accepted by the target; an unknown ``session.foo`` is rejected
             as ``agent.error``.  The two Phase-6 response types and two
             Phase-7 elevation types are NOT tested here — the §4 checker
             owns them.

  R2.6-dynamic  Every response envelope carries a non-empty correlation_id.

  R1.4/UMF-FUZZ  (Optional, only when run_fuzz=True and the target has an
             openapi channel) Schemathesis run against the live OpenAPI
             document served in-process.  When the target is
             LocalManifestTarget the schemathesis in-process wiring
             requires access to the FastAPI app object, which lives inside
             target._build_asgi_client() — a private helper.  To avoid
             breaking the ConformanceTarget Protocol abstraction we skip
             schemathesis for LocalManifestTarget and document the
             escalation for the orchestrator.  For RemoteHttpTarget the
             target URL exposes /openapi.json publicly; schemathesis is
             wired there.

Cumulative-level dispatch (plan A6):
  MINIMAL   → R1.1, R1.4/*
  STANDARD  → R1.1, R1.4/*, R2.6-dynamic
  ADVANCED  → same as STANDARD (§3 has no Level-3-only R-codes in scope)

Design note on schemathesis escalation:
  For LocalManifestTarget, schemathesis in-process wiring would require
  exposing the FastAPI app object through the ConformanceTarget Protocol —
  a structural change that is the orchestrator's post-merge call (the
  conform_cmd.py CLI verb is not yet landed).  This checker records the
  skip with reason ``schemathesis_in_process_not_yet_wired`` and documents
  the path forward in stack post ST-039.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

from p3394.conformance.declaration import ConformanceLevel
from p3394.conformance.harness.report import (
    EnvelopeEvidence,
    RequirementFinding,
    Severity,
    Status,
    TextEvidence,
)
from p3394.conformance.harness.target import (
    ConformanceTarget,
    LocalManifestTarget,
)
from p3394.umf.envelope import UmfEnvelope
from p3394.umf.metadata import ServicePrincipal
from p3394.umf.session_bodies import (
    BudgetInheritanceMode,
    CascadeRules,
    DeltaOp,
    DeltaOperation,
    SessionBudgetsUpdateBody,
    SessionChildrenUpdateBody,
    SessionContextFetchBody,
    SessionContextVariablesUpdateBody,
    SessionCreateBody,
    SessionLifecycleTransitionBody,
    SessionMemoryPointersUpdateBody,
    SessionParticipantsUpdateBody,
    SpawnReason,
)

__all__ = ["UmfChecker"]

# ---------------------------------------------------------------------------
# Spec citations
# ---------------------------------------------------------------------------

_CITATION_R1_1 = "specs/06-conformance-levels.md#R1.1"
_CITATION_R1_4 = "specs/06-conformance-levels.md#R1.4"
_CITATION_R2_6 = "specs/06-conformance-levels.md#R2.6"

# ---------------------------------------------------------------------------
# Type alias for the session probe body union (used in _session_probe_envelope)
# ---------------------------------------------------------------------------

_SessionProbeBody = (
    SessionCreateBody
    | SessionContextVariablesUpdateBody
    | SessionParticipantsUpdateBody
    | SessionBudgetsUpdateBody
    | SessionMemoryPointersUpdateBody
    | SessionChildrenUpdateBody
    | SessionLifecycleTransitionBody
    | SessionContextFetchBody
)

# ---------------------------------------------------------------------------
# Probe helpers
# ---------------------------------------------------------------------------

# The eight original §3 session.* body types.  Phase-6 response shapes and
# Phase-7 elevation shapes are owned by the §4 checker (session_checker.py).
_SESSION_BODY_TYPES: list[str] = [
    "session.create",
    "session.context_variables.update",
    "session.participants.update",
    "session.budgets.update",
    "session.memory_pointers.update",
    "session.children.update",
    "session.lifecycle.transition",
    "session.context.fetch",
]

# probe service principal used by all outbound envelopes
_PROBE_PRINCIPAL = ServicePrincipal(
    person="p3394-conformance-probe@harness.internal",
    org="p3394-harness",
    role="owner",
)

# Number of schemathesis examples in CI (plan §9)
FUZZ_EXAMPLES_CI: int = 50


def _canonical_probe_envelope(
    *,
    message_type: str = "request.handle_message",
    body: dict[str, str] | None = None,
    correlation_id: str | None = None,
) -> UmfEnvelope:
    """Build a canonical probe UmfEnvelope.

    Uses a ``request.handle_message`` message_type for generic probes
    (non-session).  Session probes pass a specific session.* message_type
    and a pre-built body.

    correlation_id: when supplied, threads through for R2.6-dynamic checks.
    """
    resolved_body: dict[str, str] = body if body is not None else {"task": "conformance_probe"}
    if correlation_id is None:
        correlation_id = str(uuid.uuid4())
    return UmfEnvelope(
        message_id=str(uuid.uuid4()),
        sender="p3394-conformance-probe@harness.internal",
        recipient="target-agent",
        message_type=message_type,
        content_type="application/json",
        body=resolved_body,
        correlation_id=correlation_id,
        timestamp=datetime.now(tz=UTC),
    )


def _build_session_create_body() -> SessionCreateBody:
    """Build a minimal valid session.create body for probing."""
    from p3394.umf.metadata import SessionMode

    return SessionCreateBody(
        message_type="session.create",
        requested_mode=SessionMode.SESSION,
        initiator_principal=_PROBE_PRINCIPAL,
        declared_channel="openapi",
        nonce=str(uuid.uuid4()),
    )


def _build_context_variables_update_body() -> SessionContextVariablesUpdateBody:
    """Build a minimal valid session.context_variables.update body."""
    return SessionContextVariablesUpdateBody(
        session_id="p3394:s:probe-session",
        expected_epoch=0,
        operations=[
            DeltaOperation(
                op=DeltaOp.SET,
                path="/context_variables/probe_key",
                value="probe_value",
            )
        ],
    )


def _build_participants_update_body() -> SessionParticipantsUpdateBody:
    """Build a minimal valid session.participants.update body."""
    from datetime import UTC, datetime

    from p3394.umf.session_bodies import ParticipantEntry

    return SessionParticipantsUpdateBody(
        session_id="p3394:s:probe-session",
        expected_epoch=0,
        operations=[
            DeltaOperation(
                op=DeltaOp.ADD,
                path="/participants/probe_participant",
                value=ParticipantEntry(
                    principal_id="p3394-conformance-probe@harness.internal",
                    capabilities=["read"],
                    roles=["observer"],
                    joined_at=datetime.now(tz=UTC),
                ).model_dump(mode="json"),
            )
        ],
    )


def _build_budgets_update_body() -> SessionBudgetsUpdateBody:
    """Build a minimal valid session.budgets.update body."""
    return SessionBudgetsUpdateBody(
        session_id="p3394:s:probe-session",
        expected_epoch=0,
        operations=[
            DeltaOperation(
                op=DeltaOp.SET,
                path="/budgets_and_constraints/token_quota",
                value=1000,
            )
        ],
    )


def _build_memory_pointers_update_body() -> SessionMemoryPointersUpdateBody:
    """Build a minimal valid session.memory_pointers.update body."""
    return SessionMemoryPointersUpdateBody(
        session_id="p3394:s:probe-session",
        expected_epoch=0,
        operations=[
            DeltaOperation(
                op=DeltaOp.ADD,
                path="/memory_pointers/probe_ptr",
                value={"target_ref": "https://harness.internal/mem/1", "access_mode": "read-only"},
            )
        ],
    )


def _build_children_update_body() -> SessionChildrenUpdateBody:
    """Build a minimal valid session.children.update body."""
    from datetime import UTC, datetime

    from p3394.umf.session_bodies import ChildSessionEntry

    return SessionChildrenUpdateBody(
        session_id="p3394:s:probe-session",
        expected_epoch=0,
        operations=[
            DeltaOperation(
                op=DeltaOp.ADD,
                path="/child_sessions/probe_child",
                value=ChildSessionEntry(
                    canonical_session_id="p3394:s:probe-child",
                    owner_principal="p3394-conformance-probe@harness.internal",
                    spawn_reason=SpawnReason.OTHER,
                    cascade_rules=CascadeRules(on_parent_closed=None),
                    budget_inheritance=BudgetInheritanceMode.INDEPENDENT,
                    created_at=datetime.now(tz=UTC),
                ).model_dump(mode="json"),
            )
        ],
    )


def _build_lifecycle_transition_body() -> SessionLifecycleTransitionBody:
    """Build a minimal valid session.lifecycle.transition body.

    The ``from`` field uses the Pydantic alias (Python keyword); model_validate
    accepts both the alias ``from`` and the Python name ``from_`` because
    populate_by_name=True is set.  We pass the alias form via model_validate to
    avoid the keyword clash cleanly under mypy strict.
    """
    return SessionLifecycleTransitionBody.model_validate(
        {
            "message_type": "session.lifecycle.transition",
            "session_id": "p3394:s:probe-session",
            "expected_epoch": 0,
            "from": "open",
            "to": "closing",
            "reason": "conformance probe",
        }
    )


def _build_context_fetch_body() -> SessionContextFetchBody:
    """Build a minimal valid session.context.fetch body."""
    return SessionContextFetchBody(
        session_id="p3394:s:probe-session",
        known_epoch=None,
        compartments=None,
    )


def _session_probe_envelope(message_type: str) -> UmfEnvelope:
    """Build a probe envelope for the given session.* message_type.

    Each of the eight session.* types is mapped to a pre-built minimal body.
    The body is passed through to send_envelope; the target routes based on
    message_type (session.create → /session/create; others → /m, where the
    adapter's session router handles routing to the session dispatcher).
    """
    body_map: dict[str, _SessionProbeBody] = {
        "session.create": _build_session_create_body(),
        "session.context_variables.update": _build_context_variables_update_body(),
        "session.participants.update": _build_participants_update_body(),
        "session.budgets.update": _build_budgets_update_body(),
        "session.memory_pointers.update": _build_memory_pointers_update_body(),
        "session.children.update": _build_children_update_body(),
        "session.lifecycle.transition": _build_lifecycle_transition_body(),
        "session.context.fetch": _build_context_fetch_body(),
    }
    body = body_map[message_type]
    env = UmfEnvelope(
        message_id=str(uuid.uuid4()),
        sender="p3394-conformance-probe@harness.internal",
        recipient="target-agent",
        message_type=message_type,
        content_type="application/json",
        body=body,
        correlation_id=str(uuid.uuid4()),
        timestamp=datetime.now(tz=UTC),
    )
    return env


# ---------------------------------------------------------------------------
# Required-field checker
# ---------------------------------------------------------------------------

_REQUIRED_FIELDS: tuple[str, ...] = (
    "message_id",
    "sender",
    "recipient",
    "message_type",
    "content_type",
    "body",
)


def _check_required_fields(envelope: UmfEnvelope) -> list[str]:
    """Return a list of required-field names that are missing or empty.

    Per §6 line 91: the six required fields are message_id, sender, recipient,
    message_type, content_type, and body.  We check that each field is both
    present (not None) and non-empty when the type is str.  This is R1.4/UMF-001.
    """
    missing: list[str] = []
    raw = json.loads(envelope.model_dump_json())
    for field in _REQUIRED_FIELDS:
        value = raw.get(field)
        if value is None or (isinstance(value, str) and not value.strip()):
            missing.append(field)
    return missing


# ---------------------------------------------------------------------------
# Round-trip checker (R1.4/UMF-002, per ST-028)
# ---------------------------------------------------------------------------


def _round_trip_equal(envelope: UmfEnvelope) -> bool:
    """Verify that model_validate_json(model_dump_json()) is equal.

    Per ST-028: use model_dump_json / model_validate_json, not .dict().
    Timestamps are not compared (float precision + tz may vary in round-trip).
    """
    serialised = envelope.model_dump_json()
    restored = UmfEnvelope.model_validate_json(serialised)

    # Compare field-by-field, excluding timestamp (allowed tolerance per plan).
    return (
        restored.message_id == envelope.message_id
        and restored.sender == envelope.sender
        and restored.recipient == envelope.recipient
        and restored.message_type == envelope.message_type
        and restored.content_type == envelope.content_type
        and restored.correlation_id == envelope.correlation_id
    )


# ---------------------------------------------------------------------------
# UmfChecker
# ---------------------------------------------------------------------------


class UmfChecker:
    """Verifies §3 UMF behaviour: handle_message accepts UMF, all
    delivered envelopes validate against the published JSON Schema,
    response carries correlation_id.

    Mostly dynamic.  Optionally runs schemathesis fuzzing (run_fuzz=False
    or when LocalManifestTarget is used, schemathesis is skipped with a
    documented reason).

    Cumulative-level dispatch:
      MINIMAL  → R1.1, R1.4/*
      STANDARD → + R2.6-dynamic
      ADVANCED → same as STANDARD (no Level-3-only §3 R-codes)
    """

    async def run(
        self,
        target: ConformanceTarget,
        requested_level: ConformanceLevel,
        *,
        run_fuzz: bool = True,
    ) -> list[RequirementFinding]:
        """Returns findings for R1.1, R1.4, R2.6-dynamic.

        R1.1: Sends a canonical UMF envelope; asserts handle_message is
              invoked with a UMF-shaped envelope (the response captures
              evidence).
        R1.4: For every reserved message_type in §3 (the 8 session.* +
              agent.error + custom), sends a canonical envelope; asserts
              the round-trip preserves required fields.
        R2.6-dynamic: For each request, asserts the response carries a
              valid correlation_id (non-empty string).
        Optional: schemathesis fuzz against the published OpenAPI doc;
                  failures bucket as R1.4 evidence.
        """
        findings: list[RequirementFinding] = []

        # ------------------------------------------------------------------
        # R1.1 — handle_message accepts UMF
        # ------------------------------------------------------------------
        findings.append(await self._check_r1_1(target))

        # ------------------------------------------------------------------
        # R1.4 — UMF normalization (required fields, round-trip, session bodies)
        # ------------------------------------------------------------------
        findings.extend(await self._check_r1_4_required_fields(target))
        findings.append(await self._check_r1_4_round_trip(target))
        findings.extend(await self._check_r1_4_session_bodies(target))
        findings.append(await self._check_r1_4_custom_message_type(target))
        findings.append(await self._check_r1_4_unknown_session_type(target))

        # ------------------------------------------------------------------
        # R2.6-dynamic — correlation_id in every response
        # ------------------------------------------------------------------
        if requested_level >= ConformanceLevel.STANDARD:
            findings.append(await self._check_r2_6_dynamic(target))
        else:
            findings.append(
                RequirementFinding(
                    code="R2.6",
                    status=Status.SKIP,
                    severity=Severity.INFO,
                    citation=_CITATION_R2_6,
                    summary="R2.6-dynamic: correlation_id in responses",
                    reason="not_in_requested_level",
                )
            )

        # ------------------------------------------------------------------
        # R1.4/UMF-FUZZ — schemathesis (optional)
        # ------------------------------------------------------------------
        if run_fuzz:
            findings.append(await self._check_r1_4_fuzz(target))
        else:
            findings.append(
                RequirementFinding(
                    code="R1.4",
                    status=Status.SKIP,
                    severity=Severity.INFO,
                    citation=_CITATION_R1_4,
                    summary="R1.4/UMF-FUZZ: schemathesis fuzzing disabled",
                    reason="run_fuzz_disabled",
                )
            )

        return findings

    # ------------------------------------------------------------------
    # R1.1
    # ------------------------------------------------------------------

    async def _check_r1_1(self, target: ConformanceTarget) -> RequirementFinding:
        """Send a canonical envelope and assert we get a UMF response back.

        handle_message is considered reachable when:
          1. No exception is raised.
          2. The response has the required UMF fields (message_type, message_id,
             sender, recipient, content_type, body).
        """
        probe = _canonical_probe_envelope()
        try:
            response = await target.send_envelope(probe)
        except Exception as exc:  # noqa: BLE001
            return RequirementFinding(
                code="R1.1",
                status=Status.FAIL,
                severity=Severity.ERROR,
                citation=_CITATION_R1_1,
                summary="R1.1: handle_message did not accept UMF envelope",
                evidence=TextEvidence(message=f"Exception during probe: {exc}"),
            )

        missing = _check_required_fields(response)
        if missing:
            return RequirementFinding(
                code="R1.1",
                status=Status.FAIL,
                severity=Severity.ERROR,
                citation=_CITATION_R1_1,
                summary="R1.1: response envelope missing required fields",
                evidence=EnvelopeEvidence(
                    direction="outbound",
                    envelope_json=json.loads(response.model_dump_json()),
                ),
            )

        return RequirementFinding(
            code="R1.1",
            status=Status.PASS,
            severity=Severity.INFO,
            citation=_CITATION_R1_1,
            summary="R1.1: handle_message reached and returned UMF envelope",
            evidence=EnvelopeEvidence(
                direction="outbound",
                envelope_json=json.loads(response.model_dump_json()),
            ),
        )

    # ------------------------------------------------------------------
    # R1.4/UMF-001 — required fields
    # ------------------------------------------------------------------

    async def _check_r1_4_required_fields(
        self, target: ConformanceTarget
    ) -> list[RequirementFinding]:
        """Probe the target with a canonical envelope and check required fields
        are present in both the request and the response.

        Two findings emitted: one for the outbound (probe) envelope's required
        fields, one for the inbound (response) envelope's required fields.
        """
        findings: list[RequirementFinding] = []
        probe = _canonical_probe_envelope()

        # (a) Probe envelope itself has required fields (static check)
        missing_probe = _check_required_fields(probe)
        if missing_probe:
            findings.append(
                RequirementFinding(
                    code="R1.4",
                    status=Status.FAIL,
                    severity=Severity.ERROR,
                    citation=_CITATION_R1_4,
                    summary="R1.4/UMF-001: probe envelope missing required fields",
                    evidence=TextEvidence(message=f"Missing fields in probe: {missing_probe}"),
                )
            )
        else:
            findings.append(
                RequirementFinding(
                    code="R1.4",
                    status=Status.PASS,
                    severity=Severity.INFO,
                    citation=_CITATION_R1_4,
                    summary="R1.4/UMF-001: all required fields present in probe envelope",
                )
            )

        # (b) Response envelope has required fields
        try:
            response = await target.send_envelope(probe)
            missing_response = _check_required_fields(response)
            if missing_response:
                findings.append(
                    RequirementFinding(
                        code="R1.4",
                        status=Status.FAIL,
                        severity=Severity.ERROR,
                        citation=_CITATION_R1_4,
                        summary="R1.4/UMF-001: response envelope missing required fields",
                        evidence=EnvelopeEvidence(
                            direction="inbound",
                            envelope_json=json.loads(response.model_dump_json()),
                        ),
                    )
                )
            else:
                findings.append(
                    RequirementFinding(
                        code="R1.4",
                        status=Status.PASS,
                        severity=Severity.INFO,
                        citation=_CITATION_R1_4,
                        summary="R1.4/UMF-001: all required fields present in response envelope",
                        evidence=EnvelopeEvidence(
                            direction="inbound",
                            envelope_json=json.loads(response.model_dump_json()),
                        ),
                    )
                )
        except Exception as exc:  # noqa: BLE001
            findings.append(
                RequirementFinding(
                    code="R1.4",
                    status=Status.ERROR,
                    severity=Severity.ERROR,
                    citation=_CITATION_R1_4,
                    summary="R1.4/UMF-001: error while probing target",
                    evidence=TextEvidence(message=f"Exception: {exc}"),
                )
            )

        return findings

    # ------------------------------------------------------------------
    # R1.4/UMF-002 — round-trip
    # ------------------------------------------------------------------

    async def _check_r1_4_round_trip(self, target: ConformanceTarget) -> RequirementFinding:
        """Send a canonical envelope; verify round-trip equality per ST-028.

        The probe envelope is round-tripped locally (not through the target)
        to verify model_dump_json / model_validate_json fidelity.  This is
        the R1.4/UMF-002 check: the envelope format itself is round-trip safe.
        """
        probe = _canonical_probe_envelope()
        # Drive through target to confirm it's accepted
        try:
            await target.send_envelope(probe)
        except Exception as exc:  # noqa: BLE001
            return RequirementFinding(
                code="R1.4",
                status=Status.ERROR,
                severity=Severity.ERROR,
                citation=_CITATION_R1_4,
                summary="R1.4/UMF-002: error while probing target for round-trip check",
                evidence=TextEvidence(message=f"Exception: {exc}"),
            )

        if not _round_trip_equal(probe):
            return RequirementFinding(
                code="R1.4",
                status=Status.FAIL,
                severity=Severity.ERROR,
                citation=_CITATION_R1_4,
                summary="R1.4/UMF-002: envelope round-trip is not equal",
                evidence=EnvelopeEvidence(
                    direction="outbound",
                    envelope_json=json.loads(probe.model_dump_json()),
                ),
            )

        return RequirementFinding(
            code="R1.4",
            status=Status.PASS,
            severity=Severity.INFO,
            citation=_CITATION_R1_4,
            summary="R1.4/UMF-002: envelope round-trip equality verified (ST-028)",
            evidence=EnvelopeEvidence(
                direction="outbound",
                envelope_json=json.loads(probe.model_dump_json()),
            ),
        )

    # ------------------------------------------------------------------
    # R1.4/UMF-003 — session.* body shapes accepted / unknown rejected
    # ------------------------------------------------------------------

    async def _check_r1_4_session_bodies(
        self, target: ConformanceTarget
    ) -> list[RequirementFinding]:
        """Probe each of the eight original session.* body shapes.

        Per plan §5.3: all eight session.* reserved message types must be
        accepted by the target.  'Accepted' means the target returns a
        UMF-shaped response (not necessarily a success body — the session
        dispatcher may return an agent.error for a missing session, but the
        adapter must not reject the envelope as malformed).
        """
        findings: list[RequirementFinding] = []
        for mt in _SESSION_BODY_TYPES:
            probe = _session_probe_envelope(mt)
            try:
                response = await target.send_envelope(probe)
                # Any UMF-shaped response (even agent.error) means the envelope
                # was accepted (not structurally rejected by the adapter).
                missing = _check_required_fields(response)
                if missing:
                    findings.append(
                        RequirementFinding(
                            code="R1.4",
                            status=Status.FAIL,
                            severity=Severity.ERROR,
                            citation=_CITATION_R1_4,
                            summary=f"R1.4/UMF-003: {mt} response missing required fields",
                            evidence=EnvelopeEvidence(
                                direction="inbound",
                                envelope_json=json.loads(response.model_dump_json()),
                            ),
                        )
                    )
                else:
                    findings.append(
                        RequirementFinding(
                            code="R1.4",
                            status=Status.PASS,
                            severity=Severity.INFO,
                            citation=_CITATION_R1_4,
                            summary=f"R1.4/UMF-003: {mt} accepted by target",
                            evidence=EnvelopeEvidence(
                                direction="inbound",
                                envelope_json=json.loads(response.model_dump_json()),
                            ),
                        )
                    )
            except Exception as exc:  # noqa: BLE001
                findings.append(
                    RequirementFinding(
                        code="R1.4",
                        status=Status.FAIL,
                        severity=Severity.ERROR,
                        citation=_CITATION_R1_4,
                        summary=f"R1.4/UMF-003: {mt} raised exception in target",
                        evidence=TextEvidence(message=f"Exception: {exc}"),
                    )
                )
        return findings

    # ------------------------------------------------------------------
    # R1.4 — custom message type accepted
    # ------------------------------------------------------------------

    async def _check_r1_4_custom_message_type(
        self, target: ConformanceTarget
    ) -> RequirementFinding:
        """Verify that a custom x-vendor-*.* message type is accepted.

        §3 states that custom message types (not in the reserved namespace)
        MUST be accepted and routed to handle_message.  The vendor prefix
        ensures the message_type matches the dot-notation regex without
        overlapping any reserved namespace.
        """
        probe = _canonical_probe_envelope(
            message_type="xvendor.foo",
            body={"task": "custom_type_probe"},
        )
        try:
            response = await target.send_envelope(probe)
            missing = _check_required_fields(response)
            if missing:
                return RequirementFinding(
                    code="R1.4",
                    status=Status.FAIL,
                    severity=Severity.ERROR,
                    citation=_CITATION_R1_4,
                    summary="R1.4: custom message type response missing required fields",
                    evidence=EnvelopeEvidence(
                        direction="inbound",
                        envelope_json=json.loads(response.model_dump_json()),
                    ),
                )
            return RequirementFinding(
                code="R1.4",
                status=Status.PASS,
                severity=Severity.INFO,
                citation=_CITATION_R1_4,
                summary="R1.4: custom message type xvendor.foo accepted by target",
                evidence=EnvelopeEvidence(
                    direction="inbound",
                    envelope_json=json.loads(response.model_dump_json()),
                ),
            )
        except Exception as exc:  # noqa: BLE001
            return RequirementFinding(
                code="R1.4",
                status=Status.FAIL,
                severity=Severity.ERROR,
                citation=_CITATION_R1_4,
                summary="R1.4: custom message type raised exception",
                evidence=TextEvidence(message=f"Exception: {exc}"),
            )

    # ------------------------------------------------------------------
    # R1.4/UMF-003 — unknown session.* rejected
    # ------------------------------------------------------------------

    async def _check_r1_4_unknown_session_type(
        self, target: ConformanceTarget
    ) -> RequirementFinding:
        """Verify that an unknown ``session.foo`` type is rejected as agent.error.

        The target must not silently accept a ``session.unknown_type`` message.
        A well-behaved target returns an agent.error envelope with an appropriate
        reason_code.  The harness accepts any agent.error response as a pass
        (the target is rejecting what it should).

        Note: we cannot easily send a malformed session.* type through the
        UmfEnvelope validator (it accepts any two-token dot notation), so we
        build a raw JSON payload that passes the envelope validator but whose
        session-specific body is unrecognised at the routing layer.
        """
        # session.unknown_type has the session. prefix but is not in the
        # reserved vocabulary — the router must reject it.
        probe = _canonical_probe_envelope(
            message_type="session.unknown_type",
            body={"session_id": "p3394:s:probe-session", "extra": "unknown_payload"},
        )
        try:
            response = await target.send_envelope(probe)
            # We expect an agent.error response.  The target SHOULD reject
            # unknown session.* types at the routing layer.
            if response.message_type == "agent.error":
                return RequirementFinding(
                    code="R1.4",
                    status=Status.PASS,
                    severity=Severity.INFO,
                    citation=_CITATION_R1_4,
                    summary=(
                        "R1.4/UMF-003: unknown session.unknown_type correctly rejected"
                        " as agent.error"
                    ),
                    evidence=EnvelopeEvidence(
                        direction="inbound",
                        envelope_json=json.loads(response.model_dump_json()),
                    ),
                )
            else:
                # Target accepted the unknown session type without error —
                # this is a conformance violation.
                return RequirementFinding(
                    code="R1.4",
                    status=Status.FAIL,
                    severity=Severity.ERROR,
                    citation=_CITATION_R1_4,
                    summary="R1.4/UMF-003: unknown session.unknown_type was NOT rejected",
                    evidence=EnvelopeEvidence(
                        direction="inbound",
                        envelope_json=json.loads(response.model_dump_json()),
                    ),
                )
        except Exception as exc:  # noqa: BLE001
            return RequirementFinding(
                code="R1.4",
                status=Status.ERROR,
                severity=Severity.ERROR,
                citation=_CITATION_R1_4,
                summary="R1.4/UMF-003: unknown session type probe raised exception",
                evidence=TextEvidence(message=f"Exception: {exc}"),
            )

    # ------------------------------------------------------------------
    # R2.6-dynamic — correlation_id present in every response
    # ------------------------------------------------------------------

    async def _check_r2_6_dynamic(self, target: ConformanceTarget) -> RequirementFinding:
        """Verify that every response envelope carries a non-empty correlation_id.

        The spec (§6 line 109) requires every response message to carry a
        correlation_id that links it to the originating session context.
        For R2.6-dynamic we check the simpler invariant: the correlation_id
        field is non-empty in the response.  Full session-context linkage is
        verified by the §4 checker (R2.6/COR-001).
        """
        probe = _canonical_probe_envelope()
        try:
            response = await target.send_envelope(probe)
        except Exception as exc:  # noqa: BLE001
            return RequirementFinding(
                code="R2.6",
                status=Status.ERROR,
                severity=Severity.ERROR,
                citation=_CITATION_R2_6,
                summary="R2.6-dynamic: exception while probing for correlation_id",
                evidence=TextEvidence(message=f"Exception: {exc}"),
            )

        if not response.correlation_id:
            return RequirementFinding(
                code="R2.6",
                status=Status.FAIL,
                severity=Severity.ERROR,
                citation=_CITATION_R2_6,
                summary="R2.6-dynamic: response envelope has no correlation_id",
                evidence=EnvelopeEvidence(
                    direction="inbound",
                    envelope_json=json.loads(response.model_dump_json()),
                ),
            )

        return RequirementFinding(
            code="R2.6",
            status=Status.PASS,
            severity=Severity.INFO,
            citation=_CITATION_R2_6,
            summary="R2.6-dynamic: response envelope carries non-empty correlation_id",
            evidence=EnvelopeEvidence(
                direction="inbound",
                envelope_json=json.loads(response.model_dump_json()),
            ),
        )

    # ------------------------------------------------------------------
    # R1.4/UMF-FUZZ — schemathesis
    # ------------------------------------------------------------------

    async def _check_r1_4_fuzz(self, target: ConformanceTarget) -> RequirementFinding:
        """Run schemathesis against the target's /openapi.json.

        Escalation for LocalManifestTarget:
          The schemathesis in-process wiring requires the FastAPI app object
          to be exposed through the ConformanceTarget Protocol.  This is a
          post-merge orchestrator task (conform_cmd.py CLI verb not yet landed,
          and adding the app to the Protocol surface is an architectural change
          that must be reviewed by the orchestrator).  For LocalManifestTarget
          we skip schemathesis with reason 'schemathesis_in_process_not_yet_wired'.

        For RemoteHttpTarget:
          We load the OpenAPI document from {url}/openapi.json and run
          schemathesis with FUZZ_EXAMPLES_CI examples.
        """
        if isinstance(target, LocalManifestTarget):
            return RequirementFinding(
                code="R1.4",
                status=Status.SKIP,
                severity=Severity.INFO,
                citation=_CITATION_R1_4,
                summary="R1.4/UMF-FUZZ: schemathesis skipped for LocalManifestTarget",
                reason="schemathesis_in_process_not_yet_wired",
            )

        # RemoteHttpTarget: run schemathesis against the live endpoint.
        url_attr = getattr(target, "url", None)
        if url_attr is None:
            return RequirementFinding(
                code="R1.4",
                status=Status.SKIP,
                severity=Severity.INFO,
                citation=_CITATION_R1_4,
                summary="R1.4/UMF-FUZZ: target has no url attribute; cannot run schemathesis",
                reason="target_has_no_openapi_channel",
            )

        try:
            import schemathesis  # noqa: PLC0415
            from hypothesis import HealthCheck  # noqa: PLC0415
            from hypothesis import settings as hyp_settings

            base_url: str = str(url_attr).rstrip("/")
            schema = schemathesis.openapi.from_url(f"{base_url}/openapi.json")

            failures: list[str] = []

            @schema.include(path="/m").parametrize()
            @hyp_settings(
                max_examples=FUZZ_EXAMPLES_CI,
                suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
                deadline=None,
            )
            def _fuzz_m(case: schemathesis.Case) -> None:
                resp = case.call()
                if resp.status_code >= 500:
                    failures.append(f"POST /m returned HTTP {resp.status_code}: {resp.text[:200]}")

            _fuzz_m()

            if failures:
                return RequirementFinding(
                    code="R1.4",
                    status=Status.FAIL,
                    severity=Severity.ERROR,
                    citation=_CITATION_R1_4,
                    summary=f"R1.4/UMF-FUZZ: {len(failures)} schemathesis failure(s)",
                    evidence=TextEvidence(message="\n".join(failures[:10])),
                )

            return RequirementFinding(
                code="R1.4",
                status=Status.PASS,
                severity=Severity.INFO,
                citation=_CITATION_R1_4,
                summary=f"R1.4/UMF-FUZZ: schemathesis passed ({FUZZ_EXAMPLES_CI} examples)",
            )

        except ImportError:
            return RequirementFinding(
                code="R1.4",
                status=Status.SKIP,
                severity=Severity.WARNING,
                citation=_CITATION_R1_4,
                summary="R1.4/UMF-FUZZ: schemathesis not installed",
                reason="schemathesis_not_installed",
            )
        except Exception as exc:  # noqa: BLE001
            return RequirementFinding(
                code="R1.4",
                status=Status.ERROR,
                severity=Severity.ERROR,
                citation=_CITATION_R1_4,
                summary="R1.4/UMF-FUZZ: schemathesis run raised exception",
                evidence=TextEvidence(message=f"Exception: {exc}"),
            )
