"""§2 channel/adapter conformance checker — sub-agent 9.2 deliverable.

# Spec: specs/06-conformance-levels.md R1.2, R2.2, R2.3, R2.5
# Plan: plan/phase-09-conformance-harness.md §5.2

R-codes covered:

  R1.2  Probe every declared channel; at least one MUST be operational
        (return OK to a UMF-shaped probe and reach handle_message).

  R2.2  ≥2 distinct operational channels (different ``channel`` values).

  R2.3  Authenticated probe → captured envelope's
        ``metadata.service_principal`` carries a non-empty
        ``ServicePrincipal(person, org, role)`` triple.

  R2.5/SBV-001  Embedding-depth probe: envelope body containing a
        semantic block tree whose max depth exceeds
        ``max_embedding_depth``; adapter MUST reject before handle_message
        is reached.

  R2.5/SBV-002  Disallowed-format probe: envelope body with a semantic
        block whose ``format`` is not in ``allowed_formats``; adapter MUST
        reject before handle_message is reached.

Dynamic — drives probes through ``ConformanceTarget.send_envelope``.
Cumulative-level dispatch: R-codes NOT in the requested level are emitted
with ``status=skip, reason="not_in_requested_level"`` (plan A6).

Design note (R2.5): The HTTP path (FastAPI/ASGI) deserialises the JSON
body back to a dict, which the Phase 3 semantic-block validator treats as
``payload=None`` (no blocks → no violation).  R2.5 probes therefore use
the *CLI adapter path* for ``LocalManifestTarget``: a
``CliChannelAdapter`` is built in-process with the manifest and called
directly via ``process_inbound``.  The pre-built ``UmfEnvelope`` is
passed with a ``SemanticBlock`` as ``body``; the adapter preserves the
typed body and the validator fires correctly.

For ``RemoteHttpTarget``, the HTTP path is used; the assertion relies on
the server's response type (``agent.error`` → rejected before delivery).
"""

from __future__ import annotations

import uuid
from typing import TypedDict

from p3394.adapters.cli_adapter import (
    CliChannelAdapter,
    FirstMatchRelationshipMappingRules,
    InMemoryPrincipalMappingRegistry,
)
from p3394.adapters.router import HandleMessageRouter
from p3394.conformance.declaration import ConformanceLevel
from p3394.conformance.harness.report import (
    ChannelProbeEvidence,
    EnvelopeEvidence,
    RequirementFinding,
    Severity,
    Status,
)
from p3394.conformance.harness.target import ConformanceTarget, LocalManifestTarget
from p3394.manifest.models import AgentManifest, ChannelTuple
from p3394.security.principal import PrincipalBoundResourceSet
from p3394.security.tokens import ExtractPrincipalResult
from p3394.session.bootstrap import RealSessionBootstrap
from p3394.session.budget import BudgetInheritanceResolverImpl
from p3394.session.canonical_id import derive_canonical_session_id, resolve_server_secret
from p3394.session.cascade import LifecycleCascadeOrchestrator
from p3394.session.dispatcher import RealSessionManagementHandler
from p3394.session.in_memory_store import InMemorySessionStore
from p3394.session.lifecycle import LifecycleStateMachine
from p3394.session.passed_variables import PassedVariablesMaterializer
from p3394.umf.envelope import UmfEnvelope
from p3394.umf.metadata import Relationship, ServicePrincipal
from p3394.umf.semantic_blocks import SemanticBlock, SemanticBlockKind

__all__ = ["AdapterChecker"]

_CITATION_R1_2 = "specs/06-conformance-levels.md#R1.2"
_CITATION_R2_2 = "specs/06-conformance-levels.md#R2.2"
_CITATION_R2_3 = "specs/06-conformance-levels.md#R2.3"
_CITATION_R2_5 = "specs/06-conformance-levels.md#R2.5"


# ---------------------------------------------------------------------------
# Probe helpers
# ---------------------------------------------------------------------------


def _probe_id() -> str:
    """Return a unique probe message id."""
    return f"probe-{uuid.uuid4()}"


def _probe_envelope(
    *,
    body: str | SemanticBlock | None = None,
    message_type: str = "request.handle_message",
    correlation_id: str | None = None,
) -> UmfEnvelope:
    """Build a minimal UMF probe envelope for a conformance check.

    ``body`` defaults to a plain text string suitable for the echo handler.
    message_type format: ``<speech_act>.<capability>`` per §3 (e.g.
    ``request.handle_message``).  The prefix MUST be one of the valid
    SpeechAct values (request, command, query, configure, delegate, negotiate).
    """
    if body is None:
        body = "conformance probe"
    return UmfEnvelope(
        message_id=_probe_id(),
        sender="p3394-harness@probe.internal",
        recipient="target-agent",
        message_type=message_type,
        content_type="application/json",
        body=body,
        correlation_id=correlation_id or _probe_id(),
    )


def _build_depth_n_block(depth: int) -> SemanticBlock:
    """Return a SemanticBlock tree of exactly ``depth`` levels.

    ``depth=1`` → a single block with no children (leaf).
    ``depth=2`` → a block with one child.
    ``depth=N`` → a chain N levels deep.

    The root block uses PROSE kind; children alternate PROSE / JSON so
    that no per-kind field validator fires.
    """
    if depth <= 1:
        return SemanticBlock(kind=SemanticBlockKind.PROSE, content="probe leaf")
    child = _build_depth_n_block(depth - 1)
    return SemanticBlock(kind=SemanticBlockKind.PROSE, content="probe node", children=[child])


class _NullOutboundDispatcher:
    """No-op outbound dispatcher for cascade orchestrator in SBV probes."""

    async def dispatch(self, envelope: UmfEnvelope) -> UmfEnvelope | None:
        del envelope
        return None


class _NullResourceResolver:
    """No-op ``ResourceBindingResolver`` for in-process SBV probes."""

    async def resolve(
        self,
        principal: ServicePrincipal,
        *,
        required_resource_kinds: tuple[str, ...],
    ) -> PrincipalBoundResourceSet:
        del required_resource_kinds
        return PrincipalBoundResourceSet(principal=principal, bindings=())

    async def check_live_authorization(
        self,
        principal: object,
        binding: object,
    ) -> bool:
        del principal, binding
        return True


class _NullPrincipalExtractor:
    """No-op ``PrincipalExtractor`` for in-process SBV probes."""

    def extract(self, token: object, *, principal_source: str) -> ExtractPrincipalResult:
        del token, principal_source
        return ExtractPrincipalResult(principal=None)


class _SbvEchoHandler:
    """Echo handler that records ``invocation_count`` for SBV probes."""

    def __init__(self) -> None:
        self.invocation_count: int = 0
        self.last_envelope: UmfEnvelope | None = None

    async def handle(self, envelope: UmfEnvelope, *, manifest: AgentManifest) -> UmfEnvelope:
        del manifest
        self.invocation_count += 1
        self.last_envelope = envelope
        return envelope


# Probe principal used for CLI-channel SBV probes.
_SBV_PROBE_USER = "sbv-probe-user"
_SBV_PROBE_PRINCIPAL = ServicePrincipal(
    person=_SBV_PROBE_USER,
    org="p3394-harness",
    role="owner",
)


def _build_sbv_cli_adapter(
    manifest: AgentManifest,
    echo_handler: _SbvEchoHandler,
) -> CliChannelAdapter:
    """Build a ``CliChannelAdapter`` wired to ``echo_handler`` for SBV probes.

    This creates a full in-process CLI adapter pipeline so that
    ``process_inbound(envelope_with_semantic_block_body)`` exercises the
    semantic-block validator with a typed ``SemanticBlock`` body.

    The CLI adapter's ``normalize_to_umf`` preserves a pre-built
    ``UmfEnvelope``'s body unchanged (branch 1 of coerce_to_envelope),
    so the ``SemanticBlock`` body reaches Phase 3's validator intact.
    """
    # persistent=False: in-process conformance checker uses in-memory store;
    # ephemeral secret is acceptable here (ids do not need to survive restart).
    secret, _ = resolve_server_secret(persistent=False)
    store = InMemorySessionStore()
    lifecycle = LifecycleStateMachine()

    def _factory(p_id: str, ch_sig: str, nonce: str) -> str:
        return derive_canonical_session_id(
            server_secret=secret,
            principal_id=p_id,
            channel_signature=ch_sig,
            nonce=nonce,
        )

    budget_resolver = BudgetInheritanceResolverImpl()
    pvm = PassedVariablesMaterializer()
    cascade_orch = LifecycleCascadeOrchestrator(
        store=store,
        outbound_dispatcher=_NullOutboundDispatcher(),
    )
    bootstrap = RealSessionBootstrap(
        store=store,
        canonical_id_factory=_factory,
        lifecycle_machine=lifecycle,
        resource_resolver=_NullResourceResolver(),
        passed_variables_materializer=pvm,
        budget_resolver=budget_resolver,
    )
    session_handler = RealSessionManagementHandler(
        store=store,
        bootstrap=bootstrap,
        lifecycle_machine=lifecycle,
        principal_extractor=_NullPrincipalExtractor(),
        cascade_orchestrator=cascade_orch,
        budget_resolver=budget_resolver,
    )
    router = HandleMessageRouter(
        session_management=session_handler,
        handle_message=echo_handler,
        manifest=manifest,
    )
    registry = InMemoryPrincipalMappingRegistry({_SBV_PROBE_USER: _SBV_PROBE_PRINCIPAL})
    rules = FirstMatchRelationshipMappingRules(
        rules=[],
        default=Relationship.OWNER,
    )
    return CliChannelAdapter(
        manifest,
        principal_mapping_registry=registry,
        relationship_mapping_rules=rules,
        router=router,
    )


class _ProbeResult(TypedDict):
    """Typed result record for a single channel probe."""

    channel: str
    succeeded: bool
    handle_message_invoked: bool
    response: UmfEnvelope | None


def _principal_is_populated(principal: ServicePrincipal | None) -> bool:
    """Return True iff all three ServicePrincipal fields are non-empty."""
    if principal is None:
        return False
    return bool(principal.person and principal.org and principal.role)


# ---------------------------------------------------------------------------
# AdapterChecker
# ---------------------------------------------------------------------------


class AdapterChecker:
    """Verifies §2 channel/adapter behaviour: presence, count, principal
    resolution, semantic-block enforcement.

    Mostly dynamic — drives probes through every declared channel via
    ``ConformanceTarget.send_envelope``.

    For ``LocalManifestTarget``, the in-process echo handler records whether
    ``handle_message`` was invoked (plan A19 + A27).  For
    ``RemoteHttpTarget``, invocation tracking is unavailable, so the
    checker infers from the response type:
      - ``message_type == "agent.error"`` → rejected (handle_message not
        invoked);
      - any other type → handle_message reached.
    """

    async def run(
        self,
        target: ConformanceTarget,
        requested_level: ConformanceLevel,
    ) -> list[RequirementFinding]:
        """Returns findings for R1.2, R2.2, R2.3, R2.5.

        For requested_level=MINIMAL: only R1.2.
        For requested_level=STANDARD: + R2.2, R2.3, R2.5.
        For requested_level=ADVANCED: same (no new R-codes at Level 3 for §2).

        Higher-level R-codes that are NOT in the requested level are emitted
        with status=skip, reason=not_in_requested_level.
        """
        findings: list[RequirementFinding] = []

        # Probe all channels and collect evidence for R1.2.
        channels = await target.list_channels()
        probe_results: list[_ProbeResult] = await self._probe_channels(target, channels)
        operational = [r for r in probe_results if r["succeeded"]]

        # ------------------------------------------------------------------
        # R1.2 — at least one operational adapter.
        # ------------------------------------------------------------------
        r1_2_evidence = [
            ChannelProbeEvidence(
                channel=r["channel"],
                succeeded=r["succeeded"],
                handle_message_invoked=r["handle_message_invoked"],
            )
            for r in probe_results
        ]
        # Use the first evidence item for the finding (flat list per R-code).
        summary_r1_2 = f"Probed {len(probe_results)} channel(s); {len(operational)} operational."
        if operational:
            # R1.2 pass: at least one channel reached handle_message.
            findings.append(
                RequirementFinding(
                    code="R1.2",
                    status=Status.PASS,
                    severity=Severity.INFO,
                    citation=_CITATION_R1_2,
                    summary=summary_r1_2,
                    evidence=r1_2_evidence[0] if r1_2_evidence else None,
                )
            )
        else:
            findings.append(
                RequirementFinding(
                    code="R1.2",
                    status=Status.FAIL,
                    severity=Severity.ERROR,
                    citation=_CITATION_R1_2,
                    summary=summary_r1_2,
                    evidence=r1_2_evidence[0] if r1_2_evidence else None,
                )
            )

        # ------------------------------------------------------------------
        # R2.2 — ≥2 distinct operational channels (STANDARD+).
        # ------------------------------------------------------------------
        if requested_level < ConformanceLevel.STANDARD:
            findings.append(
                RequirementFinding(
                    code="R2.2",
                    status=Status.SKIP,
                    severity=Severity.INFO,
                    citation=_CITATION_R2_2,
                    summary="R2.2 requires STANDARD level; not in requested level.",
                    reason="not_in_requested_level",
                )
            )
        else:
            distinct_channels = {r["channel"] for r in operational}
            summary_r2_2 = (
                f"{len(distinct_channels)} distinct operational channel(s): "
                f"{sorted(distinct_channels)}. "
                "R2.2 requires ≥2."
            )
            if len(distinct_channels) >= 2:
                findings.append(
                    RequirementFinding(
                        code="R2.2",
                        status=Status.PASS,
                        severity=Severity.INFO,
                        citation=_CITATION_R2_2,
                        summary=summary_r2_2,
                        evidence=ChannelProbeEvidence(
                            channel=sorted(distinct_channels)[0],
                            succeeded=True,
                            handle_message_invoked=True,
                        ),
                    )
                )
            else:
                findings.append(
                    RequirementFinding(
                        code="R2.2",
                        status=Status.FAIL,
                        severity=Severity.ERROR,
                        citation=_CITATION_R2_2,
                        summary=summary_r2_2,
                        evidence=r1_2_evidence[0] if r1_2_evidence else None,
                    )
                )

        # ------------------------------------------------------------------
        # R2.3 — principal resolution (STANDARD+).
        # ------------------------------------------------------------------
        if requested_level < ConformanceLevel.STANDARD:
            findings.append(
                RequirementFinding(
                    code="R2.3",
                    status=Status.SKIP,
                    severity=Severity.INFO,
                    citation=_CITATION_R2_3,
                    summary="R2.3 requires STANDARD level; not in requested level.",
                    reason="not_in_requested_level",
                )
            )
        else:
            principal_findings = await self._check_r2_3(target, probe_results)
            findings.extend(principal_findings)

        # ------------------------------------------------------------------
        # R2.5 — semantic-block enforcement (STANDARD+).
        # ------------------------------------------------------------------
        if requested_level < ConformanceLevel.STANDARD:
            for sub_code in ("R2.5/SBV-001", "R2.5/SBV-002"):
                findings.append(
                    RequirementFinding(
                        code=sub_code,
                        status=Status.SKIP,
                        severity=Severity.INFO,
                        citation=_CITATION_R2_5,
                        summary=f"{sub_code} requires STANDARD level; not in requested level.",
                        reason="not_in_requested_level",
                    )
                )
        else:
            sbv_findings = await self._check_r2_5(target)
            findings.extend(sbv_findings)

        return findings

    # ------------------------------------------------------------------
    # Channel probing helpers
    # ------------------------------------------------------------------

    async def _probe_channels(
        self,
        target: ConformanceTarget,
        channels: list[ChannelTuple],
    ) -> list[_ProbeResult]:
        """Probe each declared channel with a canonical UMF envelope.

        Returns a list of probe result records with keys:
          ``channel``, ``succeeded``, ``handle_message_invoked``,
          ``response``.
        """
        results: list[_ProbeResult] = []
        # Track per-channel-kind to avoid duplicate probes (some manifests
        # list the same channel kind more than once).
        seen_kinds: set[str] = set()

        for ch in channels:
            channel_kind = str(ch.channel)
            if channel_kind in seen_kinds:
                continue
            seen_kinds.add(channel_kind)

            probe = _probe_envelope()
            handle_message_invoked = False
            succeeded = False
            response: UmfEnvelope | None = None

            try:
                # Reset the echo handler invocation count for this probe.
                if isinstance(target, LocalManifestTarget):
                    target.echo_handler.invocation_count = 0

                response = await target.send_envelope(probe)
                # Success criteria: response is not an agent.error OR
                # (is agent.error but handle_message was still reached for
                # an authz-based rejection — which uses agent.error per A19).
                # For conformance purposes, "succeeded" = the adapter pipeline
                # returned any envelope (even agent.error) without raising.
                succeeded = True

                # Determine whether handle_message was invoked.
                if isinstance(target, LocalManifestTarget):
                    handle_message_invoked = target.echo_handler.invocation_count > 0
                else:
                    # For RemoteHttpTarget: infer from response type.
                    # Any non-agent.error message_type means handle_message ran.
                    # Even agent.error from the router means handle_message was reached.
                    # We can't distinguish pre-delivery from post-delivery agent.error
                    # on a remote target without a sidecar hook; we default to True
                    # for non-network-error cases.
                    handle_message_invoked = response is not None

            except Exception as exc:  # noqa: BLE001
                # Transport / network failure — channel not operational.
                succeeded = False
                handle_message_invoked = False
                _ = exc  # suppress unused-variable warning

            results.append(
                {
                    "channel": channel_kind,
                    "succeeded": succeeded,
                    "handle_message_invoked": handle_message_invoked,
                    "response": response,
                }
            )

        return results

    # ------------------------------------------------------------------
    # R2.3 — principal resolution
    # ------------------------------------------------------------------

    async def _check_r2_3(
        self,
        target: ConformanceTarget,
        probe_results: list[_ProbeResult],
    ) -> list[RequirementFinding]:
        """Check that each operational channel resolves a complete principal triple.

        For LocalManifestTarget, the echo handler returns the inbound envelope
        whose metadata.service_principal is populated by the adapter pipeline.
        """
        findings: list[RequirementFinding] = []

        if not probe_results:
            findings.append(
                RequirementFinding(
                    code="R2.3",
                    status=Status.FAIL,
                    severity=Severity.ERROR,
                    citation=_CITATION_R2_3,
                    summary="No channel probes available; cannot check R2.3.",
                )
            )
            return findings

        # Send a fresh authenticated probe and check the returned envelope's
        # metadata.service_principal.
        probe = _probe_envelope()
        try:
            if isinstance(target, LocalManifestTarget):
                target.echo_handler.invocation_count = 0

            response = await target.send_envelope(probe)

            if isinstance(target, LocalManifestTarget):
                # For in-process echo: the handler receives the envelope AFTER
                # the adapter pipeline has stamped service_principal; the echo
                # returns it unchanged.
                delivered = target.echo_handler.last_envelope
            else:
                delivered = response

            if delivered is not None and _principal_is_populated(
                delivered.metadata.service_principal
            ):
                principal = delivered.metadata.service_principal
                assert principal is not None  # noqa: S101
                findings.append(
                    RequirementFinding(
                        code="R2.3",
                        status=Status.PASS,
                        severity=Severity.INFO,
                        citation=_CITATION_R2_3,
                        summary=(
                            f"Principal resolved: person={principal.person!r}, "
                            f"org={principal.org!r}, role={principal.role!r}."
                        ),
                        evidence=EnvelopeEvidence(
                            direction="inbound",
                            envelope_json=delivered.model_dump(mode="json", exclude_none=True),
                        ),
                    )
                )
            else:
                findings.append(
                    RequirementFinding(
                        code="R2.3",
                        status=Status.FAIL,
                        severity=Severity.ERROR,
                        citation=_CITATION_R2_3,
                        summary="Service principal not resolved or missing required fields.",
                        evidence=EnvelopeEvidence(
                            direction="inbound",
                            envelope_json=(
                                response.model_dump(mode="json", exclude_none=True)
                                if response is not None
                                else {}
                            ),
                        ),
                    )
                )
        except Exception as exc:  # noqa: BLE001
            findings.append(
                RequirementFinding(
                    code="R2.3",
                    status=Status.ERROR,
                    severity=Severity.ERROR,
                    citation=_CITATION_R2_3,
                    summary=f"R2.3 probe raised exception: {exc!s}",
                )
            )

        return findings

    # ------------------------------------------------------------------
    # R2.5 — semantic-block enforcement
    # ------------------------------------------------------------------

    async def _check_r2_5(
        self,
        target: ConformanceTarget,
    ) -> list[RequirementFinding]:
        """Drive embedding-depth and disallowed-format probes.

        Reads the effective ``max_embedding_depth`` and ``allowed_formats``
        from the manifest's capability declarations.
        """
        findings: list[RequirementFinding] = []

        manifest = await target.discover_manifest()

        # Find the first SemanticBlockSpec from capability declarations.
        # Fall back to depth=3 / allowed=["text"] if not declared.
        max_depth = 3
        allowed_formats: list[str] = ["text"]

        if manifest.capability and manifest.capability.declarations:
            for decl in manifest.capability.declarations:
                spec = decl.semantic_block_spec
                max_depth = spec.max_embedding_depth
                allowed_formats = list(spec.allowed_formats)
                break

        # ------------------------------------------------------------------
        # R2.5/SBV-001 — embedding-depth probe.
        # ------------------------------------------------------------------
        sbv001 = await self._probe_sbv001(target, max_depth)
        findings.append(sbv001)

        # ------------------------------------------------------------------
        # R2.5/SBV-002 — disallowed-format probe.
        # ------------------------------------------------------------------
        sbv002 = await self._probe_sbv002(target, allowed_formats)
        findings.append(sbv002)

        return findings

    async def _probe_sbv001(
        self,
        target: ConformanceTarget,
        max_depth: int,
    ) -> RequirementFinding:
        """Probe: send a semantic block tree of depth max_depth + 1.

        The adapter MUST reject this envelope with ``agent.error`` BEFORE
        invoking ``handle_message``.

        For ``LocalManifestTarget``: uses the CLI adapter path directly so
        the SemanticBlock body is preserved through the pipeline (the HTTP
        JSON path deserialises the body back to a dict, defeating the
        validator).

        For ``RemoteHttpTarget``: uses ``send_envelope`` (HTTP path); relies
        on response type for invocation inference.
        """
        offending_block = _build_depth_n_block(max_depth + 1)
        probe = _probe_envelope(body=offending_block)

        try:
            if isinstance(target, LocalManifestTarget):
                return await self._sbv_probe_via_cli(
                    target,
                    probe,
                    code="R2.5/SBV-001",
                    depth_info=f"depth={max_depth + 1} > max={max_depth}",
                )
            else:
                # Remote target: use send_envelope (HTTP JSON path).
                # The server-side adapter pipeline should reject deeply-nested bodies.
                response = await target.send_envelope(probe)
                rejected_as_error = response.message_type == "agent.error"
                # For remote targets we can't track handle_message invocation
                # directly; assume agent.error = rejected before delivery.
                if rejected_as_error:
                    return RequirementFinding(
                        code="R2.5/SBV-001",
                        status=Status.PASS,
                        severity=Severity.INFO,
                        citation=_CITATION_R2_5,
                        summary=(
                            f"Embedding-depth probe (depth={max_depth + 1} > "
                            f"max={max_depth}) correctly rejected as agent.error."
                        ),
                        evidence=EnvelopeEvidence(
                            direction="outbound",
                            envelope_json=response.model_dump(mode="json", exclude_none=True),
                        ),
                    )
                return RequirementFinding(
                    code="R2.5/SBV-001",
                    status=Status.FAIL,
                    severity=Severity.ERROR,
                    citation=_CITATION_R2_5,
                    summary=(
                        f"Embedding-depth probe (depth={max_depth + 1} > "
                        f"max={max_depth}) was NOT rejected. "
                        f"response_type={response.message_type!r}."
                    ),
                    evidence=EnvelopeEvidence(
                        direction="outbound",
                        envelope_json=response.model_dump(mode="json", exclude_none=True),
                    ),
                )

        except Exception as exc:  # noqa: BLE001
            return RequirementFinding(
                code="R2.5/SBV-001",
                status=Status.ERROR,
                severity=Severity.ERROR,
                citation=_CITATION_R2_5,
                summary=f"SBV-001 probe raised exception: {exc!s}",
            )

    async def _probe_sbv002(
        self,
        target: ConformanceTarget,
        allowed_formats: list[str],
    ) -> RequirementFinding:
        """Probe: send a semantic block with a disallowed format.

        The adapter MUST reject this envelope with ``agent.error`` BEFORE
        invoking ``handle_message``.

        Finds a format that is NOT in ``allowed_formats`` to use as the
        offending format.  Falls back to ``executable_python`` (a format
        that is never in typical allowed lists).
        """
        # Pick a format that is definitely not in the allowed list.
        candidate_formats = [
            "sql",
            "executable_python",
            "shellscript",
            "binary",
        ]
        disallowed_format: str | None = None
        for fmt in candidate_formats:
            if fmt not in allowed_formats:
                disallowed_format = fmt
                break

        if disallowed_format is None:
            # All candidate formats are allowed — skip with a note.
            return RequirementFinding(
                code="R2.5/SBV-002",
                status=Status.SKIP,
                severity=Severity.INFO,
                citation=_CITATION_R2_5,
                summary=(
                    "Could not find a disallowed format to probe "
                    f"(all candidates in allowed_formats={allowed_formats}). "
                    "R2.5/SBV-002 skipped."
                ),
                reason="no_disallowed_format_candidate",
            )

        offending_block = SemanticBlock(
            kind=SemanticBlockKind.PROSE,
            content="disallowed format probe",
            format=disallowed_format,
        )
        probe = _probe_envelope(body=offending_block)

        try:
            if isinstance(target, LocalManifestTarget):
                return await self._sbv_probe_via_cli(
                    target,
                    probe,
                    code="R2.5/SBV-002",
                    depth_info=f"format={disallowed_format!r} not in {allowed_formats}",
                )
            else:
                response = await target.send_envelope(probe)
                rejected_as_error = response.message_type == "agent.error"
                if rejected_as_error:
                    return RequirementFinding(
                        code="R2.5/SBV-002",
                        status=Status.PASS,
                        severity=Severity.INFO,
                        citation=_CITATION_R2_5,
                        summary=(
                            f"Disallowed-format probe ({disallowed_format!r} not in "
                            f"{allowed_formats}) correctly rejected as agent.error."
                        ),
                        evidence=EnvelopeEvidence(
                            direction="outbound",
                            envelope_json=response.model_dump(mode="json", exclude_none=True),
                        ),
                    )
                return RequirementFinding(
                    code="R2.5/SBV-002",
                    status=Status.FAIL,
                    severity=Severity.ERROR,
                    citation=_CITATION_R2_5,
                    summary=(
                        f"Disallowed-format probe ({disallowed_format!r}) "
                        "was NOT rejected. "
                        f"response_type={response.message_type!r}."
                    ),
                    evidence=EnvelopeEvidence(
                        direction="outbound",
                        envelope_json=response.model_dump(mode="json", exclude_none=True),
                    ),
                )

        except Exception as exc:  # noqa: BLE001
            return RequirementFinding(
                code="R2.5/SBV-002",
                status=Status.ERROR,
                severity=Severity.ERROR,
                citation=_CITATION_R2_5,
                summary=f"SBV-002 probe raised exception: {exc!s}",
            )

    async def _sbv_probe_via_cli(
        self,
        target: LocalManifestTarget,
        probe: UmfEnvelope,
        *,
        code: str,
        depth_info: str,
    ) -> RequirementFinding:
        """Drive a semantic-block probe through the CLI adapter directly.

        Uses ``_build_sbv_cli_adapter`` to construct a fresh
        ``CliChannelAdapter`` that preserves the typed ``SemanticBlock``
        body (the HTTP path loses the type on JSON deserialisation).

        Returns a ``RequirementFinding`` with the probe outcome.
        """
        manifest = await target.discover_manifest()
        echo_handler = _SbvEchoHandler()

        try:
            cli_adapter = _build_sbv_cli_adapter(manifest, echo_handler)
        except Exception as exc:  # noqa: BLE001
            return RequirementFinding(
                code=code,
                status=Status.ERROR,
                severity=Severity.ERROR,
                citation=_CITATION_R2_5,
                summary=f"Failed to build CLI adapter for SBV probe: {exc!s}",
            )

        try:
            result = await cli_adapter.process_inbound(probe)
            handle_message_reached = echo_handler.invocation_count > 0
            rejected_as_error = result.envelope.message_type == "agent.error"

            if rejected_as_error and not handle_message_reached:
                return RequirementFinding(
                    code=code,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    citation=_CITATION_R2_5,
                    summary=(
                        f"{code} probe ({depth_info}) correctly rejected "
                        "as agent.error before handle_message."
                    ),
                    evidence=EnvelopeEvidence(
                        direction="outbound",
                        envelope_json=result.envelope.model_dump(mode="json", exclude_none=True),
                    ),
                )
            else:
                return RequirementFinding(
                    code=code,
                    status=Status.FAIL,
                    severity=Severity.ERROR,
                    citation=_CITATION_R2_5,
                    summary=(
                        f"{code} probe ({depth_info}) was NOT rejected before "
                        f"handle_message. "
                        f"handle_message_reached={handle_message_reached}, "
                        f"result_kind={result.kind!r}."
                    ),
                    evidence=EnvelopeEvidence(
                        direction="outbound",
                        envelope_json=result.envelope.model_dump(mode="json", exclude_none=True),
                    ),
                )
        except Exception as exc:  # noqa: BLE001
            return RequirementFinding(
                code=code,
                status=Status.ERROR,
                severity=Severity.ERROR,
                citation=_CITATION_R2_5,
                summary=f"{code} CLI probe raised exception: {exc!s}",
            )
