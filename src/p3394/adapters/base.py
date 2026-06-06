"""Phase 4 channel-adapter base class and pipeline result shape.

Sub-agent 4.1 deliverable per plan/phase-04-adapters-cli.md §5.1:
fills in ``ChannelAdapter.process_inbound`` (the §2 pipeline driver) and
the channel-agnostic security/validation hooks. Skeletal pre-land
established the import surface (commit ``Phase 4 pre-land …``); this
revision lands the concrete bodies.

Spec: specs/02-channel-and-channel-adapter.md (8-responsibility contract).
Plan: plan/phase-04-adapters-cli.md §3 A2/A3/A10/A12, §5.1.

Design decisions:
  A2:  ``ChannelAdapter`` is an ABC, not a Protocol — concrete default
       implementations of the channel-agnostic security/validation steps
       live on the base class so subclasses implement only the four
       channel-specific hooks (``listen``, ``extract_channel_unique_id``,
       ``normalize_to_umf``, plus the two Protocol dependency-injection
       points via ``__init__``).
  A3:  Async at I/O boundaries.
  A12: ``AdapterPipelineResult`` is the single normalized return shape
       of ``process_inbound`` — discriminated over ``kind: Literal[
       "delivered", "errored"]`` with no third state. Warnings ride
       along on ``"delivered"``.
  A19: Owner-Assistant default applied at relationship-resolution time
       when the adapter's manifest is bootstrap_only and the configured
       rules do not match.

Pipeline ordering note. The §2 spec text presents the eight
responsibilities as a list; the YAML exemplar's commentary recommends
``validate_semantic_blocks`` ahead of ``normalize_to_umf``. The only
NORMATIVE ordering constraint in the spec text is "the adapter MUST
validate inbound message semantic blocks BEFORE delivering to
handle_message". Phase 3's ``validate_semantic_blocks`` primitive
requires a typed ``UmfEnvelope`` argument, so the adapter MUST normalize
before it can validate. This implementation runs:
``extract_channel_unique_id → _validate_security →
_resolve_service_principal → _resolve_relationship → normalize_to_umf →
_validate_semantic_blocks → _deliver_to_handle_message``. Validation
remains BEFORE delivery, which is the only normative MUST. The ordering
test in ``tests/adapters/test_base.py`` asserts this practical sequence.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from p3394.security import (
    GrantDecision,
    SecurityViolation,
    SemanticBlockValidationResult,
    ViolationSeverity,
    authorize,
    check_token_channel_binding,
    validate_semantic_blocks,
    validate_token_claims,
    violation_to_agent_error,
)
from p3394.security.tokens import ImplicitOsUser, PrincipalToken
from p3394.umf import (
    ReasonCode,
    Relationship,
    ServicePrincipal,
    UmfEnvelope,
)

if TYPE_CHECKING:
    from p3394.adapters.protocols import (
        PrincipalMappingRegistry,
        RelationshipMappingRules,
    )
    from p3394.manifest import AgentManifest, ChannelTuple

__all__ = [
    "AdapterPipelineResult",
    "ChannelAdapter",
]


# ---------------------------------------------------------------------------
# Spec citation strings (used for SecurityViolation construction)
# ---------------------------------------------------------------------------

_CITATION_S2 = "specs/02-channel-and-channel-adapter.md"


# ---------------------------------------------------------------------------
# AdapterPipelineResult (A12 — public boundary contract)
# ---------------------------------------------------------------------------


class AdapterPipelineResult(BaseModel):
    """Single normalized return shape of ``ChannelAdapter.process_inbound``.

    Discriminated union over ``kind``:
      - ``"delivered"``: ``envelope`` carries the inbound ``UmfEnvelope``
        (post-normalization, post-validation, ready for ``handle_message``).
        ``violation`` is None. Warning-severity ``SecurityViolation`` items
        observed during the pipeline ride along in ``warnings``.
      - ``"errored"``: ``envelope`` carries the OUTBOUND ``agent.error``
        envelope built from ``violation`` via Phase 3's
        ``violation_to_agent_error``. ``violation`` is populated.

    Per plan §3 A12, no third state — warnings ride along on the
    ``"delivered"`` branch rather than as a separate top-level outcome.

    Frozen so callers cannot accidentally mutate the result after creation.

    Spec: specs/02-channel-and-channel-adapter.md Standard Error Response
          (``agent.error``).
    Plan: plan/phase-04-adapters-cli.md §3 A12, §5.1 Public API.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["delivered", "errored"]
    envelope: UmfEnvelope
    violation: SecurityViolation | None = None
    warnings: list[SecurityViolation] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Private abort exception (pipeline-internal short-circuit)
# ---------------------------------------------------------------------------


class _AdapterAbort(Exception):
    """Private exception used by the base class to short-circuit the pipeline.

    Pipeline steps raise this when they detect a SecurityViolation; the
    public ``process_inbound`` driver catches it and converts to
    ``AdapterPipelineResult(kind="errored", ...)``.

    NOT exported from ``p3394.adapters`` — confined to the base class and
    its trusted siblings (sub-agent 4.4's ``router.py`` raises it on
    RTE-001 once that module lands).

    Plan: plan/phase-04-adapters-cli.md §3 A12, §5.1.
    """

    def __init__(self, violation: SecurityViolation) -> None:
        super().__init__(violation.message)
        self.violation = violation


# ---------------------------------------------------------------------------
# Internal violation helpers (sub-agent 4.5 will consolidate into errors.py)
# ---------------------------------------------------------------------------


def _make_adapter_violation(
    code: str,
    message: str,
    json_pointer: str,
    *,
    reason_code: ReasonCode = ReasonCode.UNKNOWN_CAPABILITY,
    severity: ViolationSeverity = ViolationSeverity.ERROR,
) -> SecurityViolation:
    """Build a SecurityViolation for an adapter-area code.

    Sub-agent 4.5 lands the canonical ``errors.py`` module with named
    code constants and a ``CODE_TO_REASON`` mapping. Until then, 4.1
    inlines the construction here so its tests can assert specific
    codes (e.g. ``ADP-001``, ``ADP-007``, ``PRC-001``, ``PRC-002``).
    """
    return SecurityViolation(
        code=code,
        severity=severity,
        message=message,
        spec_citation=_CITATION_S2,
        json_pointer=json_pointer,
        reason_code=reason_code,
    )


# ---------------------------------------------------------------------------
# ChannelAdapter ABC
# ---------------------------------------------------------------------------


class ChannelAdapter(ABC):
    """Abstract base implementing the §2 eight-responsibility contract.

    Subclasses implement four channel-specific hooks; the channel-
    agnostic security/validation hooks call Phase 3 primitives.

    Pipeline (per inbound message; sequence asserted by
    ``tests/adapters/test_base.py``):
      1. ``listen``                       — subclass (CALLER invokes;
                                             ``process_inbound`` accepts
                                             the raw input directly so
                                             tests / one-shot drivers
                                             can supply it without a
                                             listen loop)
      2. ``extract_channel_unique_id``    — subclass
      3. ``_validate_security``           — base
      4. ``_resolve_service_principal``   — base
      5. ``_resolve_relationship``        — base (A19 Owner-Assistant
                                             default applied here)
      6. ``normalize_to_umf``             — subclass
      7. ``_validate_semantic_blocks``    — base (after normalize so the
                                             Phase 3 primitive sees a
                                             real ``UmfEnvelope``)
      8. ``_deliver_to_handle_message``   — base (router.route)
    """

    def __init__(
        self,
        manifest: AgentManifest,
        channel_kind: str,
        *,
        principal_mapping_registry: PrincipalMappingRegistry,
        relationship_mapping_rules: RelationshipMappingRules,
        router: object,
    ) -> None:
        """Bind the adapter to a manifest channel tuple.

        Validates ADP-001 / ADP-003 preconditions:
          - The manifest declares a ``channels[*]`` tuple matching
            ``channel_kind`` (ADP-001).
          - The manifest's ``channel_adapter.responsibilities`` declares
            all eight canonical responsibilities (ADP-003 — Phase 2
            already enforces this; restated as a precondition so a
            hand-edited manifest cannot bypass the check at adapter
            construction).

        Raises:
            ValueError: ADP-001 / ADP-003 violation. The CLI verbs
                catch ValueError at the boundary and emit ``agent.error``
                via ``violation_to_agent_error``; programmatic callers
                see the structured ``SecurityViolation`` attached to the
                exception's ``violation`` attribute.
        """
        self.manifest = manifest
        self.channel_kind = channel_kind
        self.principal_mapping_registry = principal_mapping_registry
        self.relationship_mapping_rules = relationship_mapping_rules
        self.router = router

        # ADP-001: matching channel tuple MUST exist on the manifest.
        self._channel_tuple = self._select_channel_tuple()

        # ADP-003: Phase 2 already enforces the canonical 8-set; defensive
        # restate here. Phase 2 invariant 2 (M-002) guarantees the
        # responsibility list shape; this branch is therefore a defensive
        # check that fires only on a hand-mutated manifest.
        if len(self.manifest.channel_adapter.responsibilities) != 8:  # pragma: no cover
            raise self._adp003_error()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _select_channel_tuple(self) -> ChannelTuple:
        """Return the manifest channel tuple that matches ``channel_kind``.

        Raises ``ValueError`` carrying an ADP-001 violation when no match
        is found.
        """
        matches = [ch for ch in self.manifest.channels if str(ch.channel) == self.channel_kind]
        if not matches:
            violation = _make_adapter_violation(
                "ADP-001",
                f"Manifest does not declare a channels[*] tuple for "
                f"channel_kind={self.channel_kind!r}. "
                f"Declared kinds: "
                f"{sorted({str(ch.channel) for ch in self.manifest.channels})}.",
                json_pointer="/channels",
            )
            error: ValueError = ValueError(violation.message)
            # Stash the structured violation so callers (CLI verbs in
            # sub-agent 4.3) can pull it out and emit agent.error.
            error.violation = violation  # type: ignore[attr-defined]
            raise error
        # First-registered wins when more than one tuple matches the
        # same channel_kind (rare; typically distinguished by id).
        return matches[0]

    def _adp003_error(self) -> ValueError:  # pragma: no cover — Phase 2 enforces M-002
        violation = _make_adapter_violation(
            "ADP-003",
            "channel_adapter.responsibilities MUST declare all eight "
            "canonical responsibilities (Phase 2 M-002 already enforces "
            "this; ADP-003 is the runtime restate).",
            json_pointer="/channel_adapter/responsibilities",
            reason_code=ReasonCode.MALFORMED_INPUT,
        )
        error = ValueError(violation.message)
        error.violation = violation  # type: ignore[attr-defined]
        return error

    def _principal_source(self) -> str:
        """Return the bound channel tuple's ``principal_source`` field."""
        return self._channel_tuple.principal_source

    # ------------------------------------------------------------------
    # Public driver
    # ------------------------------------------------------------------

    async def process_inbound(self, raw_input: object) -> AdapterPipelineResult:
        """Drive the §2 pipeline (steps 2–8) and return a normalized result.

        Caller is responsible for step 1 (``listen``); they then pass the
        raw payload to ``process_inbound``. Two separation reasons:
          - one-shot CLI invocations (``fone invoke -m …``) do
            NOT have a listen loop; they construct a ``CliRawInput``
            directly and feed it in;
          - long-running ``serve`` loops can wrap ``listen`` in a retry/
            shutdown discipline orthogonal to ``process_inbound``.

        Catches ``_AdapterAbort`` raised by any pipeline step and converts
        it to ``AdapterPipelineResult(kind="errored", ...)`` carrying the
        ``agent.error`` envelope (ADP-005 — no silent drops).

        Catches ``pydantic.ValidationError`` raised inside
        ``normalize_to_umf`` and converts to a ``MALFORMED_INPUT``
        ``agent.error`` (CLI-005 / ADP-005). Any other exception is
        re-raised — those are caller bugs.
        """
        warnings: list[SecurityViolation] = []
        try:
            # Step 2 — extract channel-native caller id (subclass).
            channel_unique_id = await self.extract_channel_unique_id(raw_input)

            # Step 3 — validate security (base).
            token = await self._validate_security(channel_unique_id)

            # Step 4 — resolve service principal (base).
            principal = await self._resolve_service_principal(token)

            # Step 5 — resolve relationship (base; A19 Owner-Assistant
            # default applied for bootstrap_only manifests when the rules
            # do not match).
            relationship = await self._resolve_relationship(principal)

            # Step 6 — normalize to UMF (subclass).
            try:
                envelope = await self.normalize_to_umf(
                    raw_input,
                    principal=principal,
                    relationship=relationship,
                )
            except ValidationError as exc:
                # CLI-005 / ADP-005: malformed input. Surface as
                # MALFORMED_INPUT agent.error.
                violation = _make_adapter_violation(
                    "ADP-005",
                    f"Inbound payload failed UMF normalization: {exc!s}",
                    json_pointer="/body",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                )
                raise _AdapterAbort(violation) from exc

            # Step 6.5 — authorize the (relationship, channel, capability)
            # triple via Phase 3 authorize(). Not a numbered §2 step, but
            # the §5 spec requires the adapter to check authorization on
            # every inbound message. Plan §5.1 lists ``authorize`` as a
            # base.py dependency.
            grant = self._authorize(envelope)
            if not grant.grant:
                assert grant.violation is not None  # noqa: S101
                raise _AdapterAbort(grant.violation)

            # Step 7 — validate semantic blocks (base; on the normalized
            # envelope per the implementation note above).
            sb_result = self._validate_semantic_blocks(envelope)
            if not sb_result.valid:
                assert sb_result.violation is not None  # noqa: S101
                raise _AdapterAbort(sb_result.violation)
            # pragma: no branch — Phase 3 SB-100-W is always populated
            # for L1 manifests; the False branch fires only on L2
            # manifests with declared semantic_block_constraints (outside
            # Phase 4 scope; A17).
            if sb_result.violation is not None:  # pragma: no branch
                # Warning-only (e.g. SB-100-W); ride along on delivered.
                warnings.append(sb_result.violation)

            # Step 8 — deliver via the router (base).
            delivered = await self._deliver_to_handle_message(envelope)
        except _AdapterAbort as abort:
            return self._errored_result(abort.violation, raw_inbound=raw_input)

        # Merge router-side warnings with semantic-block-stage warnings.
        all_warnings = list(delivered.warnings)
        all_warnings.extend(warnings)
        return AdapterPipelineResult(
            kind=delivered.kind,
            envelope=delivered.envelope,
            violation=delivered.violation,
            warnings=all_warnings,
        )

    # ------------------------------------------------------------------
    # Subclass hooks (channel-specific)
    # ------------------------------------------------------------------

    @abstractmethod
    async def listen(self) -> object:
        """Await the next raw inbound payload from the channel."""

    @abstractmethod
    async def extract_channel_unique_id(self, raw_input: object) -> str:
        """Return the channel-native caller identifier per ``principal_source``."""

    @abstractmethod
    async def normalize_to_umf(
        self,
        raw_input: object,
        *,
        principal: ServicePrincipal,
        relationship: Relationship,
    ) -> UmfEnvelope:
        """Transform the raw channel payload into a ``UmfEnvelope``.

        The subclass MUST populate ``metadata.service_principal``,
        ``metadata.relationship``, and ``metadata.invoked_capability``;
        MUST preserve any caller-supplied ``canonical_session_id`` /
        ``parent_session_id`` / ``metadata.session_*`` fields unmodified
        (§2 Session Identity Preservation; ADP-007); and MUST preserve
        ``correlation_id`` (ADP-006). The subclass MUST NOT fabricate
        session identity.
        """

    # ------------------------------------------------------------------
    # Base implementations (channel-agnostic; sealed)
    # ------------------------------------------------------------------

    async def _validate_security(self, channel_unique_id: str) -> PrincipalToken:
        """Build a PrincipalToken and apply Phase 3 validators.

        Phase 4 ships only the ``cli`` channel; Phase 5 will extend the
        token-construction dispatcher to handle ``openapi`` (OAuth2,
        mTLS, API key). The dispatcher is deliberately small and lives
        in this single sealed method so the §2 contract stays enforced
        across every concrete adapter subclass.
        """
        token = self._build_principal_token(channel_unique_id)

        # Phase 3 TOK-002/003/005 (claim-shape). The Pydantic field
        # validators on each token model pre-empt these checks at parse
        # time (Phase 3 A17 — defensive branch redundant with upstream).
        v = validate_token_claims(token)
        if v is not None:  # pragma: no cover — TOK-002/003/005 Pydantic-pre-empted
            raise _AdapterAbort(v)

        # Phase 3 TOK-004 (channel binding). For Phase 4 the only
        # constructed token shape is ImplicitOsUser on channel_kind=='cli',
        # which trivially passes TOK-004; the violation branch is
        # exercised by Phase 3's own tests on cross-channel mismatches.
        v = check_token_channel_binding(token, self.channel_kind)
        if v is not None:  # pragma: no cover — Phase 4 tokens satisfy TOK-004
            raise _AdapterAbort(v)

        return token

    def _build_principal_token(self, channel_unique_id: str) -> PrincipalToken:
        """Construct a PrincipalToken from a channel-extracted unique id.

        Phase 4 only knows ``cli``; subclasses for other channels
        (Phase 5's OpenAPI adapter) override this hook. Custom channels
        with a non-stdlib token shape MUST also override.
        """
        if self.channel_kind == "cli":
            return ImplicitOsUser(os_user=channel_unique_id)
        # Other channel kinds are Phase 5+; raise a structured violation.
        raise _AdapterAbort(
            _make_adapter_violation(
                "ADP-001",
                f"Channel kind {self.channel_kind!r} is not yet supported "
                f"by the Phase 4 adapter base. Phase 5 adds OpenAPI; "
                f"custom channels MUST override _build_principal_token.",
                json_pointer="/channel_kind",
            )
        )

    async def _resolve_service_principal(self, token: PrincipalToken) -> ServicePrincipal:
        """Look up the structured ServicePrincipal for ``token``.

        Extracts the channel-extracted unique id from the token shape
        and dispatches to the configured ``PrincipalMappingRegistry``.
        Raises ``_AdapterAbort`` carrying ``PRC-001`` when the registry
        does not recognise the caller.
        """
        channel_unique_id = self._channel_unique_id_from_token(token)
        principal = self.principal_mapping_registry.lookup(
            channel_unique_id,
            channel_kind=self.channel_kind,
            principal_source=self._principal_source(),
        )
        if principal is None:
            raise _AdapterAbort(
                _make_adapter_violation(
                    "PRC-001",
                    f"PrincipalMappingRegistry has no entry for "
                    f"channel_unique_id={channel_unique_id!r} on "
                    f"channel_kind={self.channel_kind!r} "
                    f"(principal_source={self._principal_source()!r}).",
                    json_pointer="/metadata/service_principal",
                    reason_code=ReasonCode.AUTHENTICATION_FAILED,
                )
            )
        return principal

    @staticmethod
    def _channel_unique_id_from_token(token: PrincipalToken) -> str:
        """Map a PrincipalToken back to its channel-extracted id string."""
        if isinstance(token, ImplicitOsUser):
            return token.os_user
        # Phase 5 token kinds; defensive abort for now.
        raise _AdapterAbort(  # pragma: no cover — gated by _build_principal_token
            _make_adapter_violation(
                "ADP-001",
                f"Cannot extract channel_unique_id from token kind "
                f"{type(token).__name__!r} on Phase 4 adapter base.",
                json_pointer="/token",
            )
        )

    async def _resolve_relationship(self, principal: ServicePrincipal) -> Relationship:
        """Resolve the inbound caller's relationship via configured rules.

        Applies the §5 first-match semantics via the configured
        ``RelationshipMappingRules``. When no rule matches, returns
        ``Relationship.CLIENT`` as the conservative safe default.

        Step 6 (plan/phase-m-auth-uplift.md §2): ``OWNER`` MUST only be
        assigned by a real rule match, never as a fallback.  The A19
        Owner-Assistant default (``assumed_caller_relationship_for_dumb_agent``)
        is removed to prevent OWNER inflation.  Deployments that genuinely
        want OWNER for bootstrap-only agents MUST add an explicit rule in
        their relationship-rules file.

        When ``RelationshipMappingRules.resolve()`` returns ``None`` (no rule
        matches), the adapter falls back to ``Relationship.CLIENT`` rather than
        raising PRC-002.  This is intentional: ``CLIENT`` is the least-privilege
        safe default and allows the pipeline to proceed; the authorization check
        downstream (``_authorize``) will still reject capabilities that require
        a higher relationship.
        """
        relationship = self.relationship_mapping_rules.resolve(principal)
        if relationship is None:
            # Step 6: conservative default when no rule matches.
            # OWNER must never be the fallback — only explicit rule matches may
            # grant OWNER.  CLIENT is the least-privilege safe default.
            relationship = Relationship.CLIENT

        return relationship

    def _authorize(self, envelope: UmfEnvelope) -> GrantDecision:
        """Run Phase 3 ``authorize`` against the normalized envelope.

        The §5 spec requires the adapter to evaluate authorization on
        every inbound message; an active session MUST NOT confer
        persistent authorization. Phase 4 honours this by calling
        ``authorize`` after normalize_to_umf populates the metadata
        fields the engine reads.
        """
        return authorize(self.manifest, envelope, channel_kind=self.channel_kind)

    def _validate_semantic_blocks(self, envelope: UmfEnvelope) -> SemanticBlockValidationResult:
        """Run Phase 3's ``validate_semantic_blocks`` on ``envelope``.

        Resolves capability_name from ``envelope.metadata.invoked_capability``
        (subclass populated in normalize_to_umf) and relationship_name
        from ``envelope.metadata.relationship``. Both are required; a
        missing field is a normalize_to_umf bug surfaced as ADP-005.
        """
        capability_name = envelope.metadata.invoked_capability
        relationship = envelope.metadata.relationship
        if capability_name is None or relationship is None:
            violation = _make_adapter_violation(
                "ADP-005",
                "normalize_to_umf MUST populate metadata.invoked_capability "
                "and metadata.relationship before semantic-block validation; "
                "the subclass returned an envelope missing one of these fields.",
                json_pointer="/metadata",
                reason_code=ReasonCode.MALFORMED_INPUT,
            )
            return SemanticBlockValidationResult(valid=False, violation=violation)

        return validate_semantic_blocks(
            envelope,
            self.manifest,
            capability_name=capability_name,
            relationship_name=relationship.value,
        )

    async def _deliver_to_handle_message(self, envelope: UmfEnvelope) -> AdapterPipelineResult:
        """Hand the normalized envelope to the HandleMessageRouter.

        The router classifies by ``message_type`` (sub-agent 4.4 owns
        the implementation):
          - ``session.*``  → SessionManagementHandler (Phase 4 stub)
          - ``agent.error`` → terminal sink (returned unchanged)
          - any other recognised type → user-supplied HandleMessageHandler

        The router returns ``(routed_envelope, RoutingDecision)``; this
        method wraps the envelope in an ``AdapterPipelineResult`` with
        ``kind="delivered"`` (router-emitted ``agent.error`` envelopes
        flow through the same path; the caller checks
        ``envelope.message_type``).
        """
        # router is duck-typed (cf. registry.AdapterFactory); mypy treats
        # it as object so we cast at the call site to silence strict mode.
        router_obj: Any = self.router
        result_pair = await router_obj.route(envelope)
        routed_envelope, _decision = result_pair
        return AdapterPipelineResult(kind="delivered", envelope=routed_envelope)

    # ------------------------------------------------------------------
    # Error helper
    # ------------------------------------------------------------------

    def _errored_result(
        self,
        violation: SecurityViolation,
        *,
        raw_inbound: object,
    ) -> AdapterPipelineResult:
        """Build an ``errored`` AdapterPipelineResult around an agent.error.

        The agent.error envelope's ``correlation_id`` is the inbound
        message_id when it can be recovered from ``raw_inbound``; the
        sender / recipient default to a synthetic ``adapter:<channel>``
        identifier on each side because the failed pipeline never reached
        normalize_to_umf and thus has no resolved sender/recipient
        (ADP-005 still applies — silent drops are forbidden, structured
        envelope is required).
        """
        message_id, correlation_id = self._recover_inbound_ids(raw_inbound)
        agent_self = f"adapter:{self.channel_kind}"
        agent_error = violation_to_agent_error(
            violation,
            message_id=message_id,
            sender=agent_self,
            recipient=agent_self,
            correlation_id=correlation_id,
        )
        return AdapterPipelineResult(
            kind="errored",
            envelope=agent_error,
            violation=violation,
        )

    @staticmethod
    def _recover_inbound_ids(raw_inbound: object) -> tuple[str, str | None]:
        """Recover (synthetic outbound message_id, inbound correlation_id).

        Best-effort: when ``raw_inbound`` is a UmfEnvelope (or quacks like
        one), use its ``message_id`` as the correlation. Otherwise emit a
        deterministic synthetic id and leave correlation as None.
        """
        inbound_id = getattr(raw_inbound, "message_id", None)
        if isinstance(inbound_id, str) and inbound_id:
            return f"agent.error:{inbound_id}", inbound_id
        return "agent.error:adapter-boundary", None
