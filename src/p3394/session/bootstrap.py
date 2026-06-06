"""Real session bootstrap handler — replaces Phase 4 ``SessionManagementBootstrapStub``.

Phase 6 deliverable per plan/phase-06-session-core.md §5.3.
Phase 7 extension (sub-agent 7.1): BSR-005 / BSR-006 rejection branches deleted;
nested-bootstrap path added (NST-001..007, CSC-001); constructor gains
``passed_variables_materializer`` and ``budget_resolver`` dependencies;
local manifest cache (``_parent_manifest_cache``) added per plan OQ-39 local
path (cross-owner manifest discovery deferred).

``RealSessionBootstrap`` handles ``session.create`` end-to-end:

  1. Validates the inbound ``UmfEnvelope`` against BSR-001 … BSR-007.
  2. Resolves and verifies the service principal (A20 / BSR-007).
  3. Derives a deterministic ``canonical_session_id`` via the injected
     ``canonical_id_factory`` callable (sub-agent 6.5's
     ``derive_canonical_session_id`` body abstracted behind a Callable
     so that 6.5's implementation does not block 6.3's tests — plan §5.3).
  4. Builds an initial ``SessionContext`` with all five compartments
     populated (participants, budgets_and_constraints, memory_pointers,
     context_variables = {}, child_sessions = []).
  5. Builds a ``SessionRecord`` with ``lifecycle_state = PROVISIONING``.
  6. Applies the PROVISIONING → OPEN lifecycle transition via the injected
     ``LifecycleStateMachine``.
  7. Persists the record via the injected ``SessionStore``.
  8. Returns a ``session.create.response`` ``UmfEnvelope`` (plan A22).

Phase 7 (nested sessions):
  When ``body.parent_session_id`` is not None, ``_bootstrap_child`` runs
  instead of ``_bootstrap_root``. NST-001..007 are enforced in fail-fast
  order. CSC-001 (share + cascade_none incompatibility) is checked here
  at bootstrap time. Sub-agent 7.2 may move/refactor CSC-001.

Error codes introduced here (plan A13 / plan §5.3):

  BSR-001  Caller supplied canonical_session_id on session.create — defence-
           in-depth; Phase 1 SBV-004 already rejects this at the envelope
           level, so this branch is pragma: no cover.
  BSR-002  Manifest does not accept the requested bootstrap (role not
           OWNER_CAPABLE, or accepts_bootstrap list does not match).
  BSR-003  authenticated_principal is None — defence-in-depth; the
           dispatcher always resolves the principal before calling bootstrap,
           so this branch is pragma: no cover.
  BSR-004  requested_mode == STATELESS — defence-in-depth; Phase 1
           SessionCreateBody.mode_not_stateless already rejects this.
  BSR-007  body.initiator_principal != authenticated_principal — cross-
           principal session creation is a non-escalation violation.

Phase 7 NST/CSC codes (nesting invariants):

  NST-001  parent_session_id does not resolve to a known SessionRecord.
  NST-002  Parent's manifest.session.nesting.supports_being_parent == False.
  NST-003  Current (child) manifest.session.nesting.supports_child_sessions == False.
  NST-004  Computed depth exceeds parent's manifest.session.nesting.max_depth.
  NST-005  allow_cross_owner_children == False and authenticated_principal !=
           parent.owner.
  NST-006  body.metadata.security_context_level exceeds parent's snapshotted
           security_context_level.
  NST-007  Parent's lifecycle_state is terminal (cannot spawn children).
  CSC-001  cascade_rules.on_parent_closed == "none" AND budget_inheritance ==
           "share" — co-presence incompatibility (§4 line 309).
           Sub-agent 7.2 may move/refactor this check into cascade.py.

Spec: specs/04-session.md *Dumb-Agent Session Bootstrap*, lines 93–97 and
      440–472; *Service Principal as Party*, lines 55 and 262–265;
      *Canonical Session ID*, lines 226–231; *Nesting*, lines 293–311.
Plan: plan/phase-06-session-core.md §5.3, A6, A8, A20, A22;
      plan/phase-07-session-nesting.md A3, A6, A8, §5.1.
"""

from __future__ import annotations

import uuid
import warnings
from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from p3394.logging import SESSION, get_logger
from p3394.security import (
    SecurityViolation,
    ViolationSeverity,
    same_party,
    violation_to_agent_error,
)
from p3394.umf import (
    EnvelopeMetadata,
    LifecycleState,
    MemoryPointerEntry,
    ParticipantEntry,
    ReasonCode,
    SecurityContextLevel,
    ServicePrincipal,
    SessionCreateBody,
    SessionMode,
    UmfEnvelope,
)
from p3394.umf.session_bodies import (
    BudgetInheritanceMode,
    SessionCreateResponseBody,
    SessionLifecycleTransitionBody,
)

if TYPE_CHECKING:
    from p3394.manifest import AgentManifest
    from p3394.security import ResourceBindingResolver
    from p3394.session.context import SessionContext
    from p3394.session.lifecycle import LifecycleStateMachine
    from p3394.session.nesting import BudgetInheritanceResolver, NestingLink
    from p3394.session.passed_variables import PassedVariablesMaterializer, ReferenceGrantHandle
    from p3394.session.storage import SessionRecord, SessionStore

__all__ = [
    "BSR_001",
    "BSR_002",
    "BSR_003",
    "BSR_004",
    "BSR_007",
    "CSC_001",
    "NST_001",
    "NST_002",
    "NST_003",
    "NST_004",
    "NST_005",
    "NST_006",
    "NST_007",
    "RealSessionBootstrap",
]

_logger = get_logger(SESSION)

# ---------------------------------------------------------------------------
# Invariant code constants (plan A13 — BSR- prefix for Bootstrap Real handler)
# ---------------------------------------------------------------------------

BSR_001 = "BSR-001"
"""session.create MUST NOT carry a caller-supplied canonical_session_id.

Phase 1 SBV-004 already enforces this at the envelope level; this branch
is defence-in-depth and marked ``# pragma: no cover`` with citation."""

BSR_002 = "BSR-002"
"""Manifest does not declare an accepted bootstrap mechanism.

Manifest's ``session.ownership.role`` MUST be ``OWNER_CAPABLE`` AND
``session.ownership.accepts_bootstrap`` MUST contain a mechanism that
matches the request's channel (``'fone -s create'`` or
``'session.create'`` are both accepted universally per plan §5.3)."""

BSR_003 = "BSR-003"
"""The envelope's sender could not be resolved to a ServicePrincipal.

The dispatcher resolves the principal before invoking bootstrap; this
branch fires only when ``authenticated_principal is None`` (defence-in-
depth, ``# pragma: no cover`` with citation)."""

BSR_004 = "BSR-004"
"""requested_mode MUST NOT be STATELESS.

Phase 1 ``SessionCreateBody.mode_not_stateless`` already rejects this
at the body-parse level; this branch is defence-in-depth."""

BSR_007 = "BSR-007"
"""body.initiator_principal MUST equal authenticated_principal.

Cross-principal session creation is a non-escalation violation per §4
lines 55 and 262–265. A bootstrap caller may not claim to act on behalf
of a different principal than the one that authenticated at the channel
boundary (plan A20)."""

# ---------------------------------------------------------------------------
# Phase 7 nesting + cascade invariant constants (plan A13 / §5.1)
# ---------------------------------------------------------------------------

NST_001 = "NST-001"
"""parent_session_id MUST resolve via store.get() to a known SessionRecord.

Unresolvable parent → reject with NST-001. Note: if the parent manifest is
not in the local cache this also raises NST-001 with reason text citing OQ-39
(cross-owner manifest discovery deferred to a post-1.0-stable release).
"""

NST_002 = "NST-002"
"""Parent's manifest.session.nesting.supports_being_parent MUST NOT be False.

None and True both pass; only an explicit False rejects.
Spec: §1 line 367.
"""

NST_003 = "NST-003"
"""Child target manifest.session.nesting.supports_child_sessions MUST NOT be False.

The current (child-side) manifest governs this check.
Spec: §1 line 365.
"""

NST_004 = "NST-004"
"""Computed depth MUST NOT exceed parent's manifest.session.nesting.max_depth.

Default max_depth is 5 when absent.
Spec: §4 line 321; §1 line 369.
"""

NST_005 = "NST-005"
"""If parent.manifest.session.nesting.allow_cross_owner_children == False,
authenticated_principal MUST equal parent.owner.

Spec: §1 line 373.
"""

NST_006 = "NST-006"
"""child's metadata.security_context_level MUST NOT exceed parent's snapshotted
security_context_level (parent_security_ceiling).

Spec: §4 line 289, line 339.
"""

NST_007 = "NST-007"
"""Cannot spawn a child of a parent whose lifecycle_state is terminal.

Terminal states: CLOSING, CLOSED, FAILED, ABORTED, ARCHIVED.
Spec: §4 line 311.
"""

CSC_001 = "CSC-001"
"""cascade_rules.on_parent_closed == 'none' AND budget_inheritance == 'share'
is a co-presence incompatibility — reject at bootstrap.

Rationale: a 'none'-cascade child can outlive its parent, but 'share' mode
means the child's consumption deducts from the parent's quota; once the
parent is terminal the quota is unrecoverable. §4 line 309 calls 'none' a
rare exceptional case incompatible with shared accounting.

Note: sub-agent 7.2 may move/refactor this check into cascade.py. This
bootstrap check ensures the incompatibility is caught at spawn time (before
any accounting occurs).
"""

# ---------------------------------------------------------------------------
# Internal constants
# ---------------------------------------------------------------------------

_CITATION_S4 = "specs/04-session.md *Dumb-Agent Session Bootstrap*"
_CITATION_S2 = "specs/02-channel-and-channel-adapter.md *Standard Error Response*"
_CITATION_S4_NESTING = "specs/04-session.md *Nesting*"
_BOOTSTRAP_KEYWORDS: frozenset[str] = frozenset({"fone -s create", "session.create"})
"""Bootstrap mechanism strings accepted universally for any channel.

Phase 6 treats ``session.create`` as the canonical bootstrap signal for both
the CLI and OpenAPI channels; ``fone -s create`` is the CLI-shorthand
alias preserved from Phase 4 (BSR-002 / BRT-002 semantics preserved verbatim
per plan §5.3)."""

# Default max_depth when manifest does not declare one (§4 line 321).
_DEFAULT_MAX_DEPTH = 5

# Security context level ordering (lower is less privileged).
_SECURITY_LEVEL_ORDER: dict[SecurityContextLevel, int] = {
    SecurityContextLevel.STANDARD: 0,
    SecurityContextLevel.ELEVATED: 1,
    SecurityContextLevel.PRIVILEGED: 2,
}


# ---------------------------------------------------------------------------
# Helper: violation factory
# ---------------------------------------------------------------------------


def _violation(
    code: str,
    message: str,
    *,
    json_pointer: str = "/body",
    reason_code: ReasonCode = ReasonCode.MALFORMED_INPUT,
    severity: ViolationSeverity = ViolationSeverity.ERROR,
    citation: str = _CITATION_S2,
) -> SecurityViolation:
    """Build a ``SecurityViolation`` with concise message (one sentence max per plan ST-014)."""
    return SecurityViolation(
        code=code,
        severity=severity,
        message=message,
        spec_citation=citation,
        json_pointer=json_pointer,
        reason_code=reason_code,
    )


def _error_envelope(
    violation: SecurityViolation,
    envelope: UmfEnvelope,
) -> UmfEnvelope:
    """Lift a ``SecurityViolation`` to an ``agent.error`` envelope."""
    return violation_to_agent_error(
        violation,
        message_id=f"bsr-err:{envelope.message_id}",
        sender=envelope.recipient,
        recipient=envelope.sender,
        correlation_id=envelope.message_id,
        canonical_session_id=envelope.canonical_session_id,
    )


# ---------------------------------------------------------------------------
# RealSessionBootstrap
# ---------------------------------------------------------------------------


class RealSessionBootstrap:
    """Handles ``session.create`` end-to-end, replacing the Phase 4 stub.

    Phase 7 extension: accepts child-session bootstrap (parent_session_id
    and passed_variables) per plan/phase-07-session-nesting.md §5.1.
    NST-001..007 + CSC-001 invariants enforced in ``_bootstrap_child``.

    Dependencies are constructor-injected so the class is testable without a
    real store, real HMAC factory, or real resource resolver. Sub-agent 6.4's
    dispatcher creates and owns the single instance; sub-agent 6.5's
    ``derive_canonical_session_id`` body is wired in at construction time as
    ``canonical_id_factory`` so that 6.5's implementation does not block 6.3's
    tests (plan §5.3 canonical_id_factory parameter rationale).

    Local manifest cache (``_parent_manifest_cache``): Phase 7 ships the
    local-cache path for parent manifest lookup. The cache maps
    ``canonical_session_id → AgentManifest``. Each root + child bootstrap
    registers the manifest used. At child-spawn time, the parent's manifest
    is looked up by ``parent_session_id``. If absent, NST-001 is raised with
    a reason text citing OQ-39 (cross-owner manifest discovery is deferred
    to a post-1.0-stable release). This is the ``option (b) pragmatic path`` described in plan §5.1.

    Usage::

        bootstrap = RealSessionBootstrap(
            store=in_memory_store,
            canonical_id_factory=lambda p, c, n: derive_canonical_session_id(
                server_secret=secret, principal_id=p,
                channel_signature=c, nonce=n,
            ),
            lifecycle_machine=LifecycleStateMachine(),
            resource_resolver=my_resolver,
        )
        response_envelope = await bootstrap.bootstrap(envelope, manifest=manifest,
                                                       authenticated_principal=principal)
    """

    def __init__(
        self,
        *,
        store: SessionStore,
        canonical_id_factory: Callable[[str, str, str], str],
        lifecycle_machine: LifecycleStateMachine,
        resource_resolver: ResourceBindingResolver,
        passed_variables_materializer: PassedVariablesMaterializer | None = None,
        budget_resolver: BudgetInheritanceResolver | None = None,
    ) -> None:
        """Initialise the bootstrap handler.

        Args:
            store: Persistence backend for new ``SessionRecord`` objects.
            canonical_id_factory: Callable ``(principal_id, channel_signature,
                nonce) -> str`` that derives the deterministic
                ``canonical_session_id``. The factory MUST return a string
                prefixed with ``"p3394:s:"`` (plan A6). The default wiring
                uses ``derive_canonical_session_id`` from sub-agent 6.5.
            lifecycle_machine: The ``LifecycleStateMachine`` used to apply
                the PROVISIONING → OPEN transition (plan §5.1 / §5.3 step 6).
            resource_resolver: The ``ResourceBindingResolver`` used to populate
                ``memory_pointers`` at session-create time (plan A20 / CTX-202).
            passed_variables_materializer: Phase 7 — materializes
                ``passed_variables`` from the parent's context. Defaults to
                ``None``; if ``None`` and ``passed_variables`` is present, the
                bootstrap returns an error. Sub-agent 7.4 provides the
                implementation; orchestrator wires it post-merge.
            budget_resolver: Phase 7 — validates + resolves budget inheritance
                at child-spawn time (BIR-003 check for ``capped`` mode).
                Defaults to ``None``; sub-agent 7.3 provides the implementation.
        """
        self._store = store
        self._canonical_id_factory = canonical_id_factory
        self._lifecycle_machine = lifecycle_machine
        self._resource_resolver = resource_resolver
        self._passed_variables_materializer = passed_variables_materializer
        self._budget_resolver = budget_resolver
        # Local manifest cache (plan §5.1 step 3 / OQ-39 local-cache path).
        # Maps canonical_session_id → AgentManifest so _bootstrap_child can
        # look up the parent's manifest without a cross-owner manifest registry.
        self._parent_manifest_cache: dict[str, AgentManifest] = {}

    def register_manifest(self, canonical_session_id: str, manifest: AgentManifest) -> None:
        """Register a manifest in the local cache keyed by session id.

        Called by ``_bootstrap_root`` and ``_bootstrap_child`` after each
        successful bootstrap so that future grandchild spawns can look up
        the parent's manifest.

        Plan §5.1 step 3 / OQ-39: local-cache path only; cross-owner
        manifest discovery (where the parent's manifest is on a different
        server) is deferred to a post-1.0-stable release.
        """
        self._parent_manifest_cache[canonical_session_id] = manifest

    async def bootstrap(
        self,
        envelope: UmfEnvelope,
        *,
        manifest: AgentManifest,
        authenticated_principal: ServicePrincipal,
    ) -> UmfEnvelope:
        """Execute the full bootstrap flow and return a ``session.create.response`` envelope.

        Steps per plan §5.3 (Phase 6) and §5.1 (Phase 7 nesting extension):

          1. BSR-001: guard against caller-supplied ``canonical_session_id``
             (defence-in-depth; Phase 1 already rejects).
          2. Coerce ``envelope.body`` to a ``SessionCreateBody`` instance.
          3. BSR-004: guard against ``requested_mode == STATELESS`` (defence-
             in-depth; Phase 1 already rejects).
          4. BSR-002: verify manifest accepts the requested bootstrap.
          5. BSR-003: verify ``authenticated_principal is not None`` (defence-
             in-depth; dispatcher always supplies it).
          6. BSR-007: verify ``body.initiator_principal == authenticated_principal``.
          7. Route: if ``body.parent_session_id`` is None → ``_bootstrap_root``;
             else → ``_bootstrap_child`` (NST-001..007 + CSC-001).

        Phase 7 change: BSR-005 (parent_session_id present → reject) and
        BSR-006 (passed_variables present → reject) branches are DELETED.
        Child sessions are now accepted; nesting is validated in _bootstrap_child.

        Args:
            envelope: The inbound ``UmfEnvelope`` with ``message_type ==
                "session.create"``. Phase 1 has already validated the shape.
            manifest: The serving agent's parsed ``AgentManifest``.
            authenticated_principal: The ``ServicePrincipal`` resolved by the
                adapter layer from the inbound channel token. The dispatcher
                always supplies this; ``None`` triggers BSR-003 (defence-in-
                depth).

        Returns:
            A new ``UmfEnvelope`` with ``message_type ==
            "session.create.response"`` carrying a ``SessionCreateResponseBody``
            and metadata fields set per plan A22.

        Raises:
            Never raises — all failure modes return ``agent.error`` envelopes.
        """
        # ------------------------------------------------------------------ #
        # BSR-001: session.create MUST NOT carry canonical_session_id.        #
        # Phase 1 envelope validator (SBV-004) already enforces this shape    #
        # invariant; this is defence-in-depth only.                           #
        # pragma: no cover — Phase 1 SBV-004 fires before bootstrap runs.    #
        # ------------------------------------------------------------------ #
        if envelope.canonical_session_id is not None:  # pragma: no cover
            return _error_envelope(
                _violation(
                    BSR_001,
                    "session.create MUST NOT carry a canonical_session_id.",
                    json_pointer="/canonical_session_id",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                ),
                envelope,
            )

        # ------------------------------------------------------------------ #
        # Coerce body to SessionCreateBody.                                   #
        # ------------------------------------------------------------------ #
        body = self._coerce_body(envelope)
        if body is None:
            return _error_envelope(
                _violation(
                    BSR_002,
                    "session.create body could not be parsed as a SessionCreateBody.",
                    json_pointer="/body",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                ),
                envelope,
            )

        # ------------------------------------------------------------------ #
        # BSR-004: requested_mode MUST NOT be STATELESS.                     #
        # Phase 1 SessionCreateBody.mode_not_stateless already rejects this. #
        # This is defence-in-depth; marked pragma: no cover.                 #
        # ------------------------------------------------------------------ #
        if body.requested_mode == SessionMode.STATELESS:  # pragma: no cover
            return _error_envelope(
                _violation(
                    BSR_004,
                    "requested_mode MUST NOT be 'stateless' for session.create.",
                    json_pointer="/body/requested_mode",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                ),
                envelope,
            )

        # ------------------------------------------------------------------ #
        # BSR-002: manifest must accept the bootstrap.                       #
        # ------------------------------------------------------------------ #
        if not self._manifest_accepts(manifest):
            return _error_envelope(
                _violation(
                    BSR_002,
                    "Manifest does not accept session bootstrap; "
                    "role must be owner_capable with an accepted mechanism.",
                    json_pointer="/session/ownership/accepts_bootstrap",
                    reason_code=ReasonCode.UNKNOWN_CAPABILITY,
                    citation=_CITATION_S4,
                ),
                envelope,
            )

        # ------------------------------------------------------------------ #
        # BSR-003: authenticated_principal MUST be resolvable.               #
        # The dispatcher always supplies it; this is defence-in-depth.       #
        # pragma: no cover — dispatcher contract guarantees non-None.        #
        # ------------------------------------------------------------------ #
        if authenticated_principal is None:  # pragma: no cover
            return _error_envelope(
                _violation(
                    BSR_003,
                    "Sender could not be resolved to a ServicePrincipal.",
                    json_pointer="/sender",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                ),
                envelope,
            )

        # ------------------------------------------------------------------ #
        # BSR-007: body.initiator_principal MUST equal authenticated_principal.
        # Cross-principal session creation is a non-escalation violation       #
        # (§4 lines 55 and 262–265 / plan A20).                               #
        # ------------------------------------------------------------------ #
        if not same_party(body.initiator_principal, authenticated_principal):
            return _error_envelope(
                _violation(
                    BSR_007,
                    "body.initiator_principal does not match the authenticated principal.",
                    json_pointer="/body/initiator_principal",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                    citation=_CITATION_S4,
                ),
                envelope,
            )

        # ------------------------------------------------------------------ #
        # Phase 7: route to root or child bootstrap path.                    #
        # BSR-005 (parent_session_id present → reject) and BSR-006            #
        # (passed_variables present → reject) are DELETED (plan A7 / §5.1). #
        # ------------------------------------------------------------------ #
        if body.parent_session_id is None:
            return await self._bootstrap_root(
                envelope,
                body,
                authenticated_principal,
                manifest=manifest,
            )
        else:
            return await self._bootstrap_child(
                envelope,
                body,
                manifest=manifest,
                authenticated_principal=authenticated_principal,
            )

    # ---------------------------------------------------------------------- #
    # Private helpers                                                         #
    # ---------------------------------------------------------------------- #

    @staticmethod
    def _coerce_body(envelope: UmfEnvelope) -> SessionCreateBody | None:
        """Coerce ``envelope.body`` to a ``SessionCreateBody`` instance.

        The inbound body may be a ``SessionCreateBody`` instance already (the
        router parses it), or a ``dict`` (raw JSON). We normalise both.
        Matches the pattern in ``bootstrap_stub.py``.
        """
        inbound = envelope.body
        if isinstance(inbound, SessionCreateBody):
            return inbound
        if isinstance(inbound, dict):
            try:
                return SessionCreateBody.model_validate(inbound)
            except Exception:  # noqa: BLE001
                return None
        return None

    @staticmethod
    def _manifest_accepts(manifest: AgentManifest) -> bool:
        """Return True iff the manifest's session.ownership accepts bootstrap.

        Conditions (BSR-002 / BRT-002 semantics preserved per plan §5.3):
          1. ``manifest.session.ownership.role == OWNER_CAPABLE``.
          2. ``manifest.session.ownership.accepts_bootstrap`` contains at
             least one of ``_BOOTSTRAP_KEYWORDS`` (``"session.create"`` or
             ``"fone -s create"``).

        Phase 6 accepts ``"session.create"`` as the universal bootstrap
        mechanism for any channel (CLI or OpenAPI).
        """
        from p3394.manifest import SessionOwnershipRole

        if manifest.session is None or manifest.session.ownership is None:  # pragma: no cover
            # Manifests without a session block are valid (Level 1 has no
            # session requirement) but cannot own sessions — safe to reject.
            return False
        ownership = manifest.session.ownership
        if ownership.role != SessionOwnershipRole.OWNER_CAPABLE:
            return False
        accepts = ownership.accepts_bootstrap or []
        accepts_strs = {str(item) for item in accepts}
        return bool(accepts_strs & _BOOTSTRAP_KEYWORDS)

    async def _bootstrap_root(
        self,
        envelope: UmfEnvelope,
        body: SessionCreateBody,
        authenticated_principal: ServicePrincipal,
        *,
        manifest: AgentManifest,
    ) -> UmfEnvelope:
        """Phase 6 root-session bootstrap path (renamed from ``_create_session``).

        Steps 9–14: derive id, build context, apply lifecycle, persist, respond.
        Also registers the manifest in the local cache (OQ-39 local path).

        Phase 7 change: renamed from ``_create_session`` to ``_bootstrap_root``
        to allow ``_bootstrap_child`` to coexist. No semantic change.
        """
        from p3394.session.storage import SessionRecord

        # Step 9: derive canonical_session_id.
        canonical_session_id = self._canonical_id_factory(
            authenticated_principal.person,
            body.declared_channel,
            body.nonce,
        )

        # Step 10: build initial SessionContext.
        # Memory pointer resolution is async; we await it here then pass the
        # list into the sync context builder.
        memory_pointers = await self._resolve_memory_pointers_async(authenticated_principal)
        context = self._build_initial_context(body, authenticated_principal, memory_pointers)

        # Step 11: build SessionRecord with PROVISIONING state.
        now = datetime.now(tz=UTC)
        record: SessionRecord = SessionRecord(
            canonical_session_id=canonical_session_id,
            owner=authenticated_principal,
            service_principal=body.initiator_principal,
            requested_mode=body.requested_mode,
            declared_channel=body.declared_channel,
            lifecycle_state=LifecycleState.PROVISIONING,
            security_context_level=SecurityContextLevel.STANDARD,
            context=context,
            last_activity_at=now,
            created_at=now,
        )

        # Step 12: apply PROVISIONING → OPEN transition.
        # Phase 1's wire-permitted set (session_bodies.py _PERMITTED_TRANSITIONS)
        # does NOT include ("provisioning", "open") because "provisioning" is not
        # a valid wire ``from_`` value — it is an FSM-internal bootstrap state.
        # We use model_construct to bypass the Phase 1 wire validator, citing
        # ST-019 / plan §5.3 step 12.  The FSM-internal invariant is enforced
        # by LifecycleStateMachine.transition's LFC-002 check (it uses the
        # runtime PERMITTED_TRANSITIONS which DOES include PROVISIONING → OPEN).
        transition_body = SessionLifecycleTransitionBody.model_construct(
            message_type="session.lifecycle.transition",
            session_id=canonical_session_id,
            expected_epoch=0,
            from_="provisioning",  # FSM-internal; not a wire-valid from_ value
            to="open",
            reason="bootstrap: provisioning → open",
        )
        record = self._lifecycle_machine.transition(
            record, transition_body, author=authenticated_principal
        )

        # Step 13: persist.
        await self._store.put(record)

        # Step 14: Register manifest in the local cache (OQ-39 local path).
        # This enables grandchild spawn: when a child session bootstrap arrives,
        # _bootstrap_child looks up the parent's manifest here.
        self.register_manifest(canonical_session_id, manifest)

        # Step 15: build and return the session.create.response envelope.
        return self._build_response(envelope, record)

    async def _bootstrap_child(
        self,
        envelope: UmfEnvelope,
        body: SessionCreateBody,
        *,
        manifest: AgentManifest,
        authenticated_principal: ServicePrincipal,
    ) -> UmfEnvelope:
        """Nested bootstrap path. Enforces NST-001..007 + CSC-001.

        Steps (plan/phase-07-session-nesting.md §5.1):
          1. NST-001: resolve parent_session_id via store.get().
          2. NST-007: parent's lifecycle_state must be in {OPEN, SUSPENDED}.
          3. NST-002: parent's manifest.session.nesting.supports_being_parent != False.
          4. NST-003: current manifest.session.nesting.supports_child_sessions != False.
          5. NST-004: depth must not exceed parent's max_depth (default 5).
          6. NST-005: cross-owner check if allow_cross_owner_children == False.
          7. NST-006: security ceiling snapshot.
          8. CSC-001: cascade_rules.on_parent_closed == "none" + budget_inheritance
             == "share" is incompatible.
          9. Materialise passed_variables (if present; delegates to materializer).
         10. BIR-003: capped mode sub_budget fundability check.
         11. Build child SessionContext.
         12. Build child SessionRecord with nesting_link populated.
         13. Apply PROVISIONING → OPEN transition.
         14. Persist.
         15. Register child manifest in cache (for grandchild spawns).
         16. Return session.create.response envelope.

        Spec: specs/04-session.md *Nesting* (lines 293–311).
        Plan: plan/phase-07-session-nesting.md §5.1.
        """
        from p3394.session.nesting import NestingLink
        from p3394.session.storage import SessionRecord
        from p3394.umf.session_bodies import CascadeOnParentClosed, CascadeRules

        assert body.parent_session_id is not None  # caller guarantees

        # ------------------------------------------------------------------
        # NST-001: resolve parent_session_id.
        # Also checks local manifest cache — if the parent's manifest is not
        # in the cache it means the parent was spawned on a different instance
        # or the cache was cleared. Raise NST-001 citing OQ-39.
        # ------------------------------------------------------------------
        parent_record = await self._store.get(body.parent_session_id)
        if parent_record is None:
            return _error_envelope(
                _violation(
                    NST_001,
                    f"parent_session_id {body.parent_session_id!r} does not resolve "
                    "to a known SessionRecord (NST-001).",
                    json_pointer="/body/parent_session_id",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                    citation=_CITATION_S4_NESTING,
                ),
                envelope,
            )

        parent_manifest = self._parent_manifest_cache.get(body.parent_session_id)
        if parent_manifest is None:
            return _error_envelope(
                _violation(
                    NST_001,
                    f"parent manifest for {body.parent_session_id!r} not in local cache "
                    "(NST-001) — cross-owner manifest discovery is OQ-39 / out of 1.0-stable "
                    "scope. The parent session must have been bootstrapped on this instance.",
                    json_pointer="/body/parent_session_id",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                    citation=_CITATION_S4_NESTING,
                ),
                envelope,
            )

        # ------------------------------------------------------------------
        # NST-007: parent MUST be in {OPEN, SUSPENDED}.
        # ------------------------------------------------------------------
        _SPAWNABLE_STATES = frozenset({LifecycleState.OPEN, LifecycleState.SUSPENDED})
        if parent_record.lifecycle_state not in _SPAWNABLE_STATES:
            return _error_envelope(
                _violation(
                    NST_007,
                    f"Cannot spawn child of parent in terminal lifecycle_state="
                    f"{parent_record.lifecycle_state.value!r}; "
                    "parent MUST be OPEN or SUSPENDED (NST-007).",
                    json_pointer="/body/parent_session_id",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                    citation=_CITATION_S4_NESTING,
                ),
                envelope,
            )

        # ------------------------------------------------------------------
        # NST-002: parent's manifest supports_being_parent != False.
        # ------------------------------------------------------------------
        parent_nesting = parent_manifest.session.nesting if parent_manifest.session else None
        if parent_nesting is not None and parent_nesting.supports_being_parent is False:
            return _error_envelope(
                _violation(
                    NST_002,
                    "Parent manifest declares supports_being_parent: false; "
                    "this parent cannot host child sessions (NST-002).",
                    json_pointer="/body/parent_session_id",
                    reason_code=ReasonCode.UNKNOWN_CAPABILITY,
                    citation=_CITATION_S4_NESTING,
                ),
                envelope,
            )

        # ------------------------------------------------------------------
        # NST-003: current (child) manifest supports_child_sessions != False.
        # ------------------------------------------------------------------
        child_nesting = manifest.session.nesting if manifest.session else None
        if child_nesting is not None and child_nesting.supports_child_sessions is False:
            return _error_envelope(
                _violation(
                    NST_003,
                    "Child manifest declares supports_child_sessions: false; "
                    "this agent rejects being a child session (NST-003).",
                    json_pointer="/body/parent_session_id",
                    reason_code=ReasonCode.UNKNOWN_CAPABILITY,
                    citation=_CITATION_S4_NESTING,
                ),
                envelope,
            )

        # ------------------------------------------------------------------
        # NST-004: depth cap.
        # ------------------------------------------------------------------
        parent_depth: int = (
            parent_record.nesting_link.depth if parent_record.nesting_link is not None else 0
        )
        child_depth = parent_depth + 1
        max_depth = (
            parent_nesting.max_depth
            if (parent_nesting is not None and parent_nesting.max_depth is not None)
            else _DEFAULT_MAX_DEPTH
        )
        if child_depth > max_depth:
            return _error_envelope(
                _violation(
                    NST_004,
                    f"Child depth {child_depth} exceeds parent's max_depth {max_depth} (NST-004).",
                    json_pointer="/body/parent_session_id",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                    citation=_CITATION_S4_NESTING,
                ),
                envelope,
            )

        # ------------------------------------------------------------------
        # NST-005: cross-owner check.
        # ------------------------------------------------------------------
        allow_cross_owner = (
            parent_nesting.allow_cross_owner_children if parent_nesting is not None else None
        )
        if allow_cross_owner is False and not same_party(
            authenticated_principal, parent_record.owner
        ):
            return _error_envelope(
                _violation(
                    NST_005,
                    "Parent manifest declares allow_cross_owner_children: false; "
                    "child bootstrap principal does not match parent owner (NST-005).",
                    json_pointer="/body/initiator_principal",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                    citation=_CITATION_S4_NESTING,
                ),
                envelope,
            )

        # ------------------------------------------------------------------
        # NST-006: security ceiling snapshot + child level check.
        # ------------------------------------------------------------------
        parent_security_ceiling = parent_record.security_context_level

        # Check the claimed security_context_level from the envelope metadata.
        claimed_level = envelope.metadata.security_context_level
        if claimed_level is not None:
            ceiling_order = _SECURITY_LEVEL_ORDER.get(parent_security_ceiling, 0)
            claimed_order = _SECURITY_LEVEL_ORDER.get(claimed_level, 0)
            if claimed_order > ceiling_order:
                return _error_envelope(
                    _violation(
                        NST_006,
                        f"Child's metadata.security_context_level={claimed_level!r} "
                        f"exceeds parent's snapshotted ceiling={parent_security_ceiling!r} "
                        "(NST-006).",
                        json_pointer="/metadata/security_context_level",
                        reason_code=ReasonCode.AUTHENTICATION_FAILED,
                        citation=_CITATION_S4_NESTING,
                    ),
                    envelope,
                )

        # ------------------------------------------------------------------
        # CSC-001: cascade_rules.on_parent_closed == "none" + budget_inheritance
        # == "share" incompatibility check (§4 line 309).
        # Sub-agent 7.2 may move/refactor this check into cascade.py.
        # ------------------------------------------------------------------
        effective_budget_mode = body.budget_inheritance or BudgetInheritanceMode.CAPPED
        effective_cascade = body.cascade_rules
        if (
            effective_cascade is not None
            and effective_cascade.on_parent_closed == "none"
            and effective_budget_mode == BudgetInheritanceMode.SHARE
        ):
            return _error_envelope(
                _violation(
                    CSC_001,
                    "cascade_rules.on_parent_closed='none' is incompatible with "
                    "budget_inheritance='share'; a detached child cannot safely share "
                    "the parent's budget (CSC-001; §4 line 309).",
                    json_pointer="/body/cascade_rules",
                    reason_code=ReasonCode.MALFORMED_INPUT,
                    citation=_CITATION_S4_NESTING,
                ),
                envelope,
            )

        # ------------------------------------------------------------------
        # CSC-100-W: cascade_rules.on_parent_closed == "none" advisory warning.
        # §4 line 309 qualifies "none" as "rare; use only when the child must
        # outlive its parent".  Emit a UserWarning to surface this in logs and
        # test suites so operators are aware of the detached-child choice.
        # ------------------------------------------------------------------
        if effective_cascade is not None and effective_cascade.on_parent_closed == "none":
            warnings.warn(
                "CSC-100-W: cascade_rules.on_parent_closed='none' selected for "
                f"child session (budget_inheritance={effective_budget_mode.value!r}). "
                "The child will not be cascade-closed when the parent closes; "
                "use this only when the child must outlive its parent "
                "(§4 line 309).",
                UserWarning,
                stacklevel=2,
            )

        # ------------------------------------------------------------------
        # Materialize passed_variables (if present).
        # ------------------------------------------------------------------
        by_value_overlay: dict[str, object] = {}
        # 7.4 BEGIN — by_reference_handles collected here and merged into
        # the child's memory_pointers after context construction.
        by_reference_handles: list[ReferenceGrantHandle] = []
        if body.passed_variables is not None:
            if self._passed_variables_materializer is None:
                # pragma: no cover — materializer will be wired at runtime
                # once orchestrator post-merge lands sub-agent 7.4's impl.
                # Sub-agent 7.4 citation: plan/phase-07-session-nesting.md §6.
                return _error_envelope(  # pragma: no cover
                    _violation(
                        "PVA-000",
                        "passed_variables present but PassedVariablesMaterializer "
                        "is not wired; orchestrator must inject it post-merge "
                        "(plan §6 / sub-agent 7.4).",
                        json_pointer="/body/passed_variables",
                        reason_code=ReasonCode.INTERNAL_ERROR,
                        citation=_CITATION_S4,
                    ),
                    envelope,
                )
            by_value_overlay, by_reference_handles = (
                self._passed_variables_materializer.materialize_at_bootstrap(
                    body.passed_variables,
                    parent_record.context,
                    parent_session_id=body.parent_session_id,
                    child_canonical_id="",  # derived below; placeholder
                )
            )
        # 7.4 END

        # ------------------------------------------------------------------
        # BIR-003: capped mode sub_budget fundability check.
        # Sub-agent 7.3 may move this check into BudgetInheritanceResolver.
        # ------------------------------------------------------------------
        if (
            self._budget_resolver is not None
            and effective_budget_mode == BudgetInheritanceMode.CAPPED
            and body.sub_budget is not None
            and body.sub_budget.token_quota is not None
            and parent_record.context.budgets_and_constraints.token_quota is not None
        ):
            parent_remaining = (
                parent_record.context.budgets_and_constraints.token_quota
                - parent_record.context.budgets_and_constraints.tokens_spent
            )
            if body.sub_budget.token_quota > parent_remaining:
                return _error_envelope(
                    _violation(
                        "BIR-003",
                        f"Child sub_budget.token_quota={body.sub_budget.token_quota} "
                        f"exceeds parent's remaining tokens={parent_remaining} "
                        "(BIR-003). Sub-agent 7.3 may relocate this check.",
                        json_pointer="/body/sub_budget",
                        reason_code=ReasonCode.MALFORMED_INPUT,
                        citation=_CITATION_S4,
                    ),
                    envelope,
                )

        # ------------------------------------------------------------------
        # Build canonical session id.
        # ------------------------------------------------------------------
        canonical_session_id = self._canonical_id_factory(
            authenticated_principal.person,
            body.declared_channel,
            body.nonce,
        )

        # ------------------------------------------------------------------
        # Build NestingLink.
        # ------------------------------------------------------------------
        nesting_link: NestingLink = NestingLink(
            parent_session_id=body.parent_session_id,
            depth=child_depth,
            spawn_reason=body.spawn_reason,  # type: ignore[arg-type]  # NST-001..004 passed
            cascade_rules=(
                body.cascade_rules or CascadeRules(on_parent_closed=CascadeOnParentClosed.CLOSING)
            ),
            budget_inheritance=effective_budget_mode,
            sub_budget=body.sub_budget,
            parent_security_ceiling=parent_security_ceiling,
        )

        # ------------------------------------------------------------------
        # Build initial SessionContext (apply passed_variables overlays).
        # ------------------------------------------------------------------
        memory_pointers = await self._resolve_memory_pointers_async(authenticated_principal)
        context = self._build_initial_context(
            body,
            authenticated_principal,
            memory_pointers,
            by_value_overlay=by_value_overlay,
        )
        # 7.4 BEGIN — merge by_reference_handles into memory_pointers.
        # model_copy bypasses Pydantic re-validation (heterogeneous tuple is
        # valid at runtime; see passed_variables.py module docstring).
        if by_reference_handles:
            context = context.model_copy(
                update={
                    "memory_pointers": context.memory_pointers + tuple(by_reference_handles),
                }
            )
        # 7.4 END

        # ------------------------------------------------------------------
        # Build SessionRecord with PROVISIONING state.
        # ------------------------------------------------------------------
        now = datetime.now(tz=UTC)
        record: SessionRecord = SessionRecord(
            canonical_session_id=canonical_session_id,
            owner=authenticated_principal,
            service_principal=body.initiator_principal,
            requested_mode=body.requested_mode,
            declared_channel=body.declared_channel,
            lifecycle_state=LifecycleState.PROVISIONING,
            security_context_level=SecurityContextLevel.STANDARD,
            context=context,
            last_activity_at=now,
            created_at=now,
            nesting_link=nesting_link,
        )

        # ------------------------------------------------------------------
        # Apply PROVISIONING → OPEN transition (manifest=None is fine since
        # ARCHIVED is not the target).
        # ------------------------------------------------------------------
        transition_body = SessionLifecycleTransitionBody.model_construct(
            message_type="session.lifecycle.transition",
            session_id=canonical_session_id,
            expected_epoch=0,
            from_="provisioning",
            to="open",
            reason="bootstrap: provisioning → open (child session)",
        )
        record = self._lifecycle_machine.transition(
            record, transition_body, author=authenticated_principal
        )

        # ------------------------------------------------------------------
        # Persist the child record.
        # ------------------------------------------------------------------
        await self._store.put(record)

        # ------------------------------------------------------------------
        # Register child manifest in local cache (for grandchild spawns).
        # ------------------------------------------------------------------
        self.register_manifest(canonical_session_id, manifest)

        # ------------------------------------------------------------------
        # Return session.create.response envelope.
        # ------------------------------------------------------------------
        return self._build_response(envelope, record)

    @staticmethod
    def _build_initial_context(
        body: SessionCreateBody,
        authenticated_principal: ServicePrincipal,
        memory_pointers: list[MemoryPointerEntry],
        by_value_overlay: dict[str, object] | None = None,
    ) -> SessionContext:
        """Build the initial ``SessionContext`` for the new session.

        Compartments (plan §5.3 step 10):
          - ``participants``: one entry for the initiator with
            ``["session_management"]`` capability and ``"owner"`` role.
          - ``context_variables``: empty dict (seeded from
            ``body.policy_preferences`` hints if provided; v0.9.0 policy
            preferences do not specify context variables, so we leave empty).
            Phase 7: ``by_value_overlay`` entries from passed_variables are
            merged into context_variables at child-creation time.
          - ``budgets_and_constraints``: built from ``body.policy_preferences``
            if present; otherwise all-default ``BudgetsAndConstraints()``.
          - ``memory_pointers``: the resolved list from the caller (already
            awaited in ``_create_session``).
          - ``child_sessions``: always empty at bootstrap.
        """
        from p3394.session.context import BudgetsAndConstraints, SessionContext

        # Participants: one entry for the bootstrap initiator.
        initiator_entry = ParticipantEntry(
            principal_id=authenticated_principal.person,
            capabilities=["session_management"],
            roles=["owner"],
            joined_at=datetime.now(tz=UTC),
        )

        # Budgets: seed from policy_preferences if present.
        prefs = body.policy_preferences
        if prefs is not None:
            budgets = BudgetsAndConstraints(
                token_quota=prefs.token_quota,
                rate_limit_per_min=prefs.rate_limit_per_min,
                idle_timeout_ms=prefs.idle_timeout_ms,
            )
        else:
            budgets = BudgetsAndConstraints()

        # Merge by_value_overlay into context_variables (Phase 7 pass-through).
        context_variables: dict[str, object] = dict(by_value_overlay or {})

        return SessionContext(
            epoch=0,
            participants=(initiator_entry,),
            context_variables=context_variables,
            budgets_and_constraints=budgets,
            memory_pointers=tuple(memory_pointers),
            child_sessions=(),
        )

    async def _resolve_memory_pointers_async(
        self,
        authenticated_principal: ServicePrincipal,
    ) -> list[MemoryPointerEntry]:
        """Resolve the principal's resource bindings to ``MemoryPointerEntry`` objects.

        Calls ``resource_resolver.resolve`` and converts each
        ``ResourceBinding`` to a ``MemoryPointerEntry`` with the binding's
        ``access_mode`` (defaulting to ``"read-only"`` when absent per plan
        A20 / CTX-202 safe default). On any resolver exception (network
        failure, unknown principal, etc.) we log a warning and return an
        empty list — the session proceeds with no memory pointers (safe
        degradation per plan §5.3 step 10).
        """
        try:
            resource_set = await self._resource_resolver.resolve(
                authenticated_principal,
                required_resource_kinds=(),
            )
            return [
                MemoryPointerEntry(
                    target_ref=binding.target_ref,
                    access_mode=binding.access_mode or "read-only",
                    expiry=None,
                )
                for binding in resource_set.bindings
            ]
        except Exception:  # noqa: BLE001
            _logger.warning(
                "Resource resolver failed for principal %s; proceeding with "
                "empty memory_pointers (safe degradation).",
                authenticated_principal.person,
            )
            return []

    @staticmethod
    def _build_response(
        envelope: UmfEnvelope,
        record: SessionRecord,
    ) -> UmfEnvelope:
        """Build the ``session.create.response`` envelope (plan A22).

        Metadata fields:
          - ``session_lifecycle = OPEN``
          - ``session_owner = record.owner``
          - ``session_epoch = record.context.epoch`` (always 0 post-transition
            because the FSM advances epoch by 1 from 0 → 1 on
            PROVISIONING→OPEN; wait — see note below).
          - ``invoked_capability = "session_management"``

        Note on epoch: the lifecycle transition advances epoch from 0 to 1,
        so after the PROVISIONING→OPEN step ``record.context.epoch == 1``.
        The metadata ``session_epoch`` reflects the current epoch of the
        stored record. The ``SessionCreateResponseBody.session_epoch`` field
        also reflects the post-transition epoch. This aligns with §3 line 231
        ("epoch MUST advance by exactly 1 per applied mutation"); the bootstrap
        PROVISIONING→OPEN is the first applied mutation.
        """
        # Build the session_context snapshot via sub-agent 6.2's snapshot()
        # implementation. The method returns a JSON-ready dict of all five
        # compartments (expired memory pointers filtered per CTX-201).
        session_context_snapshot = record.context.snapshot()

        response_body = SessionCreateResponseBody(
            canonical_session_id=record.canonical_session_id,
            session_epoch=record.context.epoch,
            session_context=session_context_snapshot,
        )

        metadata = EnvelopeMetadata(
            session_lifecycle=record.lifecycle_state,
            session_owner=record.owner,
            session_epoch=record.context.epoch,
            invoked_capability="session_management",
        )

        return UmfEnvelope(
            message_id=f"bsr-resp:{uuid.uuid4().hex[:12]}",
            sender=envelope.recipient,
            recipient=envelope.sender,
            message_type="session.create.response",
            content_type="application/json",
            body=response_body,
            correlation_id=envelope.message_id,
            canonical_session_id=record.canonical_session_id,
            metadata=metadata,
        )
