"""Session nesting primitives — typed link, child registration, budget Protocol.

Phase 7 deliverable per plan/phase-07-session-nesting.md §5.1 (sub-agent 7.1).

Pre-landed by the orchestrator so sub-agents 7.2 / 7.3 / 7.4 / 7.5 can import
``NestingLink``, ``ChildSessionRegistration``, ``EffectiveBudgetCeiling``, and
the ``BudgetInheritanceResolver`` Protocol without circular dependencies on
sub-agent 7.1's lifecycle / storage / bootstrap finalization. Sub-agent 7.1
finalizes field validators; sub-agent 7.3 ships the resolver implementation
in ``budget.py``.

Spec: specs/04-session.md *Nesting* (lines 293–311); *Budget Inheritance*
      (lines 313–320); *Lifecycle Cascade* (lines 303–311).
Plan: plan/phase-07-session-nesting.md A1, A4, A6, A8, A10, A12, §5.1.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from p3394.umf import SecurityContextLevel, ServicePrincipal
from p3394.umf.session_bodies import (
    BudgetInheritanceMode,
    CascadeRules,
    SpawnReason,
    SubBudget,
)

if TYPE_CHECKING:
    from p3394.session.storage import SessionRecord, SessionStore

__all__ = [
    "BudgetInheritanceResolver",
    "ChildSessionRegistration",
    "EffectiveBudgetCeiling",
    "NestingLink",
]


# ---------------------------------------------------------------------------
# NestingLink — cross-session linkage on a child SessionRecord
# ---------------------------------------------------------------------------


class NestingLink(BaseModel):
    """Cross-session linkage carried on a child ``SessionRecord``.

    ``SessionRecord.nesting_link is None`` → root session (Phase 6 behaviour).
    ``SessionRecord.nesting_link is not None`` → child session.

    Plan A6: ``depth`` is computed at child-creation time as ``parent.depth + 1``
    and stored. Re-parenting is OQ-38 (out of 1.0-stable scope).

    Plan A10: this lives on ``SessionRecord``, not ``SessionContext`` — Phase 6's
    frozen-Pydantic + per-session-lock invariants stay intact.

    Spec: §4 *Nesting* (lines 293–311); *Interaction with Delegation* (line 339).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    parent_session_id: str
    """The parent's ``canonical_session_id``. MUST resolve via ``store.get(...)``
    at child bootstrap (NST-001). One level of parentage carried on the wire;
    transitive ancestor access is forbidden (§4 line 335)."""

    depth: int = Field(ge=1)
    """Distance from root. Root sessions have ``depth == 0`` (no nesting_link);
    the first child has ``depth == 1``. Computed once at child-spawn time and
    enforced against the parent manifest's ``session.nesting.max_depth``
    (NST-004)."""

    spawn_reason: SpawnReason
    """Why the child was spawned. Already typed in Phase 1."""

    cascade_rules: CascadeRules
    """The child's cascade behaviour on parent terminal transition. Default
    rules per §4 line 309 ('closing' for closing/closed parents; 'aborted' for
    failed/aborted parents). 'none' is permitted but emits CSC-100-W."""

    budget_inheritance: BudgetInheritanceMode
    """How the child consumes against the parent's budget (share / capped /
    independent per §4 lines 313–319). Default is 'capped' per spec."""

    sub_budget: SubBudget | None = None
    """Child's own budget envelope; required when ``budget_inheritance`` is
    'capped' or 'independent'. Phase 1 already shape-checks the co-presence
    invariant on ``SessionCreateBody``."""

    parent_security_ceiling: SecurityContextLevel
    """Snapshot of the parent's ``security_context_level`` at the moment of
    spawn. The child's own ``security_context_level`` MUST NOT exceed this
    ceiling at any future point — NST-006. §4 line 289 (delegation ceiling
    at the nesting boundary)."""


# ---------------------------------------------------------------------------
# ChildSessionRegistration — entry stored in parent's child_sessions
# ---------------------------------------------------------------------------


class ChildSessionRegistration(BaseModel):
    """An entry stored in the parent ``SessionContext.child_sessions``.

    Created by the parent owner via ``session.children.update`` (CHL-001..005).
    Phase 1 already types the wire-side ``ChildSessionEntry``; this is the
    runtime representation that includes the ``cascade_status`` audit field
    (plan A19 / A24).

    Spec: §3 ``SessionChildrenUpdateBody`` example; §4 line 297 (parent
          registers child after spawn handshake completes).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    canonical_session_id: str
    """The child's ``canonical_session_id`` — MUST resolve via
    ``store.get(...)`` (CHL-001) and MUST NOT collide with another entry
    in the same parent's ``child_sessions`` (CHL-002)."""

    owner_principal: ServicePrincipal
    """The child's owner — MUST equal the resolved ``child_record.owner``
    (CHL-004)."""

    spawn_reason: SpawnReason
    cascade_rules: CascadeRules | None = None
    budget_inheritance: BudgetInheritanceMode
    sub_budget: SubBudget | None = None
    created_at: datetime
    cascade_status: Literal[
        "pending",
        "in_flight",
        "completed",
        "failed_to_signal",
        "aborted_on_loss",
    ] = "pending"
    """Best-effort cascade audit (plan A19 / A24). The orchestrator updates
    this field on cascade emission outcome; it is informational, not a
    transactional gate."""


# ---------------------------------------------------------------------------
# EffectiveBudgetCeiling — resolver output per accounting check
# ---------------------------------------------------------------------------


class EffectiveBudgetCeiling(BaseModel):
    """Per-call effective ceiling produced by ``BudgetInheritanceResolver``.

    Sub-agent 7.3 ships the resolver implementation in ``budget.py``.
    Three modes per §4 lines 313–319:

      ``share``        — child consumes from parent's quota directly; child has
                         no independent quota; ``token_quota = parent.token_quota``,
                         ``tokens_remaining = parent.token_quota - parent.tokens_spent``.
      ``capped``       — child has its own ``sub_budget`` but cannot exceed
                         ``min(child.remaining, parent.remaining)``. Re-evaluated
                         on every accounting check (BIR-004).
      ``independent``  — child has its own quota; parent budget is irrelevant.

    Spec: §4 *Budget Inheritance* lines 313–319.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    token_quota: int | None = None
    tokens_remaining: int | None = None
    rate_limit_per_min: int | None = None


# ---------------------------------------------------------------------------
# BudgetInheritanceResolver Protocol
# ---------------------------------------------------------------------------


class BudgetInheritanceResolver(Protocol):
    """Resolves per-call effective ceilings for child sessions.

    Sub-agent 7.3 ships the implementation (``BudgetInheritanceResolverImpl``
    in ``budget.py``). The Protocol surface lives here so sub-agents 7.1
    (bootstrap) and 7.2 (dispatcher) can constructor-inject without taking
    a hard dependency on 7.3's module.

    Plan A4: ``compute_effective_ceiling`` is async because it reads parent
    state via the store; ``deduct_from_parent`` is async because it writes
    parent state under the parent's lock.

    Spec: §4 *Budget Inheritance* lines 313–319.
    """

    async def compute_effective_ceiling(
        self,
        child: SessionRecord,
        store: SessionStore,
    ) -> EffectiveBudgetCeiling:
        """Return the child's effective ceiling at the current instant.

        Mode ``share``: deducts from parent's remaining; child has no own quota.
        Mode ``capped``: ``min(child.remaining, parent.remaining)`` re-evaluated
        on every call.
        Mode ``independent``: child's own quota; parent irrelevant.

        Spec: §4 lines 313–319.
        """
        ...

    async def deduct_from_parent(
        self,
        child: SessionRecord,
        amount: int,
        store: SessionStore,
    ) -> None:
        """``share`` mode only: writes ``parent.tokens_spent += amount``.

        Acquires the parent's per-session lock (plan A5). For ``capped`` and
        ``independent`` modes this is a no-op — the child's own
        ``tokens_spent`` is the sole accounting site.

        Spec: §4 line 315 (``share`` mode semantics).
        """
        ...


# ---------------------------------------------------------------------------
# Storage Protocol extension — iter_for_parent (plan A12)
# ---------------------------------------------------------------------------
#
# The ``SessionStore`` Protocol in storage.py gains exactly one method per
# plan A12: ``async iter_for_parent(parent_session_id) -> AsyncIterator[SessionRecord]``.
# The signature is named here for documentation; the real Protocol declaration
# stays in storage.py (sub-agent 7.1 lands the change).
#
# Default implementation: filter ``list_for_principal`` output by
# ``record.nesting_link.parent_session_id``. Concrete backends MAY override
# for indexed lookups (the SQLite store adds a ``parent_session_id`` indexed
# column per plan §5.2 / sub-agent 7.2).
