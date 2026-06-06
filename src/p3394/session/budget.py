"""Budget-inheritance resolver — ``BudgetInheritanceResolverImpl``.

Phase 7 sub-agent 7.3 deliverable per plan/phase-07-session-nesting.md §5.3.

Implements the ``BudgetInheritanceResolver`` Protocol defined in ``nesting.py``
for all three modes specified in §4 lines 313–319:

  ``share``       — child consumption deducts from parent's ``tokens_spent``
                    directly; child has no independent quota.  Parent's
                    ``token_quota`` is the only ceiling.  SHARE mode requires
                    the parent to have a non-null ``token_quota`` (BIR-002).

  ``capped``      — child has its own ``sub_budget`` but MUST NOT exceed
                    ``min(child.remaining, parent.remaining)`` at any point.
                    Effective ceiling is **re-evaluated on every call** so that
                    parent shrinkage propagates to the child immediately (BIR-004).

  ``independent`` — child has its own quota and draws on it independently of
                    the parent.  Parent budget is irrelevant (BIR-005).

Invariant code constants (plan A13 BIR- prefix):

  BIR-001  SHARE mode: ``child.consumption + parent.tokens_spent > parent.token_quota``
           at any accounting check → reject.
  BIR-002  SHARE mode: parent MUST have a non-null ``token_quota``.
  BIR-003  CAPPED mode: at child bootstrap ``child.sub_budget.token_quota``
           MUST NOT exceed ``parent.token_quota - parent.tokens_spent``.
           (This check is also performed inline in ``bootstrap.py``; the
           helper here is the shared enforcement point for re-use.)
  BIR-004  CAPPED mode: effective ceiling is ``min(child.remaining,
           parent.remaining)`` re-evaluated on every call.
  BIR-005  INDEPENDENT mode: child has its own quota; parent irrelevant.
  BIR-006  ``session.budgets.update`` against a SHARE child MUST carry no
           operations (SHARE child has no own quota to modify).

The ``validate_at_bootstrap`` / ``validate_session_budgets_update`` helpers
mirror Phase 6's validation-helper convention.  The
``BudgetInheritanceResolverImpl`` class satisfies the
``BudgetInheritanceResolver`` Protocol and is the only concrete
implementation shipped in Phase 7.

Spec: specs/04-session.md *Budget Inheritance* lines 313–320.
Plan: plan/phase-07-session-nesting.md A4, A5, A13, §5.3.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from p3394.security import SecurityViolation, ViolationSeverity
from p3394.session.nesting import EffectiveBudgetCeiling
from p3394.umf import ReasonCode
from p3394.umf.session_bodies import BudgetInheritanceMode

if TYPE_CHECKING:
    from p3394.session.storage import SessionRecord, SessionStore

__all__ = [
    "BIR_001",
    "BIR_002",
    "BIR_003",
    "BIR_004",
    "BIR_005",
    "BIR_006",
    "BudgetInheritanceResolverImpl",
    "validate_at_bootstrap",
    "validate_session_budgets_update",
]

# ---------------------------------------------------------------------------
# Invariant code constants (plan A13 — BIR- prefix)
# ---------------------------------------------------------------------------

BIR_001 = "BIR-001"
"""SHARE mode: child consumption + parent.tokens_spent MUST NOT exceed
parent.token_quota at any accounting check.

Spec: §4 line 315 (share mode semantics).
"""

BIR_002 = "BIR-002"
"""SHARE mode: parent MUST have a non-null ``token_quota``.

Cannot share an unbounded quota meaningfully — at minimum the parent's
quota is the only ceiling for the child.

Spec: §4 line 315.
"""

BIR_003 = "BIR-003"
"""CAPPED mode: at child bootstrap, ``child.sub_budget.token_quota``
MUST NOT exceed ``parent.token_quota - parent.tokens_spent``
(parent's CURRENT remaining at spawn time).

Spec: §4 line 317 (capped mode semantics).
"""

BIR_004 = "BIR-004"
"""CAPPED mode: at every accounting check, the effective ceiling is
``min(child.remaining, parent.remaining)``; if the parent's remaining
drops below the child's outstanding allowance, the child's effective
ceiling drops accordingly.

The dispatcher MUST consult the resolver rather than the static
``sub_budget.token_quota``.

Spec: §4 line 317.
"""

BIR_005 = "BIR-005"
"""INDEPENDENT mode: child's ``sub_budget.token_quota`` is the child's
own ceiling.  The parent's quota is irrelevant.

Spec: §4 line 319.
"""

BIR_006 = "BIR-006"
"""A ``session.budgets.update`` against a SHARE child MUST carry no
operations.  In SHARE mode the child has no own quota; attempts to
update ``sub_budget.*`` fields are rejected.

Implied by §4 lines 313–319 (mode definitions).
"""

# ---------------------------------------------------------------------------
# Internal spec citation
# ---------------------------------------------------------------------------

_CITATION = "specs/04-session.md *Budget Inheritance* lines 313–319"


# ---------------------------------------------------------------------------
# Violation factory
# ---------------------------------------------------------------------------


def _violation(
    code: str,
    message: str,
    *,
    json_pointer: str = "/body",
    reason_code: ReasonCode = ReasonCode.MALFORMED_INPUT,
    severity: ViolationSeverity = ViolationSeverity.ERROR,
) -> SecurityViolation:
    """Build a ``SecurityViolation`` for a BIR-* code."""
    return SecurityViolation(
        code=code,
        severity=severity,
        message=message,
        spec_citation=_CITATION,
        json_pointer=json_pointer,
        reason_code=reason_code,
    )


# ---------------------------------------------------------------------------
# Bootstrap-time validator (BIR-001 / BIR-002 / BIR-003 / BIR-005)
# ---------------------------------------------------------------------------


def validate_at_bootstrap(
    child_budget_mode: BudgetInheritanceMode,
    child_sub_budget_token_quota: int | None,
    parent_token_quota: int | None,
    parent_tokens_spent: int,
) -> SecurityViolation | None:
    """Validate budget-inheritance invariants at child-session bootstrap time.

    Checks BIR-002 (SHARE requires parent quota), BIR-003 (CAPPED
    sub_budget must not exceed parent remaining), and BIR-005 (INDEPENDENT
    child must have its own quota).

    Called by ``RealSessionBootstrap._bootstrap_child`` after the NST-*
    invariants pass (§5.1 step 10 / plan A13). The inline BIR-003 check in
    ``bootstrap.py`` is a duplicate guard; this helper is the authoritative
    enforcement point.

    Args:
        child_budget_mode: The requested budget-inheritance mode.
        child_sub_budget_token_quota: The child's declared
            ``sub_budget.token_quota`` (may be ``None``).
        parent_token_quota: The parent's current
            ``budgets_and_constraints.token_quota``.
        parent_tokens_spent: The parent's current
            ``budgets_and_constraints.tokens_spent``.

    Returns:
        A ``SecurityViolation`` if a BIR invariant is violated,
        ``None`` otherwise.
    """
    if child_budget_mode == BudgetInheritanceMode.SHARE:
        # BIR-002: SHARE requires parent to have a non-null quota.
        if parent_token_quota is None:
            return _violation(
                BIR_002,
                "SHARE mode requires the parent session to have a non-null "
                "token_quota; parent.token_quota is None (BIR-002).",
                json_pointer="/body/budget_inheritance",
            )

    elif (  # noqa: SIM102
        child_budget_mode == BudgetInheritanceMode.CAPPED
        and child_sub_budget_token_quota is not None
        and parent_token_quota is not None
        and child_sub_budget_token_quota > parent_token_quota - parent_tokens_spent
    ):
        # BIR-003: CAPPED sub_budget must not exceed parent remaining at spawn.
        parent_remaining = parent_token_quota - parent_tokens_spent
        return _violation(
            BIR_003,
            f"CAPPED mode: child sub_budget.token_quota="
            f"{child_sub_budget_token_quota} exceeds parent's remaining "
            f"tokens={parent_remaining} at bootstrap time (BIR-003).",
            json_pointer="/body/sub_budget/token_quota",
        )

    # INDEPENDENT: no bootstrap-time budget constraint from the parent.

    return None


# ---------------------------------------------------------------------------
# Dispatcher-side validator (BIR-006 — mode-restricted mutations)
# ---------------------------------------------------------------------------


def validate_session_budgets_update(
    child_budget_mode: BudgetInheritanceMode,
    operations_count: int,
) -> SecurityViolation | None:
    """Validate that a ``session.budgets.update`` is compatible with the mode.

    BIR-006: SHARE children MUST NOT carry any operations because they have
    no own quota to modify.  CAPPED and INDEPENDENT children may freely
    update their own ``sub_budget.*`` fields.

    Args:
        child_budget_mode: The child's ``nesting_link.budget_inheritance``.
        operations_count: Number of operations in the inbound
            ``SessionBudgetsUpdateBody``.

    Returns:
        A ``SecurityViolation`` (BIR-006) if mode is SHARE and operations
        are present, ``None`` otherwise.
    """
    if child_budget_mode == BudgetInheritanceMode.SHARE and operations_count > 0:
        return _violation(
            BIR_006,
            "SHARE mode child session MUST NOT issue session.budgets.update "
            "operations; the child has no own quota — only the parent's quota "
            "applies (BIR-006).",
            json_pointer="/body/operations",
            reason_code=ReasonCode.UNKNOWN_CAPABILITY,
        )
    return None


# ---------------------------------------------------------------------------
# BudgetInheritanceResolverImpl
# ---------------------------------------------------------------------------


class BudgetInheritanceResolverImpl:
    """Resolves per-call effective budget ceilings for child sessions.

    Implements the ``BudgetInheritanceResolver`` Protocol defined in
    ``nesting.py``.  No constructor parameters; the implementation is
    stateless — all state lives in the ``SessionStore``.

    Plan A4: ``compute_effective_ceiling`` is async because it calls
    ``store.get(parent_session_id)``.  ``deduct_from_parent`` is async
    because it writes parent state under the per-session lock (plan A5).

    Plan A5: ``deduct_from_parent`` acquires the parent's per-session lock
    via ``store.lock(parent_session_id)`` before advancing
    ``parent.tokens_spent``.  Multiple concurrent calls from different
    children serialize under this single lock.

    Spec: §4 *Budget Inheritance* lines 313–319.
    Plan: plan/phase-07-session-nesting.md A4, A5, §5.3.
    """

    # 7.3 BEGIN

    async def compute_effective_ceiling(
        self,
        child: SessionRecord,
        store: SessionStore,
    ) -> EffectiveBudgetCeiling:
        """Return the child's effective budget ceiling at the current instant.

        Three modes per §4 lines 313–319:

          SHARE:
            - ``token_quota`` = parent's current ``token_quota``.
            - ``tokens_remaining`` = max(0, parent.token_quota - parent.tokens_spent).
            - The child has no independent quota; parent's quota is the only ceiling.

          CAPPED (BIR-004 — re-evaluated on every call):
            - ``token_quota`` = min(child.sub_budget.token_quota, parent.token_quota).
            - ``tokens_remaining`` = min(child's own remaining, parent's remaining).
            - Parent shrinkage is reflected immediately on the next call.

          INDEPENDENT:
            - ``token_quota`` = child.sub_budget.token_quota (parent irrelevant).
            - ``tokens_remaining`` = child.sub_budget.token_quota - child.tokens_spent.

        Args:
            child: The child ``SessionRecord`` to compute the ceiling for.
            store: The ``SessionStore`` used to look up the parent record
                   (only needed for SHARE and CAPPED modes).

        Returns:
            An ``EffectiveBudgetCeiling`` representing the child's current
            effective budget ceiling.
        """
        nesting_link = child.nesting_link
        if nesting_link is None:
            # Root session — return child's own quota (no parent ceiling).
            budgets = child.context.budgets_and_constraints
            return EffectiveBudgetCeiling(
                token_quota=budgets.token_quota,
                tokens_remaining=(
                    None
                    if budgets.token_quota is None
                    else max(0, budgets.token_quota - budgets.tokens_spent)
                ),
                rate_limit_per_min=budgets.rate_limit_per_min,
            )

        mode = nesting_link.budget_inheritance
        child_budgets = child.context.budgets_and_constraints

        if mode == BudgetInheritanceMode.INDEPENDENT:
            # INDEPENDENT: parent quota is irrelevant (BIR-005).
            return EffectiveBudgetCeiling(
                token_quota=child_budgets.token_quota,
                tokens_remaining=(
                    None
                    if child_budgets.token_quota is None
                    else max(0, child_budgets.token_quota - child_budgets.tokens_spent)
                ),
                rate_limit_per_min=child_budgets.rate_limit_per_min,
            )

        # For SHARE and CAPPED we need the parent record.
        parent_record = await store.get(nesting_link.parent_session_id)
        if parent_record is None:
            # Parent record gone — return a zero ceiling (safest degradation).
            # The dispatcher should reject the message upstream via NST-001
            # semantics; this path is a defence-in-depth fallback.
            return EffectiveBudgetCeiling(
                token_quota=0,
                tokens_remaining=0,
                rate_limit_per_min=None,
            )

        parent_budgets = parent_record.context.budgets_and_constraints

        if mode == BudgetInheritanceMode.SHARE:
            # SHARE: token_quota = parent's token_quota; tokens_remaining =
            # max(0, parent.token_quota - parent.tokens_spent).
            parent_quota = parent_budgets.token_quota
            parent_remaining: int | None = (
                None if parent_quota is None else max(0, parent_quota - parent_budgets.tokens_spent)
            )
            return EffectiveBudgetCeiling(
                token_quota=parent_quota,
                tokens_remaining=parent_remaining,
                rate_limit_per_min=parent_budgets.rate_limit_per_min,
            )

        # CAPPED: min(child.remaining, parent.remaining) — BIR-004.
        child_quota = child_budgets.token_quota
        parent_quota_c = parent_budgets.token_quota

        # Compute effective token_quota.
        if child_quota is None and parent_quota_c is None:
            effective_quota: int | None = None
        elif child_quota is None:
            effective_quota = parent_quota_c
        elif parent_quota_c is None:
            effective_quota = child_quota
        else:
            effective_quota = min(child_quota, parent_quota_c)

        # Compute effective tokens_remaining.
        if effective_quota is None:
            effective_remaining: int | None = None
        else:
            child_remaining = (
                None if child_quota is None else max(0, child_quota - child_budgets.tokens_spent)
            )
            parent_remaining_c = (
                None
                if parent_quota_c is None
                else max(0, parent_quota_c - parent_budgets.tokens_spent)
            )
            if child_remaining is None and parent_remaining_c is None:  # pragma: no cover
                # Unreachable: effective_quota is not None implies at least one
                # of child_quota / parent_quota_c is not None, so at least one
                # remaining is also not None.  Guard retained for type-checker.
                effective_remaining = None
            elif child_remaining is None:
                effective_remaining = parent_remaining_c
            elif parent_remaining_c is None:
                effective_remaining = child_remaining
            else:
                effective_remaining = min(child_remaining, parent_remaining_c)

        # Rate limit: use min of both (most restrictive).
        child_rate = child_budgets.rate_limit_per_min
        parent_rate = parent_budgets.rate_limit_per_min
        if child_rate is None:
            effective_rate = parent_rate
        elif parent_rate is None:
            effective_rate = child_rate
        else:
            effective_rate = min(child_rate, parent_rate)

        return EffectiveBudgetCeiling(
            token_quota=effective_quota,
            tokens_remaining=effective_remaining,
            rate_limit_per_min=effective_rate,
        )

    async def deduct_from_parent(
        self,
        child: SessionRecord,
        amount: int,
        store: SessionStore,
    ) -> None:
        """Advance the parent's ``tokens_spent`` by ``amount`` (SHARE mode only).

        For SHARE mode: acquires the parent's per-session lock (plan A5),
        reads the current parent record, advances ``tokens_spent`` by
        ``amount``, and writes the updated record back.

        For CAPPED and INDEPENDENT modes: no-op.  The child's own
        ``tokens_spent`` is the sole accounting site for those modes
        (advanced via the normal ``session.budgets.update`` flow).

        Plan A5: the parent's per-session lock is acquired here to
        serialise concurrent deductions from different child sessions
        (e.g., two children of the same parent issuing simultaneous
        SHARE-mode deductions).  The lock ordering is: parent's
        lock only (no child lock held); this method does NOT hold the
        child's lock — callers must NOT hold the child lock when calling
        this method if they also hold the parent lock, to avoid
        circular dependency.

        Args:
            child: The child ``SessionRecord`` initiating the deduction.
            amount: Token count to deduct from the parent.
            store: The ``SessionStore`` used to read/write the parent.
        """
        nesting_link = child.nesting_link
        if nesting_link is None:
            return  # root session — no parent to deduct from

        if nesting_link.budget_inheritance != BudgetInheritanceMode.SHARE:
            return  # CAPPED / INDEPENDENT: no-op

        parent_session_id = nesting_link.parent_session_id

        # Acquire parent's per-session lock (plan A5).
        async with store.lock(parent_session_id):
            parent_record = await store.get(parent_session_id)
            if parent_record is None:
                # Parent gone — nothing to deduct; degraded path.
                return

            parent_budgets = parent_record.context.budgets_and_constraints
            new_tokens_spent = parent_budgets.tokens_spent + amount
            new_budgets = parent_budgets.model_copy(update={"tokens_spent": new_tokens_spent})
            new_context = parent_record.context.model_copy(
                update={"budgets_and_constraints": new_budgets}
            )
            new_parent = parent_record.model_copy(update={"context": new_context})
            await store.put(new_parent)

    # 7.3 END
