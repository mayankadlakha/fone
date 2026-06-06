"""Deterministic autonomous helpers for Arena-backed Hold'em smoke tests."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from p3394.arena import ArenaCommand, ArenaInboxCompletion, ArenaPrivatePayloadCaller

from .commands import ActionVerb, LegalAction, PlayerAction, parse_final_action
from .config import APPLICATION_ID
from .events import HoldemCommandKind, HoldemEventKind
from .ledger import ChipLedger, LedgerReconciliation, hand_settlement_events
from .runtime import HoldemDealerRuntime
from .state import HandPhase, HoldemTableState, TableStatus, from_arena_application_state


class HoldemAutonomousError(RuntimeError):
    """Raised when the autonomous coordinator cannot safely continue."""


class HoldemPromptPolicy(Protocol):
    """Policy interface for private prompt to private response conversion."""

    def response_for_prompt(self, payload: dict[str, Any]) -> str:
        """Return the private command response body for one prompt payload."""


PlayerAutonomyMode = Literal["assisted", "semi-auto", "auto"]


@dataclass(frozen=True)
class DeterministicHoldemPolicy:
    """Minimal deterministic policy for tests.

    The public ``ACTION:`` line never contains hole cards. The surrounding
    response remains private because it is sent only as the private command
    payload consumed by the dealer runtime.
    """

    reasoning: str = "Deterministic smoke-test policy selected the first safe legal action."

    def response_for_prompt(self, payload: dict[str, Any]) -> str:
        action = choose_deterministic_action(payload)
        return render_private_response(action, reasoning=self.reasoning)


@dataclass(frozen=True)
class AutonomousAction:
    """Sanitized autonomous response for one player decision."""

    decision_id: str
    response: str
    action: PlayerAction
    fallback_used: bool = False
    fallback_reason: str | None = None


ActionConfirmation = Callable[[AutonomousAction, str], bool]


@dataclass(frozen=True)
class AutonomousStepResult:
    """Outcome of one autonomous prompt/read/submit/process step."""

    actor_lease_id: str
    decision_id: str
    prompt_ref: str
    action: PlayerAction
    receipt_idempotency_key: str
    fallback_used: bool
    fallback_reason: str | None
    completions: list[ArenaInboxCompletion]


@dataclass(frozen=True)
class AutonomousGameResult:
    """Summary of a bounded autonomous run."""

    steps: list[AutonomousStepResult] = field(default_factory=list)
    final_state: HoldemTableState | None = None
    ledger: ChipLedger | None = None
    reconciliation: LedgerReconciliation | None = None

    @property
    def hands_completed(self) -> int:
        """Return the number of completed hand settlement events observed."""

        return sum(
            1
            for step in self.steps
            for completion in step.completions
            for event in completion.outcome_events
            if event.kind == HoldemEventKind.HAND_COMPLETED.value
        )


def choose_deterministic_action(payload: dict[str, Any]) -> PlayerAction:
    """Choose check, else call, else fold, with all-in only as a last resort."""

    legal_actions = _legal_actions_from_payload(payload)
    for verb in (ActionVerb.CHECK, ActionVerb.CALL, ActionVerb.FOLD, ActionVerb.ALL_IN):
        action = _first_action_for_verb(legal_actions, verb)
        if action is not None:
            return action
    raise HoldemAutonomousError("prompt has no legal autonomous fallback action")


def render_private_response(action: PlayerAction, *, reasoning: str) -> str:
    """Render one private response containing exactly one final action line."""

    return f"{reasoning}\n\n{_action_line(action)}"


def sanitize_or_fallback_response(
    payload: dict[str, Any],
    response: str,
) -> AutonomousAction:
    """Validate a policy response, replacing invalid output with a legal fallback."""

    decision_id = str(payload.get("decision_id") or "")
    if not decision_id:
        raise HoldemAutonomousError("private prompt payload is missing decision_id")
    legal_actions = _legal_actions_from_payload(payload)
    try:
        action = parse_final_action(response)
        if not _is_legal(action, legal_actions):
            raise ValueError("ACTION line is not legal for this prompt")
    except (ValueError, TypeError) as exc:
        fallback = choose_deterministic_action(payload)
        return AutonomousAction(
            decision_id=decision_id,
            response=render_private_response(
                fallback,
                reasoning="Deterministic fallback selected a legal action.",
            ),
            action=fallback,
            fallback_used=True,
            fallback_reason=str(exc),
        )
    return AutonomousAction(
        decision_id=decision_id,
        response=response,
        action=action,
    )


def select_player_action(
    payload: dict[str, Any],
    *,
    mode: PlayerAutonomyMode,
    policy: HoldemPromptPolicy | None = None,
    confirm: ActionConfirmation | None = None,
    assume_yes: bool = False,
    semi_auto_call_threshold: int = 0,
) -> AutonomousAction:
    """Select one lease-local player action, applying mode confirmation rules."""

    if mode not in {"assisted", "semi-auto", "auto"}:
        raise HoldemAutonomousError(f"unsupported player autonomy mode: {mode}")
    if semi_auto_call_threshold < 0:
        raise HoldemAutonomousError("semi-auto call threshold must be non-negative")

    effective_policy = policy if policy is not None else DeterministicHoldemPolicy()
    selected = sanitize_or_fallback_response(payload, effective_policy.response_for_prompt(payload))
    reason = player_action_confirmation_reason(
        selected,
        mode=mode,
        semi_auto_call_threshold=semi_auto_call_threshold,
    )
    if reason is None:
        return selected
    if assume_yes:
        return selected
    if confirm is None:
        raise HoldemAutonomousError(f"action confirmation required: {reason}")
    if not confirm(selected, reason):
        raise HoldemAutonomousError("action confirmation declined")
    return selected


def player_action_confirmation_reason(
    selected: AutonomousAction,
    *,
    mode: PlayerAutonomyMode,
    semi_auto_call_threshold: int = 0,
) -> str | None:
    """Return a sanitized reason when the selected action needs confirmation."""

    if mode == "assisted":
        return "assisted mode requires confirmation"
    if mode == "auto":
        return None
    if selected.fallback_used:
        return "policy output was malformed or illegal"
    action = selected.action
    if action.verb in {ActionVerb.BET, ActionVerb.RAISE, ActionVerb.ALL_IN}:
        return f"{action.verb.value} requires confirmation"
    if (
        action.verb is ActionVerb.CALL
        and action.amount is not None
        and action.amount > semi_auto_call_threshold
    ):
        return "call exceeds semi-auto threshold"
    return None


async def submit_autonomous_action(
    runtime: HoldemDealerRuntime,
    *,
    policy: HoldemPromptPolicy | None = None,
    command_prefix: str = "cmd:holdem:auto",
) -> AutonomousStepResult:
    """Read the current actor prompt, submit a private command, and process it."""

    effective_policy = policy if policy is not None else DeterministicHoldemPolicy()
    state = await _load_state(runtime)
    token = None if state.hand is None else state.hand.speaking_token
    if token is None:
        raise HoldemAutonomousError("no holdem player decision is pending")
    actor = await runtime.store.get_participant_lease(runtime.arena_id, token.lease_id)
    if actor is None:
        raise HoldemAutonomousError(f"current actor lease is missing: {token.lease_id}")
    envelopes = await runtime.player_prompt_envelopes(player=actor)
    envelope = next(
        (
            item
            for item in reversed(envelopes)
            if item.get("decision_id") == token.token_id
        ),
        None,
    )
    if envelope is None:
        raise HoldemAutonomousError(f"no private prompt envelope for {token.token_id}")
    prompt_ref = str(envelope["prompt_ref"])
    payload = await runtime.manager.read_private_payload(
        prompt_ref,
        ArenaPrivatePayloadCaller(lease_id=actor.lease_id, principal=actor.principal),
        reason="holdem autonomous player prompt read",
    )
    if not isinstance(payload, dict):
        raise HoldemAutonomousError("private prompt payload is malformed")
    action = sanitize_or_fallback_response(payload, effective_policy.response_for_prompt(payload))
    command_id = _command_id(command_prefix, action.decision_id)
    receipt = await runtime.manager.submit_private_command(
        ArenaCommand(
            arena_id=runtime.arena_id,
            command_id=command_id,
            lease_id=actor.lease_id,
            sender=actor.principal,
            kind=HoldemCommandKind.PLAYER_ACTION.value,
            body={
                "decision_id": action.decision_id,
                "response": action.response,
            },
            idempotency_key=f"idem:{command_id}",
            received_at=runtime.clock.now(),
        ),
        application_id=APPLICATION_ID,
        policy_context=HoldemDealerRuntime.private_command_policy_context(),
    )
    completions = await runtime.process_pending_inbox(limit=1)
    return AutonomousStepResult(
        actor_lease_id=actor.lease_id,
        decision_id=action.decision_id,
        prompt_ref=prompt_ref,
        action=action.action,
        receipt_idempotency_key=receipt.idempotency_key,
        fallback_used=action.fallback_used,
        fallback_reason=action.fallback_reason,
        completions=completions,
    )


async def run_autonomous_game(
    runtime: HoldemDealerRuntime,
    *,
    policy: HoldemPromptPolicy | None = None,
    max_hands: int | None = None,
    max_actions: int = 500,
    seed_prefix: int | str = "auto",
    reconcile_ledger: bool = True,
) -> AutonomousGameResult:
    """Run a bounded deterministic game through the private prompt/action path."""

    state = await _load_state(runtime)
    target_hands = max_hands if max_hands is not None else state.config.max_hands
    ledger = _initial_ledger(state) if reconcile_ledger else None
    settled_hand_ids: set[str] = set()
    steps: list[AutonomousStepResult] = []
    actions = 0
    while actions < max_actions:
        state = await _load_state(runtime)
        if state.status is TableStatus.COMPLETE:
            break
        if state.hand is None or state.hand.phase is HandPhase.COMPLETE:
            if state.hand_number >= target_hands:
                break
            await runtime.start_seeded_hand(seed=seed_prefix)
            continue
        if state.hand.speaking_token is None:
            raise HoldemAutonomousError("active holdem hand has no pending decision")
        pre_action_state = state
        step = await submit_autonomous_action(runtime, policy=policy)
        steps.append(step)
        actions += 1
        state = await _load_state(runtime)
        if (
            ledger is not None
            and state.completed_summary_json is not None
            and pre_action_state.hand is not None
            and pre_action_state.hand.hand_id not in settled_hand_ids
            and state.completed_summary_json.get("hand_id") == pre_action_state.hand.hand_id
            and _step_completed_hand(step, pre_action_state.hand.hand_id)
        ):
            ledger = ledger.apply_events(
                hand_settlement_events(pre_action_state, state.completed_summary_json)
            )
            settled_hand_ids.add(pre_action_state.hand.hand_id)
    else:
        raise HoldemAutonomousError(f"autonomous holdem run exceeded {max_actions} actions")
    final_state = await _load_state(runtime)
    reconciliation = ledger.reconcile() if ledger is not None else None
    return AutonomousGameResult(
        steps=steps,
        final_state=final_state,
        ledger=ledger,
        reconciliation=reconciliation,
    )


async def _load_state(runtime: HoldemDealerRuntime) -> HoldemTableState:
    row = await runtime.store.get_application_state(runtime.arena_id, APPLICATION_ID)
    if row is None:
        raise HoldemAutonomousError("holdem state is not initialized")
    return from_arena_application_state(row)


def _initial_ledger(state: HoldemTableState) -> ChipLedger:
    ledger = ChipLedger(ledger_id=state.game_id)
    for seat in state.seats:
        ledger = ledger.buy_in(seat.seat_id, state.config.starting_stack)
    return ledger


def _step_completed_hand(step: AutonomousStepResult, hand_id: str) -> bool:
    return any(
        event.kind == HoldemEventKind.HAND_COMPLETED.value
        and isinstance(event.body, dict)
        and event.body.get("hand_id") == hand_id
        for completion in step.completions
        for event in completion.outcome_events
    )


def _legal_actions_from_payload(payload: dict[str, Any]) -> list[LegalAction]:
    raw_actions = payload.get("legal_actions")
    if not isinstance(raw_actions, list) or not raw_actions:
        raise HoldemAutonomousError("private prompt payload has no legal actions")
    return [LegalAction.model_validate(item) for item in raw_actions]


def _first_action_for_verb(
    legal_actions: list[LegalAction],
    verb: ActionVerb,
) -> PlayerAction | None:
    for item in legal_actions:
        if item.verb is not verb:
            continue
        amount = item.amount
        if amount is None and item.min_amount is not None:
            amount = item.min_amount
        return PlayerAction(verb=verb, amount=amount)
    return None


def _is_legal(action: PlayerAction, legal_actions: list[LegalAction]) -> bool:
    for item in legal_actions:
        if item.verb is not action.verb:
            continue
        if item.amount is not None:
            return action.amount == item.amount
        if item.min_amount is not None and item.max_amount is not None:
            return action.amount is not None and item.min_amount <= action.amount <= item.max_amount
        return action.amount is None
    return False


def _action_line(action: PlayerAction) -> str:
    if action.amount is None:
        return f"ACTION: {action.verb.value}"
    return f"ACTION: {action.verb.value} amount={action.amount}"


def _command_id(prefix: str, decision_id: str) -> str:
    safe_decision_id = decision_id.replace(" ", "-")
    return f"{prefix}:{safe_decision_id}"
