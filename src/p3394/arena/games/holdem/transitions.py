"""Deterministic Hold'em table transitions."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from p3394.arena.models import ArenaApplicationState, ArenaStateCAS

from .cards import Card, format_cards, new_deck
from .commands import ActionVerb, LegalAction, PlayerAction, SpeakingToken
from .config import APPLICATION_ID, HoldemConfig
from .events import HoldemEventKind
from .pots import build_pots
from .rules import evaluate_best
from .state import (
    HandPhase,
    HandState,
    HoldemTableState,
    PublicActionRecord,
    Seat,
    SeatStatus,
    TableStatus,
    state_summary_json,
    to_arena_application_state,
)


@dataclass(frozen=True)
class PrivateHand:
    """Dealer-only hand materials."""

    deck: tuple[Card, ...]
    hole_cards: dict[str, tuple[Card, Card]]
    burn_cards: tuple[Card, ...] = ()
    seed: int | str | None = None


@dataclass(frozen=True)
class TransitionResult:
    """Result of one Hold'em transition."""

    state: HoldemTableState
    arena_state: ArenaApplicationState
    arena_state_cas: ArenaStateCAS
    event_kind: HoldemEventKind
    event_body: dict[str, Any]


class HoldemTransitionError(ValueError):
    """Raised when a Hold'em transition is invalid."""

    def __init__(self, code: str, message: str, *, audit: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.audit = audit or {}


def initialize_table(
    *,
    game_id: str,
    arena_id: str,
    seats: list[tuple[str, str, str]],
    config: HoldemConfig | None,
    now: datetime,
) -> HoldemTableState:
    """Create a public-safe lobby table."""

    resolved_config = config or HoldemConfig()
    if not 2 <= len(seats) <= resolved_config.max_seats:
        raise HoldemTransitionError("invalid_seats", "Hold'em requires 2 to max_seats players")
    return HoldemTableState(
        game_id=game_id,
        arena_id=arena_id,
        status=TableStatus.LOBBY,
        config=resolved_config,
        seats=[
            Seat(
                seat_id=seat_id,
                label=label,
                lease_id=lease_id,
                stack=resolved_config.starting_stack,
            )
            for seat_id, label, lease_id in seats
        ],
        updated_at=now,
    )


def start_hand(
    state: HoldemTableState,
    *,
    seed: int | str | None,
    now: datetime,
    current_state_version: int,
) -> tuple[TransitionResult, PrivateHand]:
    """Start a new seeded hand, post blinds, and create the first speaking token."""

    if state.status not in {TableStatus.LOBBY, TableStatus.ACTIVE}:
        raise HoldemTransitionError("invalid_phase", "table cannot start another hand")
    active_seats = [seat for seat in state.seats if seat.stack > 0]
    if len(active_seats) < 2:
        raise HoldemTransitionError("not_enough_players", "at least two funded seats are required")
    deck = list(new_deck(seed=seed))
    hole_cards: dict[str, tuple[Card, Card]] = {}
    for seat in state.seats:
        if seat.stack > 0:
            hole_cards[seat.seat_id] = (deck.pop(), deck.pop())
    button_index = state.button_index % len(state.seats)
    button = state.seats[button_index]
    if len(active_seats) == 2:
        small_blind = button
        big_blind = _next_funded_seat(state.seats, button_index)
        first_actor = small_blind
    else:
        small_blind = _next_funded_seat(state.seats, button_index)
        big_blind = _next_funded_seat(state.seats, _seat_index(state.seats, small_blind.seat_id))
        first_actor = _next_funded_seat(state.seats, _seat_index(state.seats, big_blind.seat_id))
    seats = [_reset_for_hand(seat) for seat in state.seats]
    seats = _post_forced_bet(seats, small_blind.seat_id, state.config.small_blind)
    seats = _post_forced_bet(seats, big_blind.seat_id, state.config.big_blind)
    if state.config.ante:
        for seat in seats:
            if seat.stack > 0:
                seats = _post_forced_bet(seats, seat.seat_id, state.config.ante)
    hand = HandState(
        hand_id=f"hand-{state.hand_number + 1}",
        button_seat_id=button.seat_id,
        small_blind_seat_id=small_blind.seat_id,
        big_blind_seat_id=big_blind.seat_id,
        phase=HandPhase.PREFLOP,
        pot=sum(seat.committed_total for seat in seats),
        current_bet=max(seat.street_commitment for seat in seats),
        min_raise_to=state.config.big_blind * 2,
        current_actor_seat_id=first_actor.seat_id,
    )
    hand = hand.model_copy(
        update={"speaking_token": _speaking_token(state, hand, first_actor, now)}
    )
    next_state = state.model_copy(
        update={
            "status": TableStatus.ACTIVE,
            "seats": seats,
            "hand": hand,
            "hand_number": state.hand_number + 1,
            "updated_at": now,
        }
    )
    event_body = {
        "application_id": APPLICATION_ID,
        "hand_id": hand.hand_id,
        "button_seat_id": button.seat_id,
        "small_blind_seat_id": small_blind.seat_id,
        "big_blind_seat_id": big_blind.seat_id,
        "current_actor_seat_id": first_actor.seat_id,
        "pot": hand.pot,
    }
    return (
        _result(
            next_state,
            current_state_version,
            now,
            event_kind=HoldemEventKind.HAND_STARTED,
            event_body=event_body,
        ),
        PrivateHand(deck=tuple(deck), hole_cards=hole_cards, seed=seed),
    )


def apply_player_action(
    state: HoldemTableState,
    *,
    action: PlayerAction,
    lease_id: str,
    token_id: str,
    now: datetime,
    current_state_version: int,
    attempt_ref: dict[str, Any] | None = None,
) -> TransitionResult:
    """Validate and apply a player betting action."""

    del attempt_ref
    hand = _require_hand(state)
    token = hand.speaking_token
    if token is None or token.status != "pending" or token.token_id != token_id:
        raise HoldemTransitionError("stale_speaking_token", "speaking token is not pending")
    if token.lease_id != lease_id:
        raise HoldemTransitionError("not_your_turn", "only the token holder may act")
    seat = _seat_by_id(state.seats, token.seat_id)
    legal = legal_actions(state, token.seat_id)
    _validate_action(action, legal)
    seats = state.seats
    public_text = ""
    amount = action.amount
    if action.verb is ActionVerb.FOLD:
        seats = _replace_seat(seats, seat.model_copy(update={"status": SeatStatus.FOLDED}))
        public_text = f"{seat.label} folds"
    elif action.verb is ActionVerb.CHECK:
        public_text = f"{seat.label} checks"
    elif action.verb is ActionVerb.CALL:
        call_amount = min(hand.current_bet - seat.street_commitment, seat.stack)
        seats = _commit(seats, seat.seat_id, call_amount)
        amount = call_amount
        public_text = f"{seat.label} calls {call_amount}"
    elif action.verb in {ActionVerb.BET, ActionVerb.RAISE}:
        assert action.amount is not None
        seats = _commit(seats, seat.seat_id, action.amount - seat.street_commitment)
        public_text = f"{seat.label} {action.verb.value}s to {action.amount}"
    elif action.verb is ActionVerb.ALL_IN:
        amount = seat.stack
        seats = _commit(seats, seat.seat_id, seat.stack)
        public_text = f"{seat.label} is all-in for {amount}"
    updated_seat = _seat_by_id(seats, seat.seat_id)
    if updated_seat.stack == 0 and updated_seat.status is SeatStatus.ACTIVE:
        seats = _replace_seat(seats, updated_seat.model_copy(update={"status": SeatStatus.ALL_IN}))
        updated_seat = _seat_by_id(seats, seat.seat_id)
    next_current_bet = max(hand.current_bet, updated_seat.street_commitment)
    next_min_raise_to = hand.min_raise_to
    if updated_seat.street_commitment > hand.current_bet:
        raise_size = updated_seat.street_commitment - hand.current_bet
        next_min_raise_to = updated_seat.street_commitment + max(raise_size, state.config.big_blind)
    record = PublicActionRecord(
        token_id=token.token_id,
        seat_id=seat.seat_id,
        phase=hand.phase,
        action=action.verb.value,
        amount=amount,
        public_text=public_text,
    )
    interim_hand = hand.model_copy(
        update={
            "pot": sum(item.committed_total for item in seats),
            "current_bet": next_current_bet,
            "min_raise_to": next_min_raise_to,
            "action_history": [*hand.action_history, record],
            "speaking_token": token.model_copy(update={"status": "accepted"}),
        }
    )
    next_state = state.model_copy(update={"seats": seats, "hand": interim_hand, "updated_at": now})
    next_state = _advance_after_action(next_state, now=now)
    return _result(
        next_state,
        current_state_version,
        now,
        event_kind=HoldemEventKind.ACTION_ACCEPTED,
        event_body={
            "application_id": APPLICATION_ID,
            "hand_id": hand.hand_id,
            "token_id": token.token_id,
            "seat_id": seat.seat_id,
            "action": action.verb.value,
            "amount": amount,
            "public_text": public_text,
            "summary": state_summary_json(next_state),
        },
    )


def legal_actions(state: HoldemTableState, seat_id: str) -> list[LegalAction]:
    """Return legal actions for a seat in the current betting state."""

    hand = _require_hand(state)
    seat = _seat_by_id(state.seats, seat_id)
    to_call = max(0, hand.current_bet - seat.street_commitment)
    if seat.stack <= 0 or seat.status is not SeatStatus.ACTIVE:
        return []
    if to_call:
        actions = [
            LegalAction(verb=ActionVerb.FOLD),
            LegalAction(verb=ActionVerb.CALL, amount=min(to_call, seat.stack)),
        ]
        max_total = seat.street_commitment + seat.stack
        if max_total > hand.current_bet and max_total >= hand.min_raise_to:
            actions.append(
                LegalAction(
                    verb=ActionVerb.RAISE,
                    min_amount=hand.min_raise_to,
                    max_amount=max_total,
                )
            )
        actions.append(LegalAction(verb=ActionVerb.ALL_IN, amount=seat.stack))
        return actions
    actions = [LegalAction(verb=ActionVerb.CHECK)]
    if seat.stack >= state.config.big_blind:
        actions.append(
            LegalAction(
                verb=ActionVerb.BET,
                min_amount=state.config.big_blind,
                max_amount=seat.street_commitment + seat.stack,
            )
        )
    actions.append(LegalAction(verb=ActionVerb.ALL_IN, amount=seat.stack))
    return actions


def reveal_board(
    state: HoldemTableState,
    private: PrivateHand,
    *,
    now: datetime,
) -> tuple[HoldemTableState, PrivateHand]:
    """Reveal the next board street from dealer-only deck material."""

    hand = _require_hand(state)
    deck = list(private.deck)
    burns = list(private.burn_cards)
    board = list(hand.board)
    if hand.phase is HandPhase.FLOP:
        burns.append(deck.pop())
        board.extend([deck.pop(), deck.pop(), deck.pop()])
    elif hand.phase in {HandPhase.TURN, HandPhase.RIVER}:
        burns.append(deck.pop())
        board.append(deck.pop())
    else:
        raise HoldemTransitionError("invalid_phase", "no board cards can be revealed now")
    return (
        state.model_copy(
            update={"hand": hand.model_copy(update={"board": board}), "updated_at": now}
        ),
        PrivateHand(
            deck=tuple(deck),
            hole_cards=private.hole_cards,
            burn_cards=tuple(burns),
            seed=private.seed,
        ),
    )


def advance_without_action(
    state: HoldemTableState,
    *,
    now: datetime,
) -> HoldemTableState:
    """Advance an actionless street after all remaining players are all-in."""

    hand = _require_hand(state)
    if hand.speaking_token is not None:
        return state
    if hand.phase is HandPhase.RIVER:
        return state.model_copy(
            update={
                "hand": hand.model_copy(
                    update={
                        "phase": HandPhase.SHOWDOWN,
                        "current_actor_seat_id": None,
                        "speaking_token": None,
                    }
                ),
                "updated_at": now,
            }
        )
    if hand.phase not in {HandPhase.FLOP, HandPhase.TURN}:
        return state
    next_phase = {HandPhase.FLOP: HandPhase.TURN, HandPhase.TURN: HandPhase.RIVER}[hand.phase]
    return state.model_copy(
        update={
            "hand": hand.model_copy(
                update={
                    "phase": next_phase,
                    "current_bet": 0,
                    "current_actor_seat_id": None,
                    "speaking_token": None,
                }
            ),
            "updated_at": now,
        }
    )


def settle_showdown(
    state: HoldemTableState,
    private: PrivateHand,
    *,
    now: datetime,
    current_state_version: int,
) -> TransitionResult:
    """Settle a hand by reveal-all showdown or single remaining player."""

    hand = _require_hand(state)
    seats_for_pots, uncalled_bets = _return_uncalled_bets(state.seats)
    folded = {seat.seat_id for seat in seats_for_pots if seat.status is SeatStatus.FOLDED}
    pots = build_pots(
        {seat.seat_id: seat.committed_total for seat in seats_for_pots},
        folded_seat_ids=folded,
    )
    awards = {seat.seat_id: 0 for seat in seats_for_pots}
    showdown: list[dict[str, Any]] = []
    for pot in pots:
        if len(pot.eligible_seat_ids) == 1:
            winners = [pot.eligible_seat_ids[0]]
        else:
            ranked = [
                (seat_id, evaluate_best([*private.hole_cards[seat_id], *hand.board]))
                for seat_id in pot.eligible_seat_ids
            ]
            best = max(item[1].rank for item in ranked)
            winners = [seat_id for seat_id, evaluated in ranked if evaluated.rank == best]
            for seat_id, evaluated in ranked:
                if not any(row.get("seat_id") == seat_id for row in showdown):
                    showdown.append(
                        {
                            "seat_id": seat_id,
                            "hole_cards": format_cards(private.hole_cards[seat_id]),
                            "rank": evaluated.rank.name,
                            "best_five": format_cards(evaluated.cards),
                        }
                    )
        share, odd = divmod(pot.amount, len(winners))
        ordered_winners = _odd_chip_order(state, winners)
        for index, winner in enumerate(ordered_winners):
            awards[winner] += share + (1 if index < odd else 0)
    seats = []
    for seat in seats_for_pots:
        awarded = awards.get(seat.seat_id, 0)
        seats.append(
            seat.model_copy(
                update={
                    "stack": seat.stack + awarded,
                    "committed_total": 0,
                    "street_commitment": 0,
                    "status": SeatStatus.ACTIVE if seat.stack + awarded > 0 else SeatStatus.OUT,
                }
            )
        )
    next_hand = hand.model_copy(
        update={
            "phase": HandPhase.COMPLETE,
            "pot": 0,
            "current_actor_seat_id": None,
            "speaking_token": None,
            "showdown": showdown,
        }
    )
    next_button_index = (_seat_index(state.seats, hand.button_seat_id) + 1) % len(state.seats)
    next_status = (
        TableStatus.COMPLETE
        if state.hand_number >= state.config.max_hands
        else TableStatus.ACTIVE
    )
    next_state = state.model_copy(
        update={
            "status": next_status,
            "seats": seats,
            "hand": next_hand,
            "button_index": next_button_index,
            "updated_at": now,
            "completed_summary_json": None,
        }
    )
    body = {
        "application_id": APPLICATION_ID,
        "hand_id": hand.hand_id,
        "awards": {seat_id: amount for seat_id, amount in awards.items() if amount},
        "uncalled_bets": uncalled_bets,
        "showdown": showdown,
        "final_stacks": {seat.seat_id: seat.stack for seat in seats},
    }
    next_state = next_state.model_copy(update={"completed_summary_json": body})
    return _result(
        next_state,
        current_state_version,
        now,
        event_kind=HoldemEventKind.HAND_COMPLETED,
        event_body=body,
    )


def _advance_after_action(state: HoldemTableState, *, now: datetime) -> HoldemTableState:
    hand = _require_hand(state)
    contenders = [seat for seat in state.seats if seat.status is not SeatStatus.FOLDED]
    if len(contenders) == 1:
        return state.model_copy(
            update={"hand": hand.model_copy(update={"phase": HandPhase.SHOWDOWN})}
        )
    if _betting_round_complete(state):
        if hand.phase is HandPhase.RIVER:
            return state.model_copy(
                update={
                    "hand": hand.model_copy(
                        update={
                            "phase": HandPhase.SHOWDOWN,
                            "current_actor_seat_id": None,
                            "speaking_token": None,
                        }
                    )
                }
            )
        next_phase = {
            HandPhase.PREFLOP: HandPhase.FLOP,
            HandPhase.FLOP: HandPhase.TURN,
            HandPhase.TURN: HandPhase.RIVER,
        }[hand.phase]
        seats = [
            seat.model_copy(update={"street_commitment": 0})
            for seat in state.seats
        ]
        next_actor = _first_postflop_actor(state.model_copy(update={"seats": seats}))
        next_hand = hand.model_copy(
            update={
                "phase": next_phase,
                "current_bet": 0,
                "min_raise_to": state.config.big_blind,
                "current_actor_seat_id": next_actor.seat_id if next_actor else None,
                "speaking_token": _speaking_token(
                    state.model_copy(update={"seats": seats}),
                    hand.model_copy(update={"phase": next_phase, "current_bet": 0}),
                    next_actor,
                    now,
                )
                if next_actor
                else None,
            }
        )
        return state.model_copy(update={"seats": seats, "hand": next_hand})
    next_actor = _next_actor_after(state, hand.current_actor_seat_id)
    next_hand = hand.model_copy(
        update={
            "current_actor_seat_id": next_actor.seat_id,
            "speaking_token": _speaking_token(state, hand, next_actor, now),
        }
    )
    return state.model_copy(update={"hand": next_hand})


def _betting_round_complete(state: HoldemTableState) -> bool:
    hand = _require_hand(state)
    actionable = [
        seat for seat in state.seats if seat.status is SeatStatus.ACTIVE and seat.stack > 0
    ]
    if not actionable:
        return True
    acted = {
        record.seat_id for record in hand.action_history if record.phase is hand.phase
    }
    return all(
        seat.street_commitment == hand.current_bet and seat.seat_id in acted
        for seat in actionable
    )


def _validate_action(action: PlayerAction, legal: list[LegalAction]) -> None:
    for item in legal:
        if item.verb is action.verb:
            if item.amount is not None and action.amount == item.amount:
                return
            if (
                item.min_amount is not None
                and item.max_amount is not None
                and action.amount is not None
                and item.min_amount <= action.amount <= item.max_amount
            ):
                return
            if item.amount is None and item.min_amount is None and action.amount is None:
                return
    raise HoldemTransitionError("illegal_action", "action is not legal for current token")


def _speaking_token(
    state: HoldemTableState,
    hand: HandState,
    seat: Seat | None,
    now: datetime,
) -> SpeakingToken | None:
    if seat is None:
        return None
    token_id = f"{hand.hand_id}:{seat.seat_id}:{hand.phase.value}:{len(hand.action_history) + 1}"
    return SpeakingToken(
        token_id=token_id,
        seat_id=seat.seat_id,
        lease_id=seat.lease_id,
        phase=hand.phase.value,
        legal_actions=legal_actions(state.model_copy(update={"hand": hand}), seat.seat_id),
        created_at=now,
        expires_at=now + timedelta(seconds=state.config.action_timeout_seconds),
    )


def _result(
    state: HoldemTableState,
    current_state_version: int,
    now: datetime,
    *,
    event_kind: HoldemEventKind,
    event_body: dict[str, Any],
) -> TransitionResult:
    arena_state = to_arena_application_state(
        state,
        state_version=current_state_version + 1,
        updated_at=now,
    )
    return TransitionResult(
        state=state,
        arena_state=arena_state,
        arena_state_cas=ArenaStateCAS(
            state=arena_state,
            expected_version=current_state_version,
        ),
        event_kind=event_kind,
        event_body=event_body,
    )


def _require_hand(state: HoldemTableState) -> HandState:
    if state.hand is None:
        raise HoldemTransitionError("hand_not_started", "no active hand")
    return state.hand


def _seat_by_id(seats: list[Seat], seat_id: str) -> Seat:
    for seat in seats:
        if seat.seat_id == seat_id:
            return seat
    raise HoldemTransitionError("unknown_seat", "seat does not exist")


def _seat_index(seats: list[Seat], seat_id: str) -> int:
    return [seat.seat_id for seat in seats].index(seat_id)


def _replace_seat(seats: list[Seat], replacement: Seat) -> list[Seat]:
    return [replacement if seat.seat_id == replacement.seat_id else seat for seat in seats]


def _next_funded_seat(seats: list[Seat], after_index: int) -> Seat:
    for offset in range(1, len(seats) + 1):
        candidate = seats[(after_index + offset) % len(seats)]
        if candidate.stack > 0:
            return candidate
    raise HoldemTransitionError("not_enough_players", "no funded next seat")


def _reset_for_hand(seat: Seat) -> Seat:
    return seat.model_copy(
        update={
            "status": SeatStatus.ACTIVE if seat.stack > 0 else SeatStatus.OUT,
            "committed_total": 0,
            "street_commitment": 0,
        }
    )


def _post_forced_bet(seats: list[Seat], seat_id: str, amount: int) -> list[Seat]:
    return _commit(seats, seat_id, min(amount, _seat_by_id(seats, seat_id).stack))


def _commit(seats: list[Seat], seat_id: str, amount: int) -> list[Seat]:
    seat = _seat_by_id(seats, seat_id)
    if amount < 0 or amount > seat.stack:
        raise HoldemTransitionError("invalid_amount", "commit amount exceeds stack")
    return _replace_seat(
        seats,
        seat.model_copy(
            update={
                "stack": seat.stack - amount,
                "committed_total": seat.committed_total + amount,
                "street_commitment": seat.street_commitment + amount,
            }
        ),
    )


def _return_uncalled_bets(seats: list[Seat]) -> tuple[list[Seat], dict[str, int]]:
    committed = {seat.seat_id: seat.committed_total for seat in seats if seat.committed_total > 0}
    if not committed:
        return seats, {}
    highest = max(committed.values())
    highest_seat_ids = [
        seat_id for seat_id, amount in committed.items() if amount == highest
    ]
    if len(highest_seat_ids) != 1:
        return seats, {}
    seat_id = highest_seat_ids[0]
    seat = _seat_by_id(seats, seat_id)
    if seat.status is SeatStatus.FOLDED:
        return seats, {}
    second_highest = max(
        (amount for amount in committed.values() if amount < highest),
        default=0,
    )
    returned = highest - second_highest
    if returned <= 0:
        return seats, {}
    updated = seat.model_copy(
        update={
            "stack": seat.stack + returned,
            "committed_total": seat.committed_total - returned,
            "street_commitment": max(0, seat.street_commitment - returned),
        }
    )
    return _replace_seat(seats, updated), {seat_id: returned}


def _next_actor_after(state: HoldemTableState, seat_id: str | None) -> Seat:
    if seat_id is None:
        actor = _first_postflop_actor(state)
        if actor is None:
            raise HoldemTransitionError("no_actor", "no actor is available")
        return actor
    start = _seat_index(state.seats, seat_id)
    for offset in range(1, len(state.seats) + 1):
        candidate = state.seats[(start + offset) % len(state.seats)]
        if candidate.status is SeatStatus.ACTIVE and candidate.stack > 0:
            return candidate
    raise HoldemTransitionError("no_actor", "no actor is available")


def _first_postflop_actor(state: HoldemTableState) -> Seat | None:
    hand = _require_hand(state)
    start = _seat_index(state.seats, hand.button_seat_id)
    for offset in range(1, len(state.seats) + 1):
        candidate = state.seats[(start + offset) % len(state.seats)]
        if candidate.status is SeatStatus.ACTIVE and candidate.stack > 0:
            return candidate
    return None


def _odd_chip_order(state: HoldemTableState, winners: list[str]) -> list[str]:
    hand = _require_hand(state)
    start = _seat_index(state.seats, hand.button_seat_id)
    ordered = []
    for offset in range(1, len(state.seats) + 1):
        seat_id = state.seats[(start + offset) % len(state.seats)].seat_id
        if seat_id in winners:
            ordered.append(seat_id)
    return ordered
