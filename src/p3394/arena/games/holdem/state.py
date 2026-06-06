"""Public-safe Hold'em state models."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from p3394.arena.models import ArenaApplicationState

from .cards import Card, format_cards
from .commands import SpeakingToken
from .config import APPLICATION_ID, APPLICATION_VERSION, HoldemConfig


class TableStatus(StrEnum):
    """Hold'em table lifecycle."""

    LOBBY = "lobby"
    ACTIVE = "active"
    COMPLETE = "complete"
    ABORTED = "aborted"


class HandPhase(StrEnum):
    """Single-hand phase."""

    PREFLOP = "preflop"
    FLOP = "flop"
    TURN = "turn"
    RIVER = "river"
    SHOWDOWN = "showdown"
    COMPLETE = "complete"


class SeatStatus(StrEnum):
    """Seat status within a table."""

    ACTIVE = "active"
    FOLDED = "folded"
    ALL_IN = "all_in"
    OUT = "out"


class Seat(BaseModel):
    """One player seat."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seat_id: str = Field(min_length=1)
    label: str = Field(min_length=1)
    lease_id: str = Field(min_length=1)
    stack: int = Field(ge=0)
    status: SeatStatus = SeatStatus.ACTIVE
    committed_total: int = Field(default=0, ge=0)
    street_commitment: int = Field(default=0, ge=0)


class PublicActionRecord(BaseModel):
    """Public-safe action history row."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    token_id: str = Field(min_length=1)
    seat_id: str = Field(min_length=1)
    phase: HandPhase
    action: str = Field(min_length=1)
    amount: int | None = Field(default=None, ge=0)
    public_text: str = Field(min_length=1)
    attempt_ref: dict[str, Any] | None = None


class HandState(BaseModel):
    """Public-safe current hand state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    hand_id: str = Field(min_length=1)
    seed: int | str | None = None
    button_seat_id: str = Field(min_length=1)
    small_blind_seat_id: str = Field(min_length=1)
    big_blind_seat_id: str = Field(min_length=1)
    phase: HandPhase = HandPhase.PREFLOP
    board: list[Card] = Field(default_factory=list)
    pot: int = Field(default=0, ge=0)
    current_bet: int = Field(default=0, ge=0)
    min_raise_to: int = Field(default=0, ge=0)
    current_actor_seat_id: str | None = Field(default=None, min_length=1)
    speaking_token: SpeakingToken | None = None
    action_history: list[PublicActionRecord] = Field(default_factory=list)
    showdown: list[dict[str, Any]] = Field(default_factory=list)


class HoldemTableState(BaseModel):
    """Persisted public-safe table state.

    Hole cards, deck order, private reasoning, and undealt cards must not appear here.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    game_id: str = Field(min_length=1)
    arena_id: str = Field(min_length=1)
    status: TableStatus = TableStatus.LOBBY
    config: HoldemConfig = Field(default_factory=HoldemConfig)
    seats: list[Seat]
    hand: HandState | None = None
    hand_number: int = Field(default=0, ge=0)
    button_index: int = Field(default=0, ge=0)
    dealer_term: int = Field(default=1, ge=0)
    processed_command_ids: dict[str, str] = Field(default_factory=dict)
    completed_summary_json: dict[str, Any] | None = None
    updated_at: datetime | None = None

    @model_validator(mode="after")
    def table_is_consistent(self) -> HoldemTableState:
        seat_ids = [seat.seat_id for seat in self.seats]
        if len(set(seat_ids)) != len(seat_ids):
            raise ValueError("seat ids must be unique")
        lease_ids = [seat.lease_id for seat in self.seats]
        if len(set(lease_ids)) != len(lease_ids):
            raise ValueError("seat leases must be unique")
        if self.button_index >= len(self.seats):
            raise ValueError("button_index must reference a seat")
        return self


def state_summary_json(state: HoldemTableState) -> dict[str, Any]:
    """Return public-safe summary JSON."""

    hand = state.hand
    current_actor_lease_id = None
    if hand is not None and hand.current_actor_seat_id is not None:
        current_actor_lease_id = next(
            (
                seat.lease_id
                for seat in state.seats
                if seat.seat_id == hand.current_actor_seat_id
            ),
            None,
        )
    return {
        "application_id": APPLICATION_ID,
        "game_id": state.game_id,
        "status": state.status.value,
        "hand_number": state.hand_number,
        "phase": None if hand is None else hand.phase.value,
        "board": [] if hand is None else format_cards(hand.board),
        "pot": 0 if hand is None else hand.pot,
        "current_actor_seat_id": None if hand is None else hand.current_actor_seat_id,
        "current_actor_lease_id": current_actor_lease_id,
        "seats": [
            {
                "seat_id": seat.seat_id,
                "label": seat.label,
                "lease_id": seat.lease_id,
                "stack": seat.stack,
                "status": seat.status.value,
                "committed_total": seat.committed_total,
            }
            for seat in state.seats
        ],
        "dealer_term": state.dealer_term,
    }


def to_arena_application_state(
    state: HoldemTableState,
    *,
    state_version: int,
    updated_at: datetime,
) -> ArenaApplicationState:
    """Build the Arena application state row."""

    normalized = state.model_copy(update={"updated_at": updated_at})
    return ArenaApplicationState(
        arena_id=state.arena_id,
        application_id=APPLICATION_ID,
        application_version=APPLICATION_VERSION,
        state_version=state_version,
        state_json=normalized.model_dump(mode="json", exclude_none=True),
        state_summary_json=state_summary_json(normalized),
        updated_at=updated_at,
    )


def from_arena_application_state(row: ArenaApplicationState) -> HoldemTableState:
    """Load a Hold'em state row."""

    if row.application_id != APPLICATION_ID:
        raise ValueError(f"expected application_id={APPLICATION_ID!r}")
    return HoldemTableState.model_validate(row.state_json)
