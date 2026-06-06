"""Card and deterministic deck primitives for Hold'em."""

from __future__ import annotations

import random
from collections.abc import Iterable
from functools import total_ordering

from pydantic import BaseModel, ConfigDict, Field, field_validator

RANKS = "23456789TJQKA"
SUITS = "cdhs"
RANK_VALUE = {rank: index + 2 for index, rank in enumerate(RANKS)}
VALUE_RANK = {value: rank for rank, value in RANK_VALUE.items()}


@total_ordering
class Card(BaseModel):
    """One standard playing card."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rank: str = Field(min_length=1, max_length=1)
    suit: str = Field(min_length=1, max_length=1)

    @field_validator("rank")
    @classmethod
    def rank_is_valid(cls, value: str) -> str:
        normalized = value.upper()
        if normalized not in RANKS:
            raise ValueError("invalid card rank")
        return normalized

    @field_validator("suit")
    @classmethod
    def suit_is_valid(cls, value: str) -> str:
        normalized = value.lower()
        if normalized not in SUITS:
            raise ValueError("invalid card suit")
        return normalized

    @property
    def value(self) -> int:
        """Return numeric rank value, ace high."""

        return RANK_VALUE[self.rank]

    def __str__(self) -> str:
        return f"{self.rank}{self.suit}"

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Card):
            return NotImplemented
        return (self.value, self.suit) < (other.value, other.suit)


def parse_card(value: str) -> Card:
    """Parse compact card notation such as ``Ah`` or ``TC``."""

    text = value.strip()
    if len(text) != 2:
        raise ValueError(f"invalid card notation: {value!r}")
    return Card(rank=text[0], suit=text[1])


def parse_cards(values: Iterable[str] | str) -> list[Card]:
    """Parse cards from an iterable or whitespace-separated string."""

    if isinstance(values, str):
        values = values.split()
    return [parse_card(value) for value in values]


def format_cards(cards: Iterable[Card]) -> list[str]:
    """Return compact card strings."""

    return [str(card) for card in cards]


def new_deck(*, seed: int | str | None = None) -> list[Card]:
    """Return a deterministically shuffled standard deck."""

    deck = [Card(rank=rank, suit=suit) for suit in SUITS for rank in RANKS]
    rng = random.Random(seed)
    rng.shuffle(deck)
    return deck

