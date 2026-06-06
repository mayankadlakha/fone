"""Configuration defaults for the Hold'em Arena application."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator

APPLICATION_ID = "holdem"
APPLICATION_VERSION = "0.1"


class ShowdownPolicy(StrEnum):
    """Supported showdown disclosure policies."""

    REVEAL_ALL = "reveal_all"
    ORDERED_REVEAL = "ordered_reveal"


class DefaultActionPolicy(StrEnum):
    """Deterministic fallback policy for missing or invalid actions."""

    CHECK_OR_FOLD = "check_or_fold"


class OddChipPolicy(StrEnum):
    """How odd chips are assigned when a pot does not split evenly."""

    CLOCKWISE_FROM_BUTTON = "clockwise_from_button"


class HoldemConfig(BaseModel):
    """Validated table rules for no-limit Texas Hold'em."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    small_blind: int = Field(default=5, ge=1)
    big_blind: int = Field(default=10, ge=1)
    ante: int = Field(default=0, ge=0)
    starting_stack: int = Field(default=1000, ge=1)
    max_seats: int = Field(default=10, ge=2, le=10)
    max_hands: int = Field(default=1, ge=1)
    action_timeout_seconds: int = Field(default=120, ge=1)
    showdown_policy: ShowdownPolicy = ShowdownPolicy.REVEAL_ALL
    default_action_policy: DefaultActionPolicy = DefaultActionPolicy.CHECK_OR_FOLD
    odd_chip_policy: OddChipPolicy = OddChipPolicy.CLOCKWISE_FROM_BUTTON

    @model_validator(mode="after")
    def blinds_are_ordered(self) -> HoldemConfig:
        if self.big_blind < self.small_blind:
            raise ValueError("big_blind must be greater than or equal to small_blind")
        return self

