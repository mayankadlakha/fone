"""Typed Hold'em commands and action parsing."""

from __future__ import annotations

import re
from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class ActionVerb(StrEnum):
    """Supported player action verbs."""

    FOLD = "fold"
    CHECK = "check"
    CALL = "call"
    BET = "bet"
    RAISE = "raise"
    ALL_IN = "all_in"


class PlayerAction(BaseModel):
    """Parsed final player action."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    verb: ActionVerb
    amount: int | None = Field(default=None, ge=0)


class LegalAction(BaseModel):
    """One legal action available to the current actor."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    verb: ActionVerb
    amount: int | None = Field(default=None, ge=0)
    min_amount: int | None = Field(default=None, ge=0)
    max_amount: int | None = Field(default=None, ge=0)


class SpeakingToken(BaseModel):
    """Persisted turn ownership token."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    token_id: str = Field(min_length=1)
    seat_id: str = Field(min_length=1)
    lease_id: str = Field(min_length=1)
    phase: str = Field(min_length=1)
    status: str = Field(default="pending", min_length=1)
    legal_actions: list[LegalAction]
    created_at: datetime
    expires_at: datetime | None = None


class PrivateAttemptRef(BaseModel):
    """Sanitized reference to a private command attempt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    private_command_id: str = Field(min_length=1)
    inbox_item_id: str | None = Field(default=None, min_length=1)
    body_digest_hmac: str = Field(min_length=1)


_ACTION_RE = re.compile(
    r"^\s*ACTION:\s*(?P<verb>fold|check|call|bet|raise|all[_ -]in)"
    r"(?:\s+amount=(?P<amount>\d+))?\s*$",
    re.IGNORECASE,
)


def parse_final_action(text: str) -> PlayerAction:
    """Extract and parse the final ``ACTION:`` line from a player response."""

    action_lines = [
        line for line in text.splitlines() if line.strip().upper().startswith("ACTION:")
    ]
    if len(action_lines) != 1:
        raise ValueError("response must contain exactly one ACTION line")
    match = _ACTION_RE.match(action_lines[0])
    if match is None:
        raise ValueError("malformed ACTION line")
    verb = match.group("verb").lower().replace("-", "_").replace(" ", "_")
    amount_text = match.group("amount")
    amount = int(amount_text) if amount_text is not None else None
    return PlayerAction(verb=ActionVerb(verb), amount=amount)
