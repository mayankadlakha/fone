"""Hold'em public and private command kind constants."""

from __future__ import annotations

from enum import StrEnum


class HoldemEventKind(StrEnum):
    """Arena event kinds emitted by the Hold'em dealer runtime."""

    TABLE_INITIALIZED = "holdem.table.initialized"
    HAND_STARTED = "holdem.hand.started"
    PLAYER_PROMPT = "holdem.player.prompt"
    ACTION_ACCEPTED = "holdem.action.accepted"
    ACTION_REJECTED = "holdem.action.rejected"
    HAND_COMPLETED = "holdem.hand.completed"
    DEALER_NOTICE = "holdem.dealer.notice"


class HoldemCommandKind(StrEnum):
    """Private command kinds consumed by the Hold'em dealer runtime."""

    PLAYER_ACTION = "holdem.player_action.v1"
    SHOWDOWN_RESPONSE = "holdem.showdown_response.v1"

