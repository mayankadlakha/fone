"""Charades command and event vocabulary."""

from __future__ import annotations

from enum import StrEnum


class CharadesCommandKind(StrEnum):
    """Game-level command kinds used by Charades."""

    LOBBY_CONFIGURE = "charades.lobby.configure"
    LOBBY_ASSIGN_TEAM = "charades.lobby.assign_team"
    GAME_START = "charades.game.start"
    TURN_START = "charades.turn.start"
    ACTOR_ACTION = "charades.actor.action"
    GUESS_SUBMIT = "charades.guess.submit"
    JUDGE_DECISION = "charades.judge.decision"
    TURN_TIMEOUT = "charades.turn.timeout"
    GAME_PAUSE = "charades.game.pause"
    GAME_RESUME = "charades.game.resume"
    GAME_ABORT = "charades.game.abort"


class CharadesEventKind(StrEnum):
    """Public/private Charades outcome event kinds."""

    LOBBY_UPDATED = "charades.lobby.updated"
    TURN_STARTED = "charades.turn.started"
    ACTOR_PERFORMED = "charades.actor.performed"
    GUESS_ACCEPTED = "charades.guess.accepted"
    GUESS_REJECTED = "charades.guess.rejected"
    RULE_WARNING = "charades.rule.warning"
    TURN_SCORED = "charades.turn.scored"
    TURN_EXPIRED = "charades.turn.expired"
    GAME_COMPLETED = "charades.game.completed"
    ACTOR_PROMPT = "charades.actor.prompt"
    ACTOR_CLARIFICATION = "charades.actor.clarification"
    REFEREE_NOTICE = "charades.referee.notice"

