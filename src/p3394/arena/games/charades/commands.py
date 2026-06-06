"""Typed Charades transition commands."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .events import CharadesCommandKind
from .state import AttemptOutcome, JudgeDecision


class PromptRef(BaseModel):
    """Reference to a private actor prompt payload."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    prompt_ref: str = Field(min_length=1)
    prompt_hash: str = Field(min_length=1)
    category: str | None = Field(default=None, min_length=1)


class PrivateAttemptRef(BaseModel):
    """Sanitized metadata for a private-command inbox attempt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    private_command_id: str = Field(min_length=1)
    inbox_item_id: str | None = Field(default=None, min_length=1)
    body_digest_hmac: str = Field(min_length=1)


class TransitionCommand(BaseModel):
    """Base command envelope for deterministic Charades transitions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    command_id: str = Field(min_length=1)
    kind: CharadesCommandKind
    lease_id: str = Field(min_length=1)
    expected_state_version: int = Field(ge=0)
    received_at: datetime
    deadline_at: datetime | None = None
    observed_sequence: int | None = Field(default=None, ge=0)


class StartGameCommand(TransitionCommand):
    """Start a lobby game."""

    kind: CharadesCommandKind = CharadesCommandKind.GAME_START


class StartTurnCommand(TransitionCommand):
    """Start the next deterministic turn."""

    kind: CharadesCommandKind = CharadesCommandKind.TURN_START
    round_id: str = Field(min_length=1)
    judge_lease_id: str = Field(min_length=1)
    prompt: PromptRef


class ActorActionDecision(StrEnum):
    """Referee/judge outcome for an actor action."""

    ACCEPT = "accept"
    RULE_WARNING = "rule_warning"
    DISQUALIFY = "disqualify"


class ActorActionCommand(TransitionCommand):
    """Commit an adjudicated private actor action."""

    kind: CharadesCommandKind = CharadesCommandKind.ACTOR_ACTION
    round_id: str = Field(min_length=1)
    attempt: PrivateAttemptRef
    decision: ActorActionDecision = ActorActionDecision.ACCEPT
    reason_code: str | None = Field(default=None, min_length=1)


class GuessDecision(StrEnum):
    """Referee/judge outcome for a guess."""

    ACCEPT = "accept"
    REJECT = "reject"
    JUDGE_UNAVAILABLE = "judge_unavailable"


class GuessCommand(TransitionCommand):
    """Commit an adjudicated private guess."""

    kind: CharadesCommandKind = CharadesCommandKind.GUESS_SUBMIT
    round_id: str = Field(min_length=1)
    guess_id: str = Field(min_length=1)
    attempt: PrivateAttemptRef
    decision: GuessDecision
    judge_decision: JudgeDecision | None = None
    reason_code: str | None = Field(default=None, min_length=1)


class TimeoutCommand(TransitionCommand):
    """Apply a deterministic round timeout."""

    kind: CharadesCommandKind = CharadesCommandKind.TURN_TIMEOUT
    round_id: str = Field(min_length=1)
    deadline_id: str = Field(min_length=1)


CharadesTransitionCommand = (
    StartGameCommand | StartTurnCommand | ActorActionCommand | GuessCommand | TimeoutCommand
)


class TransitionContext(BaseModel):
    """Arena facts required to apply a transition deterministically."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    current_state_version: int = Field(ge=0)
    latest_sequence: int = Field(default=0, ge=0)
    now: datetime

    @model_validator(mode="after")
    def now_is_authoritative(self) -> "TransitionContext":
        return self


def attempt_outcome_for_guess(decision: GuessDecision) -> AttemptOutcome:
    """Map guess decisions to sanitized attempt outcomes."""

    if decision is GuessDecision.ACCEPT:
        return AttemptOutcome.ACCEPTED
    if decision is GuessDecision.JUDGE_UNAVAILABLE:
        return AttemptOutcome.JUDGE_UNAVAILABLE
    return AttemptOutcome.REJECTED

