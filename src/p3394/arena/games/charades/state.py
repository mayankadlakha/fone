"""Typed Charades state and ArenaApplicationState helpers."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from p3394.arena.models import ArenaApplicationState

from .config import APPLICATION_ID, APPLICATION_VERSION, CharadesConfig


class GameStatus(StrEnum):
    """Charades game lifecycle."""

    LOBBY = "lobby"
    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETE = "complete"
    ABORTED = "aborted"


class RoundStatus(StrEnum):
    """Charades round lifecycle."""

    PREPARING = "preparing"
    ACTING = "acting"
    GUESSED = "guessed"
    EXPIRED = "expired"
    DISQUALIFIED = "disqualified"


class AttemptOutcome(StrEnum):
    """Sanitized private-command attempt outcomes."""

    ACCEPTED = "accepted"
    REJECTED = "rejected"
    RULE_WARNING = "rule_warning"
    DISQUALIFIED = "disqualified"
    JUDGE_UNAVAILABLE = "judge_unavailable"
    EXPIRED = "expired"


class Team(BaseModel):
    """One Charades team."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    team_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    member_lease_ids: list[str] = Field(default_factory=list)
    next_actor_index: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def members_are_unique(self) -> "Team":
        if len(set(self.member_lease_ids)) != len(self.member_lease_ids):
            raise ValueError("team members must be unique")
        return self


class Participant(BaseModel):
    """One Charades participant."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    lease_id: str = Field(min_length=1)
    team_id: str | None = Field(default=None, min_length=1)


class SanitizedAttemptRef(BaseModel):
    """Payload-safe reference to a raw private-command attempt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    private_command_id: str = Field(min_length=1)
    inbox_item_id: str | None = Field(default=None, min_length=1)
    body_digest_hmac: str = Field(min_length=1)
    submitted_by_lease_id: str = Field(min_length=1)
    outcome: AttemptOutcome
    reason_code: str | None = Field(default=None, min_length=1)


class Guess(BaseModel):
    """A sanitized adjudicated guess record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    guess_id: str = Field(min_length=1)
    lease_id: str = Field(min_length=1)
    team_id: str = Field(min_length=1)
    attempt: SanitizedAttemptRef
    accepted: bool = False
    submitted_at: datetime


class JudgeDecision(BaseModel):
    """Minimum judge decision retained for audit and gameplay."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    decision_id: str = Field(min_length=1)
    lease_id: str | None = Field(default=None, min_length=1)
    decision: str = Field(min_length=1)
    confidence: float = Field(ge=0.0, le=1.0)
    reason_code: str = Field(min_length=1)
    matched_phrase: bool = False
    rule_violations: list[str] = Field(default_factory=list)


class Round(BaseModel):
    """One Charades turn/round."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    round_id: str = Field(min_length=1)
    team_id: str = Field(min_length=1)
    actor_lease_id: str = Field(min_length=1)
    judge_lease_id: str = Field(min_length=1)
    prompt_ref: str = Field(min_length=1)
    prompt_hash: str = Field(min_length=1)
    status: RoundStatus = RoundStatus.PREPARING
    started_at: datetime | None = None
    ends_at: datetime | None = None
    guesses: list[Guess] = Field(default_factory=list)
    actor_attempts: list[SanitizedAttemptRef] = Field(default_factory=list)
    judge_decisions: list[JudgeDecision] = Field(default_factory=list)
    rule_warning_count: int = Field(default=0, ge=0)
    scored_at: datetime | None = None


class CharadesGameState(BaseModel):
    """Persisted Charades game state.

    Raw prompts, raw actor actions, and raw guesses must not appear here.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    game_id: str = Field(min_length=1)
    arena_id: str = Field(min_length=1)
    status: GameStatus = GameStatus.LOBBY
    teams: list[Team]
    participants: list[Participant] = Field(default_factory=list)
    rounds: list[Round] = Field(default_factory=list)
    current_round_id: str | None = Field(default=None, min_length=1)
    scores: dict[str, int] = Field(default_factory=dict)
    config: CharadesConfig = Field(default_factory=CharadesConfig)
    event_cursor: int = Field(default=0, ge=0)
    referee_term: int = Field(default=0, ge=0)
    processed_command_ids: dict[str, str] = Field(default_factory=dict)
    completed_summary_json: dict[str, Any] | None = None
    updated_at: datetime | None = None

    @model_validator(mode="after")
    def state_is_consistent(self) -> "CharadesGameState":
        team_ids = [team.team_id for team in self.teams]
        if len(set(team_ids)) != len(team_ids):
            raise ValueError("team ids must be unique")
        unknown_score_teams = set(self.scores) - set(team_ids)
        if unknown_score_teams:
            raise ValueError("scores reference unknown teams")
        if self.current_round_id is not None and self.current_round_id not in {
            round_.round_id for round_ in self.rounds
        }:
            raise ValueError("current_round_id must reference a known round")
        return self

    def current_round(self) -> Round | None:
        """Return the current round, if any."""

        if self.current_round_id is None:
            return None
        for round_ in self.rounds:
            if round_.round_id == self.current_round_id:
                return round_
        return None


def state_summary_json(state: CharadesGameState) -> dict[str, Any]:
    """Generate the Arena policy summary from Charades state."""

    teams = {
        team.team_id: {"members": list(team.member_lease_ids)}
        for team in sorted(state.teams, key=lambda item: item.team_id)
    }
    summary: dict[str, Any] = {
        "teams": teams,
        "scores": dict(sorted(state.scores.items())),
        "status": state.status.value,
        "referee_term": state.referee_term,
    }
    current_round = state.current_round()
    if current_round is not None:
        summary["current_actor_lease_id"] = current_round.actor_lease_id
        summary["current_judge_lease_id"] = current_round.judge_lease_id
        summary["current_turn"] = {
            "team_id": current_round.team_id,
            "actor_lease_id": current_round.actor_lease_id,
            "judge_lease_id": current_round.judge_lease_id,
            "round_id": current_round.round_id,
            "status": current_round.status.value,
            "ends_at": None
            if current_round.ends_at is None
            else current_round.ends_at.isoformat(),
        }
    return summary


def to_arena_application_state(
    state: CharadesGameState,
    *,
    state_version: int,
    updated_at: datetime,
) -> ArenaApplicationState:
    """Build the scoped ArenaApplicationState row for Charades."""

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


def final_summary_json(state: CharadesGameState) -> dict[str, Any]:
    """Generate the public-safe final summary for a completed game."""

    completed_rounds = []
    judge_outcomes = []
    for round_ in state.rounds:
        completed_rounds.append(
            {
                "round_id": round_.round_id,
                "team_id": round_.team_id,
                "actor_lease_id": round_.actor_lease_id,
                "judge_lease_id": round_.judge_lease_id,
                "prompt_hash": round_.prompt_hash,
                "status": round_.status.value,
                "accepted_guess_ids": [
                    guess.guess_id for guess in round_.guesses if guess.accepted
                ],
            }
        )
        judge_outcomes.extend(
            {
                "round_id": round_.round_id,
                "decision_id": decision.decision_id,
                "decision": decision.decision,
                "confidence": decision.confidence,
                "reason_code": decision.reason_code,
                "matched_phrase": decision.matched_phrase,
                "rule_violations": list(decision.rule_violations),
            }
            for decision in round_.judge_decisions
        )
    max_score = max(state.scores.values(), default=0)
    winners = sorted(team_id for team_id, score in state.scores.items() if score == max_score)
    return {
        "application_id": APPLICATION_ID,
        "game_id": state.game_id,
        "status": state.status.value,
        "teams": {
            team.team_id: {"members": list(team.member_lease_ids)}
            for team in sorted(state.teams, key=lambda item: item.team_id)
        },
        "scores": dict(sorted(state.scores.items())),
        "winner_team_ids": winners if state.scores else [],
        "completed_rounds": completed_rounds,
        "judge_outcomes": judge_outcomes,
        "delivery_status": {},
        "private_payload_audit_refs": [],
    }


def from_arena_application_state(row: ArenaApplicationState) -> CharadesGameState:
    """Load Charades state, rejecting rows for any other application."""

    if row.application_id != APPLICATION_ID:
        raise ValueError(f"expected application_id={APPLICATION_ID!r}")
    return CharadesGameState.model_validate(row.state_json)
