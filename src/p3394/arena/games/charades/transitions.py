"""Deterministic Charades transition functions."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from p3394.arena.models import ArenaApplicationState, ArenaStateCAS

from .commands import (
    ActorActionCommand,
    ActorActionDecision,
    CharadesTransitionCommand,
    GuessCommand,
    GuessDecision,
    StartGameCommand,
    StartTurnCommand,
    TimeoutCommand,
    TransitionContext,
    attempt_outcome_for_guess,
)
from .config import APPLICATION_ID, TeamPolicy
from .events import CharadesEventKind
from .state import (
    AttemptOutcome,
    CharadesGameState,
    GameStatus,
    Guess,
    Round,
    RoundStatus,
    SanitizedAttemptRef,
    Team,
    to_arena_application_state,
)


@dataclass(frozen=True)
class TransitionResult:
    """Result of one deterministic Charades transition."""

    state: CharadesGameState
    arena_state: ArenaApplicationState
    arena_state_cas: ArenaStateCAS
    event_kind: CharadesEventKind
    event_body: dict[str, Any]
    duplicate: bool = False


class CharadesTransitionError(ValueError):
    """Raised when a Charades transition is invalid."""

    def __init__(self, code: str, message: str, *, audit: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.audit = audit or {}


def apply_transition(
    state: CharadesGameState,
    command: CharadesTransitionCommand,
    context: TransitionContext,
) -> TransitionResult:
    """Apply one command and return state_version + 1 Arena state.

    Duplicate command ids return the same logical state and no extra score, but
    still return a generated Arena state object for callers that need a uniform
    result shape. Callers should avoid writing duplicate results.
    """

    if command.command_id in state.processed_command_ids:
        return _duplicate_result(
            state,
            command,
            context,
            event_kind=CharadesEventKind.REFEREE_NOTICE,
            event_body={
                "application_id": APPLICATION_ID,
                "command_id": command.command_id,
                "duplicate_of": state.processed_command_ids[command.command_id],
            },
        )
    _validate_context(state, command, context)

    if isinstance(command, StartGameCommand):
        next_state, event_kind, body = _start_game(state, command)
    elif isinstance(command, StartTurnCommand):
        next_state, event_kind, body = _start_turn(state, command, context)
    elif isinstance(command, ActorActionCommand):
        next_state, event_kind, body = _actor_action(state, command)
    elif isinstance(command, GuessCommand):
        next_state, event_kind, body = _guess(state, command)
    elif isinstance(command, TimeoutCommand):
        next_state, event_kind, body = _timeout(state, command, context)
    else:
        raise CharadesTransitionError("unsupported_command", "unsupported Charades command")

    next_state = next_state.model_copy(
        update={
            "processed_command_ids": {
                **next_state.processed_command_ids,
                command.command_id: event_kind.value,
            },
            "updated_at": context.now,
        }
    )
    return _result(next_state, command, context, event_kind=event_kind, event_body=body)


def _validate_context(
    state: CharadesGameState,
    command: CharadesTransitionCommand,
    context: TransitionContext,
) -> None:
    if command.expected_state_version != context.current_state_version:
        raise CharadesTransitionError(
            "stale_state_version",
            "command expected_state_version must equal the current state version",
            audit={
                "expected": command.expected_state_version,
                "actual": context.current_state_version,
            },
        )
    if command.deadline_at is not None and command.received_at > command.deadline_at:
        raise CharadesTransitionError(
            "late_deadline",
            "command was received after its command deadline",
            audit={
                "received_at": command.received_at.isoformat(),
                "deadline_at": command.deadline_at.isoformat(),
            },
        )
    if command.observed_sequence is not None and context.latest_sequence > command.observed_sequence:
        raise CharadesTransitionError(
            "stale_observed_sequence",
            "command observed_sequence is stale",
            audit={
                "observed_sequence": command.observed_sequence,
                "latest_sequence": context.latest_sequence,
            },
        )
    if command.expected_state_version != context.current_state_version:
        raise CharadesTransitionError("stale_state_version", "stale state version")
    if state.arena_id == "":
        raise CharadesTransitionError("malformed_state", "state arena_id is required")


def _start_game(
    state: CharadesGameState,
    command: StartGameCommand,
) -> tuple[CharadesGameState, CharadesEventKind, dict[str, Any]]:
    del command
    if state.status is not GameStatus.LOBBY:
        raise CharadesTransitionError("invalid_phase", "game can only start from lobby")
    if len(state.teams) < 2:
        raise CharadesTransitionError("invalid_teams", "charades requires at least two teams")
    for team in state.teams:
        if not team.member_lease_ids:
            raise CharadesTransitionError("invalid_teams", "each team requires a member")
    scores = {team.team_id: state.scores.get(team.team_id, 0) for team in state.teams}
    return (
        state.model_copy(update={"status": GameStatus.ACTIVE, "scores": scores}),
        CharadesEventKind.LOBBY_UPDATED,
        {"application_id": APPLICATION_ID, "status": GameStatus.ACTIVE.value, "scores": scores},
    )


def _start_turn(
    state: CharadesGameState,
    command: StartTurnCommand,
    context: TransitionContext,
) -> tuple[CharadesGameState, CharadesEventKind, dict[str, Any]]:
    if state.status is not GameStatus.ACTIVE:
        raise CharadesTransitionError("invalid_phase", "turns can only start while active")
    current = state.current_round()
    if current is not None and current.status is RoundStatus.ACTING:
        raise CharadesTransitionError("turn_in_progress", "cannot start a turn during acting")
    team = _next_team(state)
    if not team.member_lease_ids:
        raise CharadesTransitionError("invalid_teams", "selected team has no members")
    actor = team.member_lease_ids[team.next_actor_index % len(team.member_lease_ids)]
    started_at = command.received_at
    ends_at = started_at + timedelta(seconds=state.config.round_seconds)
    round_ = Round(
        round_id=command.round_id,
        team_id=team.team_id,
        actor_lease_id=actor,
        judge_lease_id=command.judge_lease_id,
        prompt_ref=command.prompt.prompt_ref,
        prompt_hash=command.prompt.prompt_hash,
        status=RoundStatus.ACTING,
        started_at=started_at,
        ends_at=ends_at,
    )
    updated_teams = [
        _advance_actor(team_item) if team_item.team_id == team.team_id else team_item
        for team_item in state.teams
    ]
    rounds = [*state.rounds, round_]
    del context
    return (
        state.model_copy(
            update={
                "teams": updated_teams,
                "rounds": rounds,
                "current_round_id": command.round_id,
            }
        ),
        CharadesEventKind.TURN_STARTED,
        {
            "application_id": APPLICATION_ID,
            "round_id": command.round_id,
            "team_id": team.team_id,
            "actor_lease_id": actor,
            "judge_lease_id": command.judge_lease_id,
            "prompt_ref": command.prompt.prompt_ref,
            "prompt_hash": command.prompt.prompt_hash,
            "started_at": started_at.isoformat(),
            "ends_at": ends_at.isoformat(),
        },
    )


def _actor_action(
    state: CharadesGameState,
    command: ActorActionCommand,
) -> tuple[CharadesGameState, CharadesEventKind, dict[str, Any]]:
    round_ = _acting_round(state, command.round_id)
    if command.lease_id != round_.actor_lease_id:
        raise CharadesTransitionError("not_current_actor", "only the current actor may act")
    outcome = AttemptOutcome.ACCEPTED
    event_kind = CharadesEventKind.ACTOR_PERFORMED
    warning_count = round_.rule_warning_count
    status = round_.status
    if command.decision is ActorActionDecision.RULE_WARNING:
        outcome = AttemptOutcome.RULE_WARNING
        event_kind = CharadesEventKind.RULE_WARNING
        warning_count += 1
        if warning_count > state.config.max_rule_warnings:
            outcome = AttemptOutcome.DISQUALIFIED
            status = RoundStatus.DISQUALIFIED
    elif command.decision is ActorActionDecision.DISQUALIFY:
        outcome = AttemptOutcome.DISQUALIFIED
        status = RoundStatus.DISQUALIFIED
    attempt = _attempt_ref(command, outcome=outcome, reason_code=command.reason_code)
    updated_round = round_.model_copy(
        update={
            "actor_attempts": [*round_.actor_attempts, attempt],
            "rule_warning_count": warning_count,
            "status": status,
        }
    )
    return (
        _replace_round(state, updated_round),
        event_kind,
        _attempt_body(command, round_, outcome=outcome),
    )


def _guess(
    state: CharadesGameState,
    command: GuessCommand,
) -> tuple[CharadesGameState, CharadesEventKind, dict[str, Any]]:
    round_ = _acting_round(state, command.round_id)
    if round_.ends_at is not None and command.received_at > round_.ends_at:
        raise CharadesTransitionError("round_expired", "guess was received after round end")
    team_id = _team_id_for_lease(state, command.lease_id)
    if team_id is None:
        raise CharadesTransitionError("unknown_team", "guessing lease is not on a team")
    if state.config.team_policy is TeamPolicy.ACTIVE_TEAM_ONLY and team_id != round_.team_id:
        raise CharadesTransitionError(
            "wrong_team",
            "only the active team may guess during this turn",
            audit={"required_team": round_.team_id, "actual_team": team_id},
        )
    accepted = command.decision is GuessDecision.ACCEPT
    outcome = attempt_outcome_for_guess(command.decision)
    attempt = _attempt_ref(command, outcome=outcome, reason_code=command.reason_code)
    guess = Guess(
        guess_id=command.guess_id,
        lease_id=command.lease_id,
        team_id=team_id,
        attempt=attempt,
        accepted=accepted,
        submitted_at=command.received_at,
    )
    scores = dict(state.scores)
    status = round_.status
    scored_at = round_.scored_at
    event_kind = CharadesEventKind.GUESS_REJECTED
    if accepted:
        scores[round_.team_id] = scores.get(round_.team_id, 0) + state.config.points_per_correct_guess
        status = RoundStatus.GUESSED
        scored_at = command.received_at
        event_kind = CharadesEventKind.GUESS_ACCEPTED
    decisions = round_.judge_decisions
    if command.judge_decision is not None:
        decisions = [*decisions, command.judge_decision]
    updated_round = round_.model_copy(
        update={
            "guesses": [*round_.guesses, guess],
            "judge_decisions": decisions,
            "status": status,
            "scored_at": scored_at,
        }
    )
    return (
        _replace_round(state.model_copy(update={"scores": scores}), updated_round),
        event_kind,
        {
            "application_id": APPLICATION_ID,
            "round_id": round_.round_id,
            "guess_id": command.guess_id,
            "team_id": team_id,
            "lease_id": command.lease_id,
            "outcome": outcome.value,
            "accepted": accepted,
            "private_command_id": command.attempt.private_command_id,
            "body_digest_hmac": command.attempt.body_digest_hmac,
        },
    )


def _timeout(
    state: CharadesGameState,
    command: TimeoutCommand,
    context: TransitionContext,
) -> tuple[CharadesGameState, CharadesEventKind, dict[str, Any]]:
    round_ = _acting_round(state, command.round_id)
    if round_.ends_at is None:
        raise CharadesTransitionError("missing_deadline", "round has no deadline")
    if context.now <= round_.ends_at:
        raise CharadesTransitionError("deadline_not_elapsed", "round deadline has not elapsed")
    updated_round = round_.model_copy(update={"status": RoundStatus.EXPIRED})
    return (
        _replace_round(state, updated_round),
        CharadesEventKind.TURN_EXPIRED,
        {
            "application_id": APPLICATION_ID,
            "round_id": round_.round_id,
            "deadline_id": command.deadline_id,
            "deadline_at": round_.ends_at.isoformat(),
            "timed_out_at": context.now.isoformat(),
        },
    )


def _next_team(state: CharadesGameState) -> Team:
    if not state.rounds:
        return sorted(state.teams, key=lambda item: item.team_id)[0]
    last_team_id = state.rounds[-1].team_id
    ordered = sorted(state.teams, key=lambda item: item.team_id)
    index = [team.team_id for team in ordered].index(last_team_id)
    return ordered[(index + 1) % len(ordered)]


def _advance_actor(team: Team) -> Team:
    if not team.member_lease_ids:
        return team
    return team.model_copy(
        update={"next_actor_index": (team.next_actor_index + 1) % len(team.member_lease_ids)}
    )


def _acting_round(state: CharadesGameState, round_id: str) -> Round:
    for round_ in state.rounds:
        if round_.round_id == round_id:
            if round_.status is not RoundStatus.ACTING:
                raise CharadesTransitionError("invalid_round_status", "round is not acting")
            return round_
    raise CharadesTransitionError("unknown_round", "round does not exist")


def _team_id_for_lease(state: CharadesGameState, lease_id: str) -> str | None:
    for team in state.teams:
        if lease_id in team.member_lease_ids:
            return team.team_id
    return None


def _replace_round(state: CharadesGameState, updated_round: Round) -> CharadesGameState:
    return state.model_copy(
        update={
            "rounds": [
                updated_round if round_.round_id == updated_round.round_id else round_
                for round_ in state.rounds
            ]
        }
    )


def _attempt_ref(
    command: ActorActionCommand | GuessCommand,
    *,
    outcome: AttemptOutcome,
    reason_code: str | None,
) -> SanitizedAttemptRef:
    return SanitizedAttemptRef(
        private_command_id=command.attempt.private_command_id,
        inbox_item_id=command.attempt.inbox_item_id,
        body_digest_hmac=command.attempt.body_digest_hmac,
        submitted_by_lease_id=command.lease_id,
        outcome=outcome,
        reason_code=reason_code,
    )


def _attempt_body(
    command: ActorActionCommand,
    round_: Round,
    *,
    outcome: AttemptOutcome,
) -> dict[str, Any]:
    return {
        "application_id": APPLICATION_ID,
        "round_id": round_.round_id,
        "lease_id": command.lease_id,
        "outcome": outcome.value,
        "private_command_id": command.attempt.private_command_id,
        "body_digest_hmac": command.attempt.body_digest_hmac,
    }


def _result(
    state: CharadesGameState,
    command: CharadesTransitionCommand,
    context: TransitionContext,
    *,
    event_kind: CharadesEventKind,
    event_body: dict[str, Any],
    duplicate: bool = False,
) -> TransitionResult:
    arena_state = to_arena_application_state(
        state,
        state_version=context.current_state_version + 1,
        updated_at=context.now,
    )
    return TransitionResult(
        state=state,
        arena_state=arena_state,
        arena_state_cas=ArenaStateCAS(
            state=arena_state,
            expected_version=command.expected_state_version,
        ),
        event_kind=event_kind,
        event_body=event_body,
        duplicate=duplicate,
    )


def _duplicate_result(
    state: CharadesGameState,
    command: CharadesTransitionCommand,
    context: TransitionContext,
    *,
    event_kind: CharadesEventKind,
    event_body: dict[str, Any],
) -> TransitionResult:
    arena_state = to_arena_application_state(
        state,
        state_version=context.current_state_version,
        updated_at=context.now,
    )
    return TransitionResult(
        state=state,
        arena_state=arena_state,
        arena_state_cas=ArenaStateCAS(state=arena_state, expected_version=None),
        event_kind=event_kind,
        event_body=event_body,
        duplicate=True,
    )
