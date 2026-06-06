"""Deterministic generic Arena policy evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from p3394.arena.addressing import lease_team_names
from p3394.arena.models import (
    ArenaApplicationState,
    ArenaCommand,
    ArenaCommandPolicy,
    ParticipantLease,
)

__all__ = ["ArenaPolicyEvaluation", "evaluate_command_policy"]


@dataclass(frozen=True)
class ArenaPolicyEvaluation:
    """Policy decision with a payload-safe audit trail."""

    allowed: bool
    audit: dict[str, Any]
    message: str | None = None


def evaluate_command_policy(
    command: ArenaCommand,
    lease: ParticipantLease,
    *,
    active_leases: list[ParticipantLease],
    application_states: list[ArenaApplicationState],
    policy: ArenaCommandPolicy | None,
) -> ArenaPolicyEvaluation:
    """Evaluate one generic command policy against current Arena facts."""

    del active_leases
    if policy is None:
        return ArenaPolicyEvaluation(
            allowed=True,
            audit={
                "allowed": True,
                "lease_id": lease.lease_id,
                "principal": lease.principal.model_dump(mode="json", exclude_none=True),
                "predicates": [],
            },
        )

    predicates: list[dict[str, Any]] = []
    for required_role in policy.required_roles:
        predicates.append(
            _predicate(
                "role",
                required=required_role,
                actual=sorted(lease.roles),
                allowed=required_role in lease.roles,
            )
        )

    for capability in policy.required_capabilities:
        predicates.append(
            _predicate(
                "capability",
                required=capability,
                actual=sorted(lease.capabilities),
                allowed=capability in lease.capabilities,
            )
        )

    for required_lease_id in policy.required_lease_ids:
        predicates.append(
            _predicate(
                "lease",
                required=required_lease_id,
                actual=lease.lease_id,
                allowed=lease.lease_id == required_lease_id,
            )
        )

    teams = lease_team_names(
        lease.lease_id,
        application_states,
        application_id=policy.application_id,
    )
    for required_team in policy.required_teams:
        predicates.append(
            _predicate(
                "team",
                required=required_team,
                actual=sorted(teams),
                allowed=required_team in teams,
            )
        )

    if policy.current_actor:
        actor_lease_ids = _lease_ids_from_state_path(
            application_states,
            application_id=policy.application_id,
            path_kind="actor",
        )
        predicates.append(
            _predicate(
                "current_actor",
                required="current_actor",
                actual=sorted(actor_lease_ids),
                allowed=lease.lease_id in actor_lease_ids,
            )
        )

    if policy.current_judge:
        judge_lease_ids = _lease_ids_from_state_path(
            application_states,
            application_id=policy.application_id,
            path_kind="judge",
        )
        predicates.append(
            _predicate(
                "current_judge",
                required="current_judge",
                actual=sorted(judge_lease_ids),
                allowed=lease.lease_id in judge_lease_ids,
            )
        )

    if command.deadline_at is not None:
        predicates.append(
            _predicate(
                "deadline",
                required=command.deadline_at.isoformat(),
                actual=command.received_at.isoformat(),
                allowed=command.received_at <= command.deadline_at,
            )
        )

    if command.expected_state_version is not None:
        state_versions = {
            state.application_id: state.state_version
            for state in _states_for_policy(application_states, policy.application_id)
        }
        predicates.append(
            _predicate(
                "state_version",
                required=command.expected_state_version,
                actual=state_versions,
                allowed=command.expected_state_version in set(state_versions.values()),
            )
        )

    allowed = all(predicate["allowed"] for predicate in predicates)
    audit = {
        "allowed": allowed,
        "lease_id": lease.lease_id,
        "principal": lease.principal.model_dump(mode="json", exclude_none=True),
        "application_id": policy.application_id,
        "predicates": predicates,
    }
    if allowed:
        return ArenaPolicyEvaluation(allowed=True, audit=audit)
    failed = [predicate["predicate"] for predicate in predicates if not predicate["allowed"]]
    return ArenaPolicyEvaluation(
        allowed=False,
        audit=audit,
        message="arena policy denied command: " + ", ".join(failed),
    )


def _predicate(
    predicate: str,
    *,
    required: object,
    actual: object,
    allowed: bool,
) -> dict[str, Any]:
    return {
        "predicate": predicate,
        "required": required,
        "actual": actual,
        "allowed": allowed,
    }


def _states_for_policy(
    application_states: list[ArenaApplicationState],
    application_id: str | None,
) -> list[ArenaApplicationState]:
    if application_id is None:
        return application_states
    return [state for state in application_states if state.application_id == application_id]


def _state_payloads(state: ArenaApplicationState) -> tuple[object, ...]:
    payloads: list[object] = []
    if state.state_summary_json is not None:
        payloads.append(state.state_summary_json)
    payloads.append(state.state_json)
    return tuple(payloads)


def _lease_ids_from_state_path(
    application_states: list[ArenaApplicationState],
    *,
    application_id: str | None,
    path_kind: str,
) -> set[str]:
    lease_ids: set[str] = set()
    for state in _states_for_policy(application_states, application_id):
        for payload in _state_payloads(state):
            lease_ids.update(_lease_ids_from_payload(payload, path_kind))
    return lease_ids


def _lease_ids_from_payload(payload: object, path_kind: str) -> set[str]:
    if not isinstance(payload, dict):
        return set()
    paths = _actor_paths() if path_kind == "actor" else _judge_paths()
    lease_ids: set[str] = set()
    for path in paths:
        value = _value_at_path(payload, path)
        lease_ids.update(_coerce_lease_ids(value))
    return lease_ids


def _actor_paths() -> tuple[tuple[str, ...], ...]:
    return (
        ("current_actor_lease_id",),
        ("current_actor",),
        ("actor_lease_id",),
        ("actor",),
        ("turn", "actor_lease_id"),
        ("turn", "actor"),
        ("current_turn", "actor_lease_id"),
        ("current_turn", "actor"),
    )


def _judge_paths() -> tuple[tuple[str, ...], ...]:
    return (
        ("current_judge_lease_id",),
        ("current_judge",),
        ("judge_lease_id",),
        ("judge",),
        ("judge_path",),
        ("turn", "judge_lease_id"),
        ("turn", "judge"),
        ("turn", "judge_path"),
        ("current_turn", "judge_lease_id"),
        ("current_turn", "judge"),
        ("current_turn", "judge_path"),
    )


def _value_at_path(payload: dict[str, object], path: tuple[str, ...]) -> object | None:
    current: object = payload
    for key in path:
        if not isinstance(current, dict) or key not in current:
            return None
        current = current[key]
    return current


def _coerce_lease_ids(value: object) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, str):
        return {value}
    if isinstance(value, list):
        lease_ids: set[str] = set()
        for item in value:
            lease_ids.update(_coerce_lease_ids(item))
        return lease_ids
    if isinstance(value, dict):
        lease_id = value.get("lease_id") or value.get("lease") or value.get(
            "participant_lease_id"
        )
        if isinstance(lease_id, str) and lease_id:
            return {lease_id}
        if "path" in value:
            return _coerce_lease_ids(value["path"])
        if "lease_ids" in value:
            return _coerce_lease_ids(value["lease_ids"])
    return set()
