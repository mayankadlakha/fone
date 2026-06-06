"""Generic Arena participant addressing helpers."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from p3394.arena.models import (
    ArenaApplicationState,
    ArenaRecipientSelector,
    ParticipantLease,
)

__all__ = [
    "ArenaRecipientResolution",
    "ArenaRecipientResolutionError",
    "lease_team_names",
    "resolve_recipient_selector",
]


@dataclass(frozen=True)
class ArenaRecipientResolution:
    """Deterministic recipient resolution result."""

    selector: ArenaRecipientSelector
    matched_by: str
    leases: tuple[ParticipantLease, ...]
    audit: dict[str, Any]


class ArenaRecipientResolutionError(ValueError):
    """Raised when a selector cannot resolve to an allowed participant set."""

    def __init__(
        self,
        *,
        selector: ArenaRecipientSelector,
        matched_by: str,
        matches: list[ParticipantLease],
        message: str,
    ) -> None:
        super().__init__(message)
        self.selector = selector
        self.matched_by = matched_by
        self.matches = tuple(matches)
        self.audit = _audit(selector, matched_by, matches, allowed=False, message=message)


def resolve_recipient_selector(
    selector: ArenaRecipientSelector,
    *,
    active_leases: list[ParticipantLease],
    application_states: list[ArenaApplicationState],
) -> ArenaRecipientResolution:
    """Resolve one recipient selector using Arena's generic precedence order.

    Precedence is explicit lease id, exact peer ref, exact role, then exact team
    membership from application state. When ``selector.ref`` is used, the same
    order is applied to the opaque value after the lease-id pass.
    """

    matched_by, matches = _resolve_matches(
        selector,
        active_leases=active_leases,
        application_states=application_states,
    )
    if selector.require_exactly_one and len(matches) != 1:
        count = len(matches)
        raise ArenaRecipientResolutionError(
            selector=selector,
            matched_by=matched_by,
            matches=matches,
            message=(
                "recipient selector resolved to "
                f"{count} participants, expected exactly one"
            ),
        )
    if not selector.require_exactly_one and not matches:
        raise ArenaRecipientResolutionError(
            selector=selector,
            matched_by=matched_by,
            matches=matches,
            message="recipient selector resolved to zero participants",
        )
    return ArenaRecipientResolution(
        selector=selector,
        matched_by=matched_by,
        leases=tuple(matches),
        audit=_audit(selector, matched_by, matches, allowed=True, message=None),
    )


def lease_team_names(
    lease_id: str,
    application_states: list[ArenaApplicationState],
    *,
    application_id: str | None = None,
) -> set[str]:
    """Return team names containing one lease in generic application state."""

    teams: set[str] = set()
    for state in _states_for_policy(application_states, application_id):
        for payload in _state_payloads(state):
            teams.update(_team_names_from_payload(payload, lease_id))
    return teams


def _resolve_matches(
    selector: ArenaRecipientSelector,
    *,
    active_leases: list[ParticipantLease],
    application_states: list[ArenaApplicationState],
) -> tuple[str, list[ParticipantLease]]:
    by_lease = {lease.lease_id: lease for lease in active_leases}
    if selector.lease_id is not None:
        lease = by_lease.get(selector.lease_id)
        return "lease_id", [] if lease is None else [lease]

    ref = selector.ref
    if ref is not None and ref in by_lease:
        return "lease_id", [by_lease[ref]]

    peer_ref = selector.peer_ref if selector.peer_ref is not None else ref
    if peer_ref is not None:
        matches = [lease for lease in active_leases if lease.peer_ref == peer_ref]
        if matches or selector.peer_ref is not None:
            return "peer_ref", matches

    role = selector.role if selector.role is not None else ref
    if role is not None:
        matches = [lease for lease in active_leases if role in lease.roles]
        if matches or selector.role is not None:
            return "role", matches

    team = selector.team if selector.team is not None else ref
    if team is not None:
        members = _team_member_lease_ids(team, application_states)
        matches = [lease for lease in active_leases if lease.lease_id in members]
        return "team", matches

    return "none", []


def _team_member_lease_ids(
    team: str,
    application_states: list[ArenaApplicationState],
) -> set[str]:
    members: set[str] = set()
    for state in application_states:
        for payload in _state_payloads(state):
            members.update(_team_member_lease_ids_from_payload(payload, team))
    return members


def _state_payloads(state: ArenaApplicationState) -> tuple[object, ...]:
    payloads: list[object] = []
    if state.state_summary_json is not None:
        payloads.append(state.state_summary_json)
    payloads.append(state.state_json)
    return tuple(payloads)


def _team_member_lease_ids_from_payload(payload: object, team: str) -> set[str]:
    if not isinstance(payload, dict):
        return set()
    members: set[str] = set()
    teams = payload.get("teams")
    if isinstance(teams, dict):
        members.update(_member_ids_from_team_value(teams.get(team)))
    memberships = payload.get("team_memberships")
    if isinstance(memberships, dict):
        for lease_id, lease_teams in memberships.items():
            if _value_contains_team(lease_teams, team):
                members.add(str(lease_id))
    participants = payload.get("participants")
    members.update(_member_ids_from_participants(participants, team))
    leases = payload.get("leases")
    members.update(_member_ids_from_participants(leases, team))
    return members


def _team_names_from_payload(payload: object, lease_id: str) -> set[str]:
    if not isinstance(payload, dict):
        return set()
    teams: set[str] = set()
    team_map = payload.get("teams")
    if isinstance(team_map, dict):
        for team, value in team_map.items():
            if lease_id in _member_ids_from_team_value(value):
                teams.add(str(team))
    memberships = payload.get("team_memberships")
    if isinstance(memberships, dict):
        value = memberships.get(lease_id)
        if isinstance(value, str):
            teams.add(value)
        elif isinstance(value, list):
            teams.update(str(item) for item in value if str(item))
    for key in ("participants", "leases"):
        teams.update(_team_names_from_participants(payload.get(key), lease_id))
    return teams


def _member_ids_from_team_value(value: object) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, str):
        return {value}
    if isinstance(value, list):
        members: set[str] = set()
        for item in value:
            if isinstance(item, str):
                members.add(item)
            elif isinstance(item, dict):
                found = _lease_id_from_mapping(item)
                if found is not None:
                    members.add(found)
        return members
    if isinstance(value, dict):
        for key in ("members", "lease_ids", "leases", "participants"):
            if key in value:
                return _member_ids_from_team_value(value[key])
    return set()


def _member_ids_from_participants(participants: object, team: str) -> set[str]:
    members: set[str] = set()
    items: Iterable[tuple[object, object]]
    if isinstance(participants, dict):
        items = participants.items()
    elif isinstance(participants, list):
        items = ((None, item) for item in participants)
    else:
        return members
    for fallback_lease_id, value in items:
        if not isinstance(value, dict):
            continue
        lease_id = _lease_id_from_mapping(value) or (
            str(fallback_lease_id) if fallback_lease_id is not None else None
        )
        if lease_id is not None and _value_contains_team(
            value.get("team", value.get("teams")),
            team,
        ):
            members.add(lease_id)
    return members


def _team_names_from_participants(participants: object, lease_id: str) -> set[str]:
    teams: set[str] = set()
    items: Iterable[tuple[object, object]]
    if isinstance(participants, dict):
        items = participants.items()
    elif isinstance(participants, list):
        items = ((None, item) for item in participants)
    else:
        return teams
    for fallback_lease_id, value in items:
        if not isinstance(value, dict):
            continue
        participant_lease_id = _lease_id_from_mapping(value) or (
            str(fallback_lease_id) if fallback_lease_id is not None else None
        )
        if participant_lease_id != lease_id:
            continue
        value_teams = value.get("team", value.get("teams"))
        if isinstance(value_teams, str):
            teams.add(value_teams)
        elif isinstance(value_teams, list):
            teams.update(str(item) for item in value_teams if str(item))
    return teams


def _lease_id_from_mapping(value: dict[str, object]) -> str | None:
    for key in ("lease_id", "lease", "participant_lease_id"):
        candidate = value.get(key)
        if isinstance(candidate, str) and candidate:
            return candidate
    return None


def _value_contains_team(value: object, team: str) -> bool:
    if isinstance(value, str):
        return value == team
    if isinstance(value, list):
        return team in {str(item) for item in value}
    return False


def _states_for_policy(
    application_states: list[ArenaApplicationState],
    application_id: str | None,
) -> list[ArenaApplicationState]:
    if application_id is None:
        return application_states
    return [state for state in application_states if state.application_id == application_id]


def _audit(
    selector: ArenaRecipientSelector,
    matched_by: str,
    matches: list[ParticipantLease],
    *,
    allowed: bool,
    message: str | None,
) -> dict[str, Any]:
    audit: dict[str, Any] = {
        "selector": selector.model_dump(
            mode="json",
            exclude_none=True,
            exclude={"require_exactly_one"},
        ),
        "matched_by": matched_by,
        "match_count": len(matches),
        "lease_ids": [lease.lease_id for lease in matches],
        "principals": [
            lease.principal.model_dump(mode="json", exclude_none=True)
            for lease in matches
        ],
        "allowed": allowed,
    }
    if message is not None:
        audit["message"] = message
    return audit
