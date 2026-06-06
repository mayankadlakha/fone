"""Charades game constants and configuration."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

APPLICATION_ID = "charades"
APPLICATION_VERSION = "1"


class TeamPolicy(StrEnum):
    """How non-active-team submissions are handled."""

    ACTIVE_TEAM_ONLY = "active_team_only"
    SPECTATOR_COMMENTARY = "spectator_commentary"


class CharadesConfig(BaseModel):
    """Deterministic Charades gameplay configuration."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    round_seconds: int = Field(default=120, ge=1)
    points_per_correct_guess: int = Field(default=1, ge=0)
    max_rule_warnings: int = Field(default=1, ge=0)
    team_policy: TeamPolicy = TeamPolicy.ACTIVE_TEAM_ONLY
    teams_locked_on_start: bool = True

