"""Operator-loop config — ``.p3394/config.yaml`` (Phase 11 A10).

v1 schema is minimal:

  handler_timeout_seconds: int   # default 120

Future tunables land here. Missing file is OK (returns defaults). Unknown keys
are rejected with a self-describing error (A14).

Plan: plan/phase-11-operator-loop.md A3 / A10 / A14.
"""

from __future__ import annotations

from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from p3394.operator.state_dir import StateDirLayout
from p3394_ws_agent.config import WsAgentConfig

__all__ = [
    "DEFAULT_HANDLER_TIMEOUT_SECONDS",
    "OperatorConfig",
    "OperatorConfigError",
    "WsAgentConfig",
    "load_config",
]


DEFAULT_HANDLER_TIMEOUT_SECONDS = 120


class OperatorConfigError(ValueError):
    """Raised when ``.p3394/config.yaml`` exists but is malformed."""


class OperatorConfig(BaseModel):
    """Pydantic model for ``.p3394/config.yaml``.

    Strict schema (``extra="forbid"``) so a typo in the YAML is surfaced as an
    error rather than silently ignored.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    handler_timeout_seconds: int = Field(default=DEFAULT_HANDLER_TIMEOUT_SECONDS, gt=0)
    ws_agent: WsAgentConfig = Field(default_factory=WsAgentConfig)


def load_config(layout: StateDirLayout) -> OperatorConfig:
    """Load ``layout.config_yaml`` if it exists; otherwise return defaults.

    Raises ``OperatorConfigError`` if the YAML parse fails or pydantic
    validation rejects the document (unknown key, wrong type, non-positive
    timeout, etc.). The error message names ``layout.config_yaml`` so the
    operator can find it.
    """
    if not layout.config_yaml.exists():
        return OperatorConfig()
    try:
        raw = yaml.safe_load(layout.config_yaml.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise OperatorConfigError(f"Failed to parse {layout.config_yaml}: {exc}") from exc
    if raw is None:
        return OperatorConfig()
    if not isinstance(raw, dict):
        raise OperatorConfigError(
            f"{layout.config_yaml}: expected a YAML mapping at the top level, "
            f"got {type(raw).__name__}"
        )
    payload: dict[str, Any] = raw
    try:
        return OperatorConfig.model_validate(payload)
    except Exception as exc:
        raise OperatorConfigError(f"{layout.config_yaml} failed schema validation: {exc}") from exc
