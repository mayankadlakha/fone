"""Model/provider resolution and workshop secret loading."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from p3394_ws_agent.llm.base import LLMClient, ProviderConfigurationError

__all__ = [
    "ProviderSelection",
    "build_llm_client",
    "load_effective_env",
    "resolve_provider",
    "validate_provider_secret",
]


_MISSING_SECRET_VALUES = frozenset(
    {
        "",
        "replace-me",
        "replace_me",
        "changeme",
        "change-me",
        "todo",
        "none",
        "null",
    }
)


@dataclass(frozen=True)
class ProviderSelection:
    """Resolved model provider and required secret variable."""

    model: str
    provider: str
    secret_env_var: str


def resolve_provider(model: str) -> ProviderSelection:
    """Map a model name deterministically to a provider."""
    normalized = model.strip()
    lower = normalized.lower()
    if (
        lower.startswith("gpt-")
        or lower.startswith("o")
        or lower.startswith("openai/")
        or lower.startswith("openai:")
        or lower in {"openai", "chatgpt"}
    ):
        return ProviderSelection(
            model=normalized,
            provider="openai",
            secret_env_var="OPENAI_API_KEY",
        )
    if (
        lower.startswith("claude-")
        or lower.startswith("anthropic/")
        or lower.startswith("anthropic:")
        or lower in {"anthropic", "claude"}
    ):
        return ProviderSelection(
            model=normalized,
            provider="anthropic",
            secret_env_var="ANTHROPIC_API_KEY",
        )
    raise ProviderConfigurationError(
        f"Cannot resolve a provider for model {normalized!r}; expected an OpenAI gpt-/o* "
        "model or an Anthropic claude-* model"
    )


def load_effective_env(*, project_root: Path) -> dict[str, str]:
    """Load project ``.env`` values, then let process environment override them."""
    values = _read_dotenv(project_root / ".env")
    values.update(os.environ)
    return values


def validate_provider_secret(
    selection: ProviderSelection,
    env: Mapping[str, str],
) -> str:
    """Return the selected provider secret or raise without exposing its value."""
    value = env.get(selection.secret_env_var, "")
    if _is_missing_secret(value):
        raise ProviderConfigurationError(
            f"{selection.secret_env_var} is required for {selection.provider} model "
            f"{selection.model!r}; set it in project .env or the process environment"
        )
    return value


def build_llm_client(selection: ProviderSelection, *, api_key: str) -> LLMClient:
    """Build the concrete provider adapter for the resolved model."""
    if selection.provider == "openai":
        from p3394_ws_agent.llm.openai import OpenAILLMClient

        return OpenAILLMClient(api_key=api_key, model=selection.model)
    if selection.provider == "anthropic":
        from p3394_ws_agent.llm.anthropic import AnthropicLLMClient

        return AnthropicLLMClient(api_key=api_key, model=selection.model)
    raise ProviderConfigurationError(f"unsupported provider: {selection.provider}")


def _read_dotenv(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ProviderConfigurationError(f"Failed to read {path}: {exc}") from exc
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        if not key:
            continue
        values[key] = _unquote(value.strip())
    return values


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _is_missing_secret(value: str) -> bool:
    stripped = value.strip()
    if stripped.lower() in _MISSING_SECRET_VALUES:
        return True
    return stripped.lower().startswith("replace-")
