"""Configuration helpers for the standalone workspace agent."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

__all__ = [
    "DEFAULT_ACTIVE_TOOLS",
    "DEFAULT_STATE_ROOT",
    "LoadedPrompt",
    "WsAgentArenaConfig",
    "WsAgentConfig",
    "WsAgentConfigError",
    "WsAgentFilesConfig",
    "WsAgentShellConfig",
    "WsAgentStatePaths",
    "load_system_prompt",
    "resolve_state_paths",
    "resolve_system_prompt_path",
]


DEFAULT_ACTIVE_TOOLS = (
    "respond",
    "bash",
    "read_file",
    "write_file",
    "edit_file",
    "list_dir",
)
DEFAULT_STATE_ROOT = Path(".p3394/ws-agent")


class WsAgentConfigError(ValueError):
    """Raised when workspace-agent configuration cannot be resolved."""


class WsAgentShellConfig(BaseModel):
    """Shell tool policy defaults from the replacement plan."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = True
    allowlist: tuple[str, ...] = ("fone", "pwd", "ls", "rg")
    timeout_seconds: int = Field(default=30, gt=0)
    output_bytes: int = Field(default=20_000, gt=0)

    @field_validator("allowlist")
    @classmethod
    def _allowlist_must_not_be_empty(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _validate_non_empty_strings(value, "shell.allowlist")


class WsAgentFilesConfig(BaseModel):
    """File tool root and read-size defaults."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    roots: tuple[Path, ...] = (Path("."),)
    max_read_bytes: int = Field(default=20_000, gt=0)

    @field_validator("roots")
    @classmethod
    def _roots_must_not_be_empty(cls, value: tuple[Path, ...]) -> tuple[Path, ...]:
        if not value:
            raise ValueError("files.roots must include at least one root")
        return value


class WsAgentArenaConfig(BaseModel):
    """Arena defaults used by the workspace agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    default_peer: str = "arena"
    default_arena_id: str = "charades-workshop-local"

    @field_validator("default_peer", "default_arena_id")
    @classmethod
    def _text_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("value must not be blank")
        return value


class WsAgentConfig(BaseModel):
    """Nested ``ws_agent`` section inside ``.p3394/config.yaml``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    model: str = "gpt-5-mini"
    system_prompt_file: Path | None = None
    active_tools: tuple[str, ...] = DEFAULT_ACTIVE_TOOLS
    state_root: Path = DEFAULT_STATE_ROOT
    shell: WsAgentShellConfig = Field(default_factory=WsAgentShellConfig)
    files: WsAgentFilesConfig = Field(default_factory=WsAgentFilesConfig)
    arena: WsAgentArenaConfig = Field(default_factory=WsAgentArenaConfig)

    @field_validator("model")
    @classmethod
    def _model_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("model must not be blank")
        return value

    @field_validator("active_tools")
    @classmethod
    def _active_tools_must_not_be_empty(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _validate_non_empty_strings(value, "active_tools")


@dataclass(frozen=True)
class LoadedPrompt:
    """Resolved system prompt text and source metadata."""

    text: str
    source: Path
    is_default: bool


@dataclass(frozen=True)
class WsAgentStatePaths:
    """Mutable state paths isolated under the workspace-agent state root."""

    root: Path
    sessions: Path
    arena_cursors: Path
    cache: Path
    logs: Path
    wallet: Path
    keys: Path
    principals_file: Path
    relationships_file: Path
    audit: Path

    @property
    def p3394_environment(self) -> dict[str, str]:
        """Environment variables needed to keep ``fone`` state isolated."""
        return {
            "P3394_WALLET_DIR": str(self.wallet),
            "P3394_KEYS_DIR": str(self.keys),
            "P3394_PRINCIPALS_FILE": str(self.principals_file),
            "P3394_RELATIONSHIPS_FILE": str(self.relationships_file),
            "P3394_AUDIT_DIR": str(self.audit),
        }


def load_system_prompt(config: WsAgentConfig, *, project_root: Path) -> LoadedPrompt:
    """Read the effective system prompt from a project override or package default."""
    prompt_path, is_default = resolve_system_prompt_path(config, project_root=project_root)
    try:
        text = prompt_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise WsAgentConfigError(f"Failed to read system prompt {prompt_path}: {exc}") from exc
    if not text.strip():
        raise WsAgentConfigError(f"System prompt {prompt_path} is empty")
    return LoadedPrompt(text=text, source=prompt_path, is_default=is_default)


def resolve_system_prompt_path(config: WsAgentConfig, *, project_root: Path) -> tuple[Path, bool]:
    """Return ``(path, is_default)`` for the effective system prompt file."""
    if config.system_prompt_file is not None:
        return _resolve_path(project_root, config.system_prompt_file), False
    prompt = resources.files("p3394_ws_agent.prompts").joinpath("system.md")
    return Path(str(prompt)), True


def resolve_state_paths(config: WsAgentConfig, *, project_root: Path) -> WsAgentStatePaths:
    """Derive isolated mutable state paths from the configured state root."""
    root = _resolve_path(project_root, config.state_root)
    return WsAgentStatePaths(
        root=root,
        sessions=root / "sessions",
        arena_cursors=root / "arena-cursors",
        cache=root / "cache",
        logs=root / "logs",
        wallet=root / "wallet",
        keys=root / "keys",
        principals_file=root / "principals.yaml",
        relationships_file=root / "relationships.yaml",
        audit=root / "audit",
    )


def _resolve_path(project_root: Path, path: Path) -> Path:
    return path if path.is_absolute() else project_root / path


def _validate_non_empty_strings(value: tuple[str, ...], name: str) -> tuple[str, ...]:
    if not value:
        raise ValueError(f"{name} must include at least one value")
    if any(not item.strip() for item in value):
        raise ValueError(f"{name} must not include blank values")
    return value
