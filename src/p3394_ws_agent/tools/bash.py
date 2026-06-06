"""Policy-checked bash tool."""

from __future__ import annotations

import os
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from p3394_ws_agent.config import WsAgentShellConfig, WsAgentStatePaths
from p3394_ws_agent.llm.base import ToolExecutionError, ToolPolicyViolation, ToolSpec, redact
from p3394_ws_agent.tools.base import Tool, ToolResult, build_observation, required_str

__all__ = ["BashToolContext", "build_bash_tool", "validate_command_prefix"]


_CONTROL_TOKENS: Final[tuple[str, ...]] = (
    "\n",
    ";",
    "&&",
    "||",
    "|",
    "<",
    ">",
    "`",
    "$(",
    "&",
)
_DEFAULT_PATH: Final[str] = "/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin"


@dataclass(frozen=True)
class BashToolContext:
    """Resolved bash policy and isolated subprocess state."""

    project_root: Path
    shell: WsAgentShellConfig
    state_paths: WsAgentStatePaths

    def resolve_cwd(self, cwd: str | None) -> Path:
        """Resolve a working directory and require it to stay under the project root."""
        candidate = self.project_root if cwd is None else self.project_root / cwd
        resolved = candidate.resolve(strict=False)
        try:
            resolved.relative_to(self.project_root.resolve(strict=False))
        except ValueError as exc:
            raise ToolPolicyViolation(f"cwd is outside project root: {cwd}") from exc
        return resolved


def build_bash_tool(context: BashToolContext) -> Tool:
    """Build the structured bash tool."""
    return Tool(
        spec=ToolSpec(
            name="bash",
            description="Run an allowlisted shell command in the project workspace.",
            input_schema={
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "timeout_s": {"type": "number"},
                    "cwd": {"type": "string"},
                },
                "required": ["command"],
                "additionalProperties": False,
            },
        ),
        handler=lambda arguments: run_bash(arguments, context=context),
    )


def run_bash(arguments: object, *, context: BashToolContext) -> ToolResult:
    """Run a shell command after validating command prefix and workspace cwd."""
    if not isinstance(arguments, dict):
        raise ToolExecutionError("bash arguments must be an object")
    if not context.shell.enabled:
        raise ToolPolicyViolation("shell access is disabled")
    command = required_str(arguments, "command")
    validate_command_prefix(command, context.shell.allowlist)
    timeout_s = _timeout(arguments.get("timeout_s"), context.shell.timeout_seconds)
    cwd = arguments.get("cwd")
    if cwd is not None and not isinstance(cwd, str):
        raise ToolExecutionError("cwd must be a string")
    resolved_cwd = context.resolve_cwd(cwd)
    _ensure_state_dirs(context.state_paths)
    try:
        completed = subprocess.run(
            ["bash", "-lc", command],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            cwd=resolved_cwd,
            env=_sanitized_environment(context.state_paths),
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolExecutionError(f"bash timed out after {timeout_s:g}s") from exc
    except OSError as exc:
        raise ToolExecutionError(f"bash failed to start: {exc}") from exc

    stdout = _limit_text(redact(completed.stdout), context.shell.output_bytes)
    stderr = _limit_text(redact(completed.stderr), context.shell.output_bytes)
    body = "\n".join(
        (
            f"exit_code: {completed.returncode}",
            "stdout:",
            stdout or "<empty>",
            "stderr:",
            stderr or "<empty>",
        )
    )
    return ToolResult(
        content=build_observation(
            tool="bash",
            source_type="subprocess",
            source=command,
            content=body,
            metadata={
                "cwd": str(resolved_cwd),
                "timeout_s": timeout_s,
                "output_bytes": context.shell.output_bytes,
            },
        ),
        exit_code=completed.returncode,
        stdout=stdout,
        stderr=stderr,
    )


def validate_command_prefix(command: str, allowlist: tuple[str, ...]) -> None:
    """Reject shell control forms and require an allowlisted command prefix."""
    if any(token in command for token in _CONTROL_TOKENS):
        raise ToolPolicyViolation("shell control operators are not allowed")
    try:
        parts = shlex.split(command, posix=True)
    except ValueError as exc:
        raise ToolPolicyViolation(f"failed to parse shell command: {exc}") from exc
    if not parts:
        raise ToolPolicyViolation("shell command must not be empty")
    for prefix in allowlist:
        prefix_parts = shlex.split(prefix)
        if parts[: len(prefix_parts)] == prefix_parts:
            return
    raise ToolPolicyViolation(f"command prefix is not allowlisted: {parts[0]}")


def _timeout(value: object, default: int) -> float:
    if value is None:
        return float(default)
    if not isinstance(value, int | float) or isinstance(value, bool):
        raise ToolExecutionError("timeout_s must be a number")
    if value <= 0:
        raise ToolExecutionError("timeout_s must be positive")
    return min(float(value), float(default))


def _ensure_state_dirs(paths: WsAgentStatePaths) -> None:
    for path in (paths.root, paths.wallet, paths.keys, paths.audit):
        path.mkdir(parents=True, exist_ok=True)


def _sanitized_environment(paths: WsAgentStatePaths) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", _DEFAULT_PATH),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
        "HOME": str(paths.root),
    }
    env.update(paths.p3394_environment)
    return env


def _limit_text(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="replace") + "\n[truncated]"
