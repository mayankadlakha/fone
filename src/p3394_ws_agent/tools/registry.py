"""First-party structured tool registry for ws-agent."""

from __future__ import annotations

from pathlib import Path

from p3394_ws_agent.config import WsAgentConfig, resolve_state_paths
from p3394_ws_agent.llm.base import RespondAction, ToolExecutionError, ToolSpec
from p3394_ws_agent.tools.base import Tool, ToolRegistry, required_str
from p3394_ws_agent.tools.bash import BashToolContext, build_bash_tool
from p3394_ws_agent.tools.files import FileToolContext, build_file_tools

__all__ = ["build_default_tool_registry", "build_active_tools", "respond"]


def build_default_tool_registry(*, config: WsAgentConfig, project_root: Path) -> ToolRegistry:
    """Build the full v1 tool library."""
    state_paths = resolve_state_paths(config, project_root=project_root)
    tools = {
        "respond": Tool(
            spec=ToolSpec(
                name="respond",
                description="Finish the current turn with user-visible text.",
                input_schema={
                    "type": "object",
                    "properties": {"text": {"type": "string"}},
                    "required": ["text"],
                    "additionalProperties": False,
                },
            ),
            handler=respond,
        ),
        "bash": build_bash_tool(
            BashToolContext(
                project_root=project_root.resolve(strict=False),
                shell=config.shell,
                state_paths=state_paths,
            )
        ),
    }
    tools.update(
        build_file_tools(
            FileToolContext(
                project_root=project_root.resolve(strict=False),
                config=config.files,
            )
        )
    )
    return ToolRegistry(tools)


def build_active_tools(*, config: WsAgentConfig, project_root: Path) -> dict[str, Tool]:
    """Build and activate tools from ``ws_agent.active_tools``."""
    return build_default_tool_registry(config=config, project_root=project_root).activate(
        config.active_tools,
        shell_enabled=config.shell.enabled,
    )


def respond(arguments: object) -> RespondAction:
    """Terminal response tool."""
    if not isinstance(arguments, dict):
        raise ToolExecutionError("respond arguments must be an object")
    return RespondAction(required_str(arguments, "text"))
