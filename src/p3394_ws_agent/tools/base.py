"""Provider-neutral tool protocol and schema validation for workspace-agent tools."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from p3394_ws_agent.llm.base import RespondAction, ToolExecutionError, ToolSpec

__all__ = [
    "Tool",
    "ToolHandler",
    "ToolRegistry",
    "ToolResult",
    "build_observation",
    "required_str",
]


type ToolHandler = Callable[[Mapping[str, object]], "ToolResult | RespondAction"]


@dataclass(frozen=True)
class ToolResult:
    """Result returned to the model as a tool observation."""

    content: str
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""


@dataclass(frozen=True)
class Tool:
    """A structured tool exposed to the ReAct loop."""

    spec: ToolSpec
    handler: ToolHandler

    def run(self, arguments: Mapping[str, object]) -> ToolResult | RespondAction:
        validate_tool_arguments(self.spec, arguments)
        return self.handler(arguments)


class ToolRegistry:
    """Available tool library with validated active-tool selection."""

    def __init__(self, tools: Mapping[str, Tool]) -> None:
        self._tools = dict(tools)

    @property
    def available(self) -> dict[str, Tool]:
        """Return all known tools keyed by name."""
        return dict(self._tools)

    def activate(self, names: tuple[str, ...], *, shell_enabled: bool) -> dict[str, Tool]:
        """Return active tools, failing clearly for unknown or disabled tools."""
        active: dict[str, Tool] = {}
        unknown = [name for name in names if name not in self._tools]
        if unknown:
            raise ToolExecutionError(f"unknown active tool(s): {', '.join(unknown)}")
        if "bash" in names and not shell_enabled:
            raise ToolExecutionError("active tool 'bash' requires shell.enabled=true")
        for name in names:
            active[name] = self._tools[name]
        return active


def validate_tool_arguments(spec: ToolSpec, arguments: Mapping[str, object]) -> None:
    """Validate the JSON-schema subset used by first-party tool declarations."""
    schema = spec.input_schema
    if schema.get("type") != "object":
        raise ToolExecutionError(f"{spec.name} has invalid input schema: type must be object")
    properties = schema.get("properties", {})
    if not isinstance(properties, dict):
        raise ToolExecutionError(f"{spec.name} has invalid input schema: properties must be object")
    required = schema.get("required", ())
    if not isinstance(required, list | tuple):
        raise ToolExecutionError(f"{spec.name} has invalid input schema: required must be a list")
    missing = [name for name in required if name not in arguments]
    if missing:
        raise ToolExecutionError(f"{spec.name} missing required argument(s): {', '.join(missing)}")
    if schema.get("additionalProperties") is False:
        extra = [name for name in arguments if name not in properties]
        if extra:
            raise ToolExecutionError(f"{spec.name} got unexpected argument(s): {', '.join(extra)}")
    for name, value in arguments.items():
        field_schema = properties.get(name)
        if not isinstance(field_schema, dict):
            continue
        _validate_type(spec.name, name, value, field_schema)


def build_observation(
    *,
    tool: str,
    source_type: str,
    source: str,
    content: str,
    private: bool = False,
    metadata: Mapping[str, object] | None = None,
) -> str:
    """Wrap untrusted tool output as data before it returns to the model."""
    envelope: dict[str, object] = {
        "type": "tool_observation",
        "tool": tool,
        "source_type": source_type,
        "source": source,
        "trusted": False,
        "private": private,
        "content": content,
    }
    if metadata:
        envelope["metadata"] = dict(metadata)
    return json.dumps(envelope, ensure_ascii=False, sort_keys=True)


def required_str(arguments: Mapping[str, object], key: str) -> str:
    """Return a required non-empty string argument."""
    value = arguments.get(key)
    if not isinstance(value, str) or not value:
        raise ToolExecutionError(f"{key} must be a non-empty string")
    return value


def _validate_type(tool: str, name: str, value: object, schema: Mapping[str, object]) -> None:
    expected = schema.get("type")
    if expected is None:
        return
    if isinstance(expected, list):
        if any(_matches_type(value, item) for item in expected if isinstance(item, str)):
            return
        raise ToolExecutionError(f"{tool}.{name} has invalid type")
    if isinstance(expected, str) and not _matches_type(value, expected):
        raise ToolExecutionError(f"{tool}.{name} must be {expected}")


def _matches_type(value: object, expected: str) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, int | float) and not isinstance(value, bool)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "null":
        return value is None
    return True
