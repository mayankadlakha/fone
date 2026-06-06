"""Bounded structured ReAct loop for the standalone workspace agent."""

from __future__ import annotations

from dataclasses import dataclass, field

from p3394_ws_agent.llm.base import (
    LLMClient,
    Message,
    ProviderResponseError,
    RespondAction,
    ToolCall,
    ToolExecutionError,
    normalize_provider_action,
    redact,
)
from p3394_ws_agent.tools.base import Tool, ToolResult

__all__ = [
    "LoopConfig",
    "LoopResult",
    "ReActLoop",
    "extract_user_text",
    "run_react_loop",
]


@dataclass(frozen=True)
class LoopConfig:
    """Runtime limits for one structured ReAct turn."""

    system_prompt: str
    max_iterations: int = 6
    provider_timeout_s: float = 60.0


@dataclass(frozen=True)
class LoopResult:
    """Final output and transcript from one ReAct turn."""

    text: str
    messages: list[Message] = field(default_factory=list)
    new_messages: list[Message] = field(default_factory=list)
    iterations: int = 0


class ReActLoop:
    """Small fakeable ReAct loop around an ``LLMClient`` and structured tools."""

    def __init__(
        self,
        *,
        llm: LLMClient,
        tools: dict[str, Tool] | None = None,
        config: LoopConfig,
    ) -> None:
        if config.max_iterations < 1:
            raise ValueError("max_iterations must be at least 1")
        self._llm = llm
        self._tools = tools or {}
        self._config = config

    def run(self, inbound: object, *, prior_messages: list[Message] | None = None) -> LoopResult:
        """Run one bounded turn and return the terminal response text."""
        messages = [
            Message("system", self._config.system_prompt),
            *(prior_messages or []),
            Message("user", extract_user_text(inbound)),
        ]
        new_start = len(messages) - 1
        tool_specs = [tool.spec for tool in self._tools.values()]

        for iteration in range(1, self._config.max_iterations + 1):
            action = normalize_provider_action(
                self._llm.complete(
                    messages,
                    tool_specs,
                    timeout_s=self._config.provider_timeout_s,
                )
            )
            if isinstance(action, RespondAction):
                messages.append(Message("assistant", action.text))
                return LoopResult(
                    action.text,
                    list(messages),
                    list(messages[new_start:]),
                    iteration,
                )
            _validate_tool_call(action)
            observation = self._execute_tool(action)
            messages.append(Message("assistant", _describe_tool_call(action)))
            if isinstance(observation, RespondAction):
                messages.append(Message("assistant", observation.text))
                return LoopResult(
                    observation.text,
                    list(messages),
                    list(messages[new_start:]),
                    iteration,
                )
            messages.append(Message("tool", observation.content, name=action.name))

        raise ProviderResponseError(
            f"LLM did not call respond within {self._config.max_iterations} iterations"
        )

    def _execute_tool(self, call: ToolCall) -> ToolResult | RespondAction:
        tool = self._tools.get(call.name)
        if tool is None:
            raise ProviderResponseError(f"unknown tool requested by provider: {call.name}")
        try:
            return tool.run(call.arguments)
        except ToolExecutionError:
            raise
        except Exception as exc:  # noqa: BLE001 - normalize arbitrary custom tools.
            raise ToolExecutionError(f"{call.name} failed: {exc}") from exc


def run_react_loop(
    *,
    llm: LLMClient,
    inbound: object,
    system_prompt: str,
    tools: dict[str, Tool] | None = None,
    prior_messages: list[Message] | None = None,
    max_iterations: int = 6,
    provider_timeout_s: float = 60.0,
) -> LoopResult:
    """Convenience wrapper for callers that do not need a reusable loop object."""
    loop = ReActLoop(
        llm=llm,
        tools=tools,
        config=LoopConfig(
            system_prompt=system_prompt,
            max_iterations=max_iterations,
            provider_timeout_s=provider_timeout_s,
        ),
    )
    return loop.run(inbound, prior_messages=prior_messages)


def extract_user_text(inbound: object) -> str:
    """Extract a pragmatic text prompt from a dict, model, object, or string."""
    if isinstance(inbound, str):
        return inbound
    if isinstance(inbound, dict):
        for key in ("text", "prompt", "message", "content", "body"):
            value = inbound.get(key)
            if isinstance(value, str):
                return value
        return str(inbound)
    for attr in ("text", "prompt", "message", "content", "body"):
        value = getattr(inbound, attr, None)
        if isinstance(value, str):
            return value
    model_dump = getattr(inbound, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump()
        if isinstance(dumped, dict):
            return extract_user_text(dumped)
    return str(inbound)


def _describe_tool_call(call: ToolCall) -> str:
    return redact(f"Tool call: {call.name}({call.arguments})")


def _validate_tool_call(call: ToolCall) -> None:
    if not call.name.strip():
        raise ProviderResponseError("provider returned a tool call with a blank name")
    if not isinstance(call.arguments, dict):
        raise ProviderResponseError("provider returned malformed tool arguments")
