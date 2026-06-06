"""Anthropic adapter for the standalone workspace agent."""

from __future__ import annotations

import json
from collections.abc import Sequence

from p3394_ws_agent.llm.base import (
    Message,
    ProviderConfigurationError,
    ProviderResponseError,
    RespondAction,
    ToolCall,
    ToolSpec,
)

__all__ = ["AnthropicLLMClient"]


class AnthropicLLMClient:
    """Small adapter over the optional ``anthropic`` SDK."""

    def __init__(self, *, api_key: str, model: str) -> None:
        if not api_key:
            raise ProviderConfigurationError("Anthropic API key is required")
        try:
            from anthropic import Anthropic  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise ProviderConfigurationError(
                "Install p3394[anthropic] to use Anthropic models"
            ) from exc
        self._client = Anthropic(api_key=api_key)
        self._model = model

    def complete(
        self,
        messages: list[Message],
        tools: list[ToolSpec],
        *,
        timeout_s: float,
    ) -> ToolCall | RespondAction:
        system, provider_messages = _split_system(messages)
        try:
            response = self._client.messages.create(
                model=self._model,
                max_tokens=1024,
                system=system,
                messages=provider_messages,
                tools=[_anthropic_tool(tool) for tool in tools],
                timeout=timeout_s,
            )
        except Exception as exc:  # noqa: BLE001 - normalize optional SDK exceptions.
            raise ProviderResponseError(str(exc)) from exc
        return _normalize_response(response)


def _split_system(messages: Sequence[Message]) -> tuple[str, list[dict[str, str]]]:
    system_parts: list[str] = []
    rest: list[dict[str, str]] = []
    for message in messages:
        if message.role == "system":
            system_parts.append(message.content)
        elif message.role in {"user", "assistant"}:
            rest.append({"role": message.role, "content": message.content})
        elif message.role == "tool":
            rest.append(
                {
                    "role": "user",
                    "content": f"Observation from {message.name}: {message.content}",
                }
            )
    return "\n\n".join(system_parts), rest


def _anthropic_tool(tool: ToolSpec) -> dict[str, object]:
    return {
        "name": tool.name,
        "description": tool.description,
        "input_schema": tool.input_schema,
    }


def _normalize_response(response: object) -> ToolCall | RespondAction:
    blocks = list(getattr(response, "content", []) or [])
    tool_blocks = [block for block in blocks if getattr(block, "type", None) == "tool_use"]
    text_blocks = [
        getattr(block, "text", "") for block in blocks if getattr(block, "type", None) == "text"
    ]
    text = "\n".join(part for part in text_blocks if part).strip()
    if len(tool_blocks) > 1 or (tool_blocks and text):
        raise ProviderResponseError("Anthropic response must contain exactly one action")
    if tool_blocks:
        block = tool_blocks[0]
        arguments = getattr(block, "input", None)
        if not isinstance(arguments, dict):
            raise ProviderResponseError("Anthropic tool input must be an object")
        return ToolCall(
            name=str(getattr(block, "name", "")),
            arguments=arguments,
            provider_call_id=str(getattr(block, "id", "")) or None,
        )
    if text:
        try:
            decoded = json.loads(text)
        except json.JSONDecodeError:
            return RespondAction(text=text)
        if isinstance(decoded, dict) and decoded.get("tool") == "respond":
            response_text = decoded.get("text")
            if isinstance(response_text, str):
                return RespondAction(text=response_text)
    raise ProviderResponseError("Anthropic response was empty")
