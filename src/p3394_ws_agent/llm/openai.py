"""OpenAI adapter for the standalone workspace agent."""

from __future__ import annotations

import json

from p3394_ws_agent.llm.base import (
    Message,
    ProviderConfigurationError,
    ProviderResponseError,
    RespondAction,
    ToolCall,
    ToolSpec,
)

__all__ = ["OpenAILLMClient"]


class OpenAILLMClient:
    """Small adapter over the optional ``openai`` SDK."""

    def __init__(self, *, api_key: str, model: str) -> None:
        if not api_key:
            raise ProviderConfigurationError("OpenAI API key is required")
        try:
            from openai import OpenAI  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise ProviderConfigurationError("Install p3394[openai] to use OpenAI models") from exc
        self._client = OpenAI(api_key=api_key)
        self._model = model

    def complete(
        self,
        messages: list[Message],
        tools: list[ToolSpec],
        *,
        timeout_s: float,
    ) -> ToolCall | RespondAction:
        try:
            response = self._client.responses.create(
                model=self._model,
                input=[_openai_message(message) for message in messages],
                tools=[_openai_tool(tool) for tool in tools],
                timeout=timeout_s,
            )
        except Exception as exc:  # noqa: BLE001 - normalize optional SDK exceptions.
            raise ProviderResponseError(str(exc)) from exc
        return _normalize_response(response)


def _openai_message(message: Message) -> dict[str, str]:
    role = "user" if message.role == "tool" else message.role
    content = (
        message.content
        if message.role != "tool"
        else f"Observation from {message.name}: {message.content}"
    )
    return {"role": role, "content": content}


def _openai_tool(tool: ToolSpec) -> dict[str, object]:
    return {
        "type": "function",
        "name": tool.name,
        "description": tool.description,
        "parameters": tool.input_schema,
    }


def _normalize_response(response: object) -> ToolCall | RespondAction:
    output = list(getattr(response, "output", []) or [])
    calls = [item for item in output if getattr(item, "type", None) == "function_call"]
    messages = [item for item in output if getattr(item, "type", None) == "message"]
    if len(calls) > 1 or (calls and messages):
        raise ProviderResponseError("OpenAI response must contain exactly one action")
    if calls:
        call = calls[0]
        raw_arguments = getattr(call, "arguments", "{}")
        try:
            arguments = json.loads(raw_arguments)
        except json.JSONDecodeError as exc:
            raise ProviderResponseError("OpenAI tool arguments were not valid JSON") from exc
        if not isinstance(arguments, dict):
            raise ProviderResponseError("OpenAI tool arguments must be an object")
        return ToolCall(
            name=str(getattr(call, "name", "")),
            arguments=arguments,
            provider_call_id=str(getattr(call, "call_id", "")) or None,
        )
    output_text = getattr(response, "output_text", None)
    if output_text:
        return RespondAction(text=str(output_text))
    raise ProviderResponseError("OpenAI response was empty")
