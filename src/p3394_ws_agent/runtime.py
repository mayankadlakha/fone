"""Terminal-session runtime helpers for ``ws-agent``."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from p3394_ws_agent.llm.base import LLMClient, Message, redact
from p3394_ws_agent.loop import LoopConfig, LoopResult, ReActLoop
from p3394_ws_agent.tools.base import Tool

__all__ = [
    "AgentSession",
    "TranscriptSummary",
    "format_turn_output",
    "summarize_transcript",
]


@dataclass
class TranscriptSummary:
    """Small display-oriented view of the in-process transcript."""

    count: int
    lines: list[str]


@dataclass
class AgentSession:
    """Process-local conversation state shared across terminal prompts."""

    llm: LLMClient
    tools: dict[str, Tool]
    loop_config: LoopConfig
    transcript: list[Message] = field(default_factory=list)

    def ask(self, prompt: str) -> LoopResult:
        """Run one prompt while preserving earlier in-process messages."""
        loop = ReActLoop(llm=self.llm, tools=self.tools, config=self.loop_config)
        result = loop.run(prompt, prior_messages=list(self.transcript))
        self.transcript.extend(result.new_messages)
        return result

    def clear(self) -> None:
        """Drop all in-process transcript messages."""
        self.transcript.clear()


def summarize_transcript(messages: list[Message], *, limit: int = 10) -> TranscriptSummary:
    """Return a bounded, redacted transcript summary."""
    shown = messages[-limit:]
    lines: list[str] = []
    hidden = len(messages) - len(shown)
    if hidden > 0:
        lines.append(f"... {hidden} earlier message(s) omitted")
    for message in shown:
        name = f":{message.name}" if message.name else ""
        content = _compact(redact(message.content), max_chars=240)
        lines.append(f"{message.role}{name}: {content}")
    return TranscriptSummary(count=len(messages), lines=lines)


def format_turn_output(result: LoopResult, *, include_observations: bool = True) -> str:
    """Render one turn without exposing raw provider secrets."""
    lines: list[str] = []
    if include_observations:
        for message in result.new_messages:
            if message.role == "tool":
                lines.append(f"[tool:{message.name or 'unknown'}] {_tool_preview(message.content)}")
    lines.append(redact(result.text))
    return "\n".join(line for line in lines if line)


def _tool_preview(content: str) -> str:
    redacted = redact(content)
    try:
        payload = json.loads(redacted)
    except json.JSONDecodeError:
        return _compact(redacted, max_chars=500)
    if isinstance(payload, dict):
        body = payload.get("content")
        if isinstance(body, str):
            return _compact(body, max_chars=500)
    return _compact(redacted, max_chars=500)


def _compact(text: str, *, max_chars: int) -> str:
    one_line = " ".join(text.split())
    if len(one_line) <= max_chars:
        return one_line
    return one_line[: max_chars - 12].rstrip() + " [truncated]"
