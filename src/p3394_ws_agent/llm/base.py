"""Provider-neutral LLM protocol for the standalone workspace agent."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Literal, Protocol

__all__ = [
    "LLMClient",
    "LLMError",
    "MalformedProviderResponse",
    "Message",
    "ProviderAuthError",
    "ProviderAction",
    "ProviderConfigurationError",
    "ProviderRateLimitError",
    "ProviderResponseError",
    "ProviderTimeoutError",
    "RespondAction",
    "ToolCall",
    "ToolExecutionError",
    "ToolPolicyViolation",
    "ToolSpec",
    "normalize_provider_action",
    "redact",
]


@dataclass(frozen=True)
class Message:
    """Provider-neutral conversation message."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str
    name: str | None = None


@dataclass(frozen=True)
class ToolSpec:
    """Provider-neutral structured tool declaration."""

    name: str
    description: str
    input_schema: dict[str, object]


@dataclass(frozen=True)
class ToolCall:
    """A normalized provider request to call one tool."""

    name: str
    arguments: dict[str, object]
    provider_call_id: str | None = None


@dataclass(frozen=True)
class RespondAction:
    """Terminal model action returned to the user."""

    text: str


type ProviderAction = ToolCall | RespondAction


class LLMClient(Protocol):
    """Minimal interface implemented by provider adapters and test fakes."""

    def complete(
        self,
        messages: list[Message],
        tools: list[ToolSpec],
        *,
        timeout_s: float,
    ) -> ProviderAction:
        """Return exactly one structured tool call or final response."""


class LLMError(RuntimeError):
    """Base class for workspace-agent runtime failures."""


class ProviderConfigurationError(LLMError):
    """Provider SDK or credentials are missing or invalid."""


class ProviderTimeoutError(LLMError):
    """Provider call exceeded the configured timeout."""


class ProviderRateLimitError(LLMError):
    """Provider reported rate limiting."""


class ProviderAuthError(LLMError):
    """Provider rejected authentication."""


class ProviderResponseError(LLMError):
    """Provider returned an unsupported or malformed response."""


class MalformedProviderResponse(ProviderResponseError):
    """Provider returned no action, multiple actions, or unsupported action data."""


class ToolPolicyViolation(LLMError):
    """A requested tool call was denied by policy."""


class ToolExecutionError(LLMError):
    """A tool failed after passing policy."""


_REDACTION_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9][A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{8,}\b"),
    re.compile(
        r"(?i)\b(OPENAI_API_KEY|ANTHROPIC_API_KEY|P3394_SEAL_PASSPHRASE|"
        r"P3394_SERVER_SECRET)\s*=\s*[^\s]+"
    ),
    re.compile(r"(?i)\b(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/=\-]+"),
    re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=\-]+"),
    re.compile(r"(?i)(--lease-id\s+)[A-Za-z0-9._~:/=\-]+"),
    re.compile(r'(?i)("lease[_-]?token"\s*:\s*")[^"]+(")'),
    re.compile(r'(?i)("lease[_-]?id"\s*:\s*")[^"]+(")'),
    re.compile(r'(?i)("private[_-]?payload"\s*:\s*")[^"]+(")'),
    re.compile(r"(?i)(private[_-]?payload\s*=\s*)[^\s]+"),
)


def normalize_provider_action(value: object) -> ProviderAction:
    """Normalize and validate a provider adapter result into exactly one action."""
    if isinstance(value, ToolCall | RespondAction):
        return value
    if isinstance(value, list | tuple):
        if len(value) != 1:
            raise MalformedProviderResponse(
                f"provider returned {len(value)} actions; expected exactly one"
            )
        return normalize_provider_action(value[0])
    raise MalformedProviderResponse(
        f"provider returned unsupported action type: {type(value).__name__}"
    )


def redact(
    text: str,
    *,
    replacement: str = "[REDACTED]",
    private_values: Iterable[str] = (),
) -> str:
    """Best-effort redaction for secrets, bearer tokens, leases, and private payloads."""
    redacted = text
    for value in private_values:
        if value:
            redacted = redacted.replace(value, replacement)
    for pattern in _REDACTION_PATTERNS:
        redacted = pattern.sub(_substitute_redaction(replacement), redacted)
    return redacted


def _substitute_redaction(replacement: str) -> Callable[[re.Match[str]], str]:
    def substitute(match: re.Match[str]) -> str:
        if match.lastindex == 2:
            return f"{match.group(1)}{replacement}{match.group(2)}"
        if match.lastindex == 1:
            return f"{match.group(1)}{replacement}"
        return replacement

    return substitute
