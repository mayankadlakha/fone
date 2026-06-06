"""Redaction helpers for Arena public projections."""

from __future__ import annotations

from typing import Any

from p3394.arena.models import ArenaEvent, ArenaEventVisibility

__all__ = [
    "PRIVATE_REDACTED_VALUE",
    "redact_event_projection",
    "redact_private_payload_markers",
]

PRIVATE_REDACTED_VALUE = "[redacted]"
PRIVATE_EVENT_BODY: dict[str, bool] = {"redacted": True}
_SENSITIVE_KEYS = {
    "ciphertext",
    "key_ref",
    "nonce",
    "payload_ref",
    "private_payload_key_ref",
    "private_payload_ref",
}
_SENSITIVE_PREFIXES = (
    "arena-private-key:",
    "arena-private-payload:",
    "arena-private-command-key:",
    "arena-private-command-digest:",
)


def redact_event_projection(event: ArenaEvent) -> ArenaEvent:
    """Return the public-safe projection for one event stream row."""

    if event.visibility is not ArenaEventVisibility.PRIVATE:
        return event.model_copy(update={"body": redact_private_payload_markers(event.body)})
    return event.model_copy(
        update={
            "body": dict(PRIVATE_EVENT_BODY),
            "private_payload_ref": None,
            "private_payload_key_ref": None,
        }
    )


def redact_private_payload_markers(value: object) -> object:
    """Remove payload/key references from arbitrary public-facing structures."""

    if isinstance(value, dict):
        redacted: dict[Any, object] = {}
        for key, item in value.items():
            if str(key) in _SENSITIVE_KEYS:
                redacted[key] = PRIVATE_REDACTED_VALUE
            else:
                redacted[key] = redact_private_payload_markers(item)
        return redacted
    if isinstance(value, list):
        return [redact_private_payload_markers(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_private_payload_markers(item) for item in value)
    if isinstance(value, str) and value.startswith(_SENSITIVE_PREFIXES):
        return PRIVATE_REDACTED_VALUE
    return value
