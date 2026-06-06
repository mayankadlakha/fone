"""IPC wire protocol — line-delimited JSON over TCP loopback (Phase 11 §7).

Five ops total. Each op is a single self-contained JSON object on its own line
(terminated by ``\\n``). The protocol is internal and unversioned for v1 —
clients and daemon ship together from the same package (A12).

Connection contract: the FIRST line on every new TCP connection MUST be an
``auth`` op carrying the per-daemon shared-secret token (A21). On success the
daemon responds ``{"ok": true}`` and accepts subsequent ops; on mismatch the
daemon closes the connection without further response (no "wrong token"
oracle).

Plan: plan/phase-11-operator-loop.md §7 / A12 / A21.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from p3394.umf import UmfEnvelope

__all__ = [
    "AuthRequest",
    "AuthResponse",
    "InboundDelivery",
    "MalformedRequestResponse",
    "OkResponse",
    "ReplyOk",
    "ReplyRequest",
    "ReplyResponse",
    "ReplyUnknown",
    "ShutdownRequest",
    "StatusRequest",
    "StatusResponse",
    "WaitForInboundRequest",
    "decode_op",
    "encode_line",
]


# --- Requests (client → daemon) ---------------------------------------------


class AuthRequest(BaseModel):
    """First op on every connection. Carries the shared-secret token (A21)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    op: Literal["auth"] = "auth"
    token: str


class WaitForInboundRequest(BaseModel):
    """Subscribe for the next inbound envelope on the daemon's queue.

    Holds the connection open until an envelope is delivered. When multiple
    subscribers are connected, the daemon delivers FIFO (A4 / §7.2).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    op: Literal["wait_for_inbound"] = "wait_for_inbound"


class ReplyRequest(BaseModel):
    """Submit a reply for a specific inbound message-id (A5)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    op: Literal["reply"] = "reply"
    message_id: str
    envelope: UmfEnvelope


class StatusRequest(BaseModel):
    """Query daemon counters: waiting slots, queued envelopes, uptime, URL."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    op: Literal["status"] = "status"


class ShutdownRequest(BaseModel):
    """Graceful shutdown — drain in-flight handlers, exit cleanly (§6.5)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    op: Literal["shutdown"] = "shutdown"


# --- Responses (daemon → client) --------------------------------------------


class AuthResponse(BaseModel):
    """Auth-handshake response. ``{"ok": true}`` means proceed."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ok: Literal[True] = True


class OkResponse(BaseModel):
    """Generic success ack used by ``reply`` and ``shutdown``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ok: Literal[True] = True


class ReplyOk(BaseModel):
    """``reply`` ack — slot was found and reply was delivered."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ok: Literal[True] = True


class ReplyUnknown(BaseModel):
    """``reply`` ack — slot was not found (already replied or timed out)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ok: Literal[False] = False
    error: Literal["unknown_message_id"] = "unknown_message_id"


ReplyResponse = ReplyOk | ReplyUnknown


class InboundDelivery(BaseModel):
    """``wait_for_inbound`` payload — one envelope handed to a subscriber."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    message_id: str
    canonical_session_id: str | None
    envelope: UmfEnvelope


class StatusResponse(BaseModel):
    """``status`` payload — daemon counters and URL."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    waiting_count: int
    queued_count: int
    url: str
    uptime_s: int


class MalformedRequestResponse(BaseModel):
    """Daemon → client error for a malformed line on an authenticated connection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ok: Literal[False] = False
    error: Literal["malformed_request"] = "malformed_request"


# --- Codec helpers ----------------------------------------------------------


_OP_REGISTRY: dict[str, type[BaseModel]] = {
    "auth": AuthRequest,
    "wait_for_inbound": WaitForInboundRequest,
    "reply": ReplyRequest,
    "status": StatusRequest,
    "shutdown": ShutdownRequest,
}


def encode_line(model: BaseModel) -> bytes:
    """Encode *model* as a single line of JSON (UTF-8) terminated by ``\\n``."""
    return model.model_dump_json().encode("utf-8") + b"\n"


def decode_op(line: bytes | str) -> BaseModel:
    """Decode a single line into the matching request model.

    Raises ``ValueError`` if the line is not JSON, not a mapping, lacks a
    recognised ``op`` field, or fails the model's pydantic validation. The
    daemon translates this into ``MalformedRequestResponse`` (or — for an
    unauthenticated connection — close-without-response per A21).
    """
    if isinstance(line, bytes):
        text = line.decode("utf-8", errors="strict").rstrip("\n")
    else:
        text = line.rstrip("\n")
    import json

    try:
        raw: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"IPC line is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"IPC line must be a JSON object, got {type(raw).__name__}")
    op = raw.get("op")
    if not isinstance(op, str):
        raise ValueError("IPC line missing 'op' field")
    model_cls = _OP_REGISTRY.get(op)
    if model_cls is None:
        raise ValueError(f"Unknown IPC op: {op!r}")
    return model_cls.model_validate(raw)
