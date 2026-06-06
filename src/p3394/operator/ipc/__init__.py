"""IPC layer for the operator-loop daemon (Phase 11 §7 / A12 / A21).

Line-delimited JSON over TCP loopback, with a mandatory token-based ``auth``
handshake as the first op on every connection.

Plan: plan/phase-11-operator-loop.md §7.
"""

from __future__ import annotations

from p3394.operator.ipc.auth import (
    TOKEN_HEX_LENGTH,
    TOKEN_NUM_BYTES,
    generate_token,
    read_token,
    verify_token,
    write_token,
)
from p3394.operator.ipc.client import (
    IpcAuthError,
    IpcClient,
    IpcConnectionError,
    IpcProtocolError,
)
from p3394.operator.ipc.protocol import (
    AuthRequest,
    AuthResponse,
    InboundDelivery,
    MalformedRequestResponse,
    OkResponse,
    ReplyOk,
    ReplyRequest,
    ReplyResponse,
    ReplyUnknown,
    ShutdownRequest,
    StatusRequest,
    StatusResponse,
    WaitForInboundRequest,
    decode_op,
    encode_line,
)
from p3394.operator.ipc.server import IpcServer, ReplyDeliverer, StatusProvider

__all__ = [
    "AuthRequest",
    "AuthResponse",
    "InboundDelivery",
    "IpcAuthError",
    "IpcClient",
    "IpcConnectionError",
    "IpcProtocolError",
    "IpcServer",
    "MalformedRequestResponse",
    "OkResponse",
    "ReplyDeliverer",
    "ReplyOk",
    "ReplyRequest",
    "ReplyResponse",
    "ReplyUnknown",
    "ShutdownRequest",
    "StatusProvider",
    "StatusRequest",
    "StatusResponse",
    "TOKEN_HEX_LENGTH",
    "TOKEN_NUM_BYTES",
    "WaitForInboundRequest",
    "decode_op",
    "encode_line",
    "generate_token",
    "read_token",
    "verify_token",
    "write_token",
]
