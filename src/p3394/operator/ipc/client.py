"""IPC client — line-delimited JSON over TCP loopback (Phase 11 §7).

Thin async client used by ``available``, ``reply``, ``status``, and
``shutdown`` CLI verbs. Reads ``.p3394/ipc.port`` and ``.p3394/ipc.token``,
opens a TCP connection to ``127.0.0.1:<port>``, sends an ``auth`` op with the
token as the first line, then sends one further op and reads the response.

For ``wait_for_inbound`` the client holds the connection open until the
daemon delivers an envelope.

Plan: plan/phase-11-operator-loop.md §7 / A21.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Any

from p3394.operator.ipc.protocol import (
    AuthRequest,
    InboundDelivery,
    ReplyOk,
    ReplyRequest,
    ReplyResponse,
    ReplyUnknown,
    ShutdownRequest,
    StatusRequest,
    StatusResponse,
    WaitForInboundRequest,
    encode_line,
)
from p3394.operator.state_dir import StateDirLayout
from p3394.umf import UmfEnvelope

__all__ = ["IpcAuthError", "IpcClient", "IpcConnectionError", "IpcProtocolError"]


class IpcConnectionError(RuntimeError):
    """Raised when the daemon's IPC port is unreachable."""


class IpcAuthError(RuntimeError):
    """Raised when the daemon closes the connection during the auth handshake."""


class IpcProtocolError(RuntimeError):
    """Raised on malformed or unexpected daemon responses."""


class IpcClient:
    """Async IPC client for the operator-loop daemon.

    Reads port + token from a ``StateDirLayout`` (or explicit overrides) and
    speaks the protocol defined in ``protocol.py``. Each method opens a fresh
    TCP connection — the protocol's per-connection auth handshake makes
    connection reuse value-free for v1.
    """

    def __init__(
        self,
        layout: StateDirLayout,
        *,
        port: int | None = None,
        token: str | None = None,
    ) -> None:
        self._layout = layout
        self._port_override = port
        self._token_override = token

    # --- Public API ---------------------------------------------------------

    async def wait_for_inbound(self) -> InboundDelivery:
        """Block until the daemon delivers one envelope.

        Returns the ``InboundDelivery`` payload. Raises ``IpcConnectionError``
        if the daemon is unreachable, ``IpcAuthError`` if the token is wrong.
        """
        reader, writer = await self._open_authed()
        try:
            writer.write(encode_line(WaitForInboundRequest()))
            await writer.drain()
            line = await reader.readline()
            if not line:
                raise IpcProtocolError(
                    "IPC daemon closed the connection before delivering an envelope"
                )
            return InboundDelivery.model_validate_json(line)
        finally:
            await self._close(writer)

    async def reply(self, message_id: str, envelope: UmfEnvelope) -> ReplyResponse:
        """Submit a reply for *message_id*.

        Returns ``ReplyOk()`` on success, ``ReplyUnknown()`` if the daemon
        had no matching slot (already replied or timed out).
        """
        reader, writer = await self._open_authed()
        try:
            writer.write(encode_line(ReplyRequest(message_id=message_id, envelope=envelope)))
            await writer.drain()
            line = await reader.readline()
            if not line:
                raise IpcProtocolError("IPC daemon closed the connection mid-reply")
            payload = json.loads(line.decode("utf-8"))
            if not isinstance(payload, dict):
                raise IpcProtocolError(f"Unexpected reply payload: {payload!r}")
            data: dict[str, Any] = payload
            if data.get("ok") is True:
                return ReplyOk()
            if data.get("ok") is False and data.get("error") == "unknown_message_id":
                return ReplyUnknown()
            raise IpcProtocolError(f"Unexpected reply payload: {data!r}")
        finally:
            await self._close(writer)

    async def status(self) -> StatusResponse:
        """Query the daemon's counters + uptime + URL."""
        reader, writer = await self._open_authed()
        try:
            writer.write(encode_line(StatusRequest()))
            await writer.drain()
            line = await reader.readline()
            if not line:
                raise IpcProtocolError("IPC daemon closed the connection mid-status")
            return StatusResponse.model_validate_json(line)
        finally:
            await self._close(writer)

    async def shutdown(self) -> None:
        """Send a graceful shutdown op. Returns once the daemon acks."""
        reader, writer = await self._open_authed()
        try:
            writer.write(encode_line(ShutdownRequest()))
            await writer.drain()
            line = await reader.readline()
            if not line:
                raise IpcProtocolError("IPC daemon closed the connection mid-shutdown")
            payload = json.loads(line.decode("utf-8"))
            if not isinstance(payload, dict) or payload.get("ok") is not True:
                raise IpcProtocolError(f"Unexpected shutdown ack: {payload!r}")
        finally:
            await self._close(writer)

    # --- Internals ----------------------------------------------------------

    def _resolve_port(self) -> int:
        if self._port_override is not None:
            return self._port_override
        port_file: Path = self._layout.ipc_port
        if not port_file.exists():
            raise IpcConnectionError(
                f"IPC port file not found: {port_file}. Daemon may not be running."
            )
        try:
            return int(port_file.read_text(encoding="utf-8").strip())
        except (OSError, ValueError) as exc:
            raise IpcConnectionError(
                f"IPC port file {port_file} is unreadable or malformed: {exc}"
            ) from exc

    def _resolve_token(self) -> str:
        if self._token_override is not None:
            return self._token_override
        token_file: Path = self._layout.ipc_token
        if not token_file.exists():
            raise IpcConnectionError(
                f"IPC token file not found: {token_file}. Daemon may not be running."
            )
        try:
            return token_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise IpcConnectionError(f"IPC token file {token_file} unreadable: {exc}") from exc

    async def _open_authed(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Open a connection and complete the auth handshake."""
        port = self._resolve_port()
        token = self._resolve_token()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
        except (ConnectionRefusedError, OSError) as exc:
            raise IpcConnectionError(
                f"Failed to connect to IPC server at 127.0.0.1:{port}: {exc}"
            ) from exc
        writer.write(encode_line(AuthRequest(token=token)))
        try:
            await writer.drain()
            ack = await reader.readline()
        except (ConnectionResetError, OSError) as exc:
            await self._close(writer)
            raise IpcAuthError(
                f"IPC daemon closed the connection during auth handshake: {exc}"
            ) from exc
        if not ack:
            await self._close(writer)
            raise IpcAuthError(
                "IPC daemon closed the connection during auth handshake (token may be wrong)"
            )
        try:
            payload = json.loads(ack.decode("utf-8"))
        except json.JSONDecodeError as exc:
            await self._close(writer)
            raise IpcProtocolError(f"Malformed auth ack from daemon: {exc}") from exc
        if not isinstance(payload, dict) or payload.get("ok") is not True:
            await self._close(writer)
            raise IpcAuthError(f"Unexpected auth ack from daemon: {payload!r}")
        return reader, writer

    @staticmethod
    async def _close(writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            writer.close()
            await writer.wait_closed()
