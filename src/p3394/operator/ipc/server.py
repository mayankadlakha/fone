"""IPC server — line-delimited JSON over TCP loopback (Phase 11 §7).

The server binds ``127.0.0.1:0`` (the OS picks an ephemeral port) and writes
the chosen port to ``.p3394/ipc.port`` after bind. Per-connection: the server
reads one line, expects an ``auth`` op carrying the shared-secret token, then
reads one further op (or, for ``wait_for_inbound``, holds the connection open
until an envelope is delivered) and responds.

Five ops:
  - ``auth``              — handshake; closes without response on mismatch.
  - ``wait_for_inbound``  — dequeues from the inbound queue (FIFO across
                            authenticated subscribers).
  - ``reply``             — resolves a slot; daemon stamps correlation_id and
                            canonical_session_id (A5).
  - ``status``            — counters + uptime + URL.
  - ``shutdown``          — sets a global event; the daemon main loop drains
                            handlers and exits.

Plan: plan/phase-11-operator-loop.md §7 / A21.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Awaitable, Callable

from p3394.operator.ipc.auth import verify_token
from p3394.operator.ipc.protocol import (
    AuthRequest,
    AuthResponse,
    InboundDelivery,
    MalformedRequestResponse,
    OkResponse,
    ReplyOk,
    ReplyRequest,
    ReplyUnknown,
    ShutdownRequest,
    StatusRequest,
    StatusResponse,
    WaitForInboundRequest,
    decode_op,
    encode_line,
)
from p3394.umf import UmfEnvelope

__all__ = ["IpcServer", "ReplyDeliverer", "StatusProvider"]


ReplyDeliverer = Callable[[str, UmfEnvelope], Awaitable[bool]]
"""Async callback the daemon supplies — returns True if slot resolved, False otherwise."""

StatusProvider = Callable[[], StatusResponse]
"""Sync callback returning the current daemon status snapshot."""


class IpcServer:
    """Async TCP server speaking the line-delimited JSON IPC protocol.

    Lifecycle:
      - ``await server.start()`` — binds ``127.0.0.1:0``, returns.
      - ``server.port`` — the OS-chosen ephemeral port.
      - ``await server.serve_forever()`` — blocks until ``shutdown_event``
        fires (set by a ``shutdown`` op).
      - ``await server.stop()`` — close the listening socket; cancels in-flight
        connections.

    Concurrency model:
      - One ``asyncio.Queue`` for inbound envelope deliveries.
      - ``WaitingSlots`` is owned by the handler — the IPC server forwards
        ``reply`` ops to the handler's ``deliver_reply`` callback.
    """

    def __init__(
        self,
        *,
        token: str,
        inbound_queue: asyncio.Queue[InboundDelivery],
        deliver_reply: ReplyDeliverer,
        status_provider: StatusProvider,
        shutdown_event: asyncio.Event,
    ) -> None:
        self._token = token
        self._inbound_queue = inbound_queue
        self._deliver_reply = deliver_reply
        self._status_provider = status_provider
        self._shutdown_event = shutdown_event
        self._server: asyncio.base_events.Server | None = None
        self._port: int | None = None
        self._start_time: float = 0.0

    @property
    def port(self) -> int:
        if self._port is None:
            raise RuntimeError("IpcServer has not been started")
        return self._port

    @property
    def start_time(self) -> float:
        return self._start_time

    async def start(self) -> None:
        """Bind ``127.0.0.1:0`` and prepare to serve. Returns once bound."""
        self._server = await asyncio.start_server(
            self._handle_connection,
            host="127.0.0.1",
            port=0,
        )
        sockets = self._server.sockets or ()
        if not sockets:
            raise RuntimeError("IPC server failed to bind a socket")
        self._port = sockets[0].getsockname()[1]
        self._start_time = time.monotonic()

    async def serve_forever(self) -> None:
        """Run until the shutdown event is set."""
        if self._server is None:
            raise RuntimeError("IpcServer.start() must be called before serve_forever()")
        async with self._server:
            shutdown_task = asyncio.create_task(self._shutdown_event.wait())
            serve_task = asyncio.create_task(self._server.serve_forever())
            try:
                await asyncio.wait(
                    {shutdown_task, serve_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
            finally:
                shutdown_task.cancel()
                serve_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await shutdown_task
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await serve_task

    async def stop(self) -> None:
        """Close the listening socket. Idempotent."""
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()
            self._server = None

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Per-connection driver: auth-first, then one op (or wait_for_inbound)."""
        try:
            # First line MUST be an auth op carrying a matching token (A21).
            try:
                first_line = await reader.readline()
            except (ConnectionResetError, asyncio.IncompleteReadError):
                return
            if not first_line:
                return  # Connection closed before any line was sent.
            try:
                first = decode_op(first_line)
            except ValueError:
                return  # Close without response (no oracle on unauthed lines).
            if not isinstance(first, AuthRequest):
                return
            if not verify_token(first.token, self._token):
                return  # Token mismatch → close.
            # Auth succeeded — ack and proceed.
            writer.write(encode_line(AuthResponse()))
            await writer.drain()

            # Next line: one op (or wait_for_inbound which holds the connection).
            second_line = await reader.readline()
            if not second_line:
                return
            try:
                second = decode_op(second_line)
            except ValueError:
                writer.write(encode_line(MalformedRequestResponse()))
                await writer.drain()
                return

            if isinstance(second, WaitForInboundRequest):
                await self._handle_wait_for_inbound(writer)
            elif isinstance(second, ReplyRequest):
                await self._handle_reply(second, writer)
            elif isinstance(second, StatusRequest):
                await self._handle_status(writer)
            elif isinstance(second, ShutdownRequest):
                await self._handle_shutdown(writer)
            else:
                # Auth on an already-authenticated connection is malformed.
                writer.write(encode_line(MalformedRequestResponse()))
                await writer.drain()
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()

    async def _handle_wait_for_inbound(self, writer: asyncio.StreamWriter) -> None:
        """Pop one envelope from the queue and write it to the connection."""
        delivery = await self._inbound_queue.get()
        writer.write(encode_line(delivery))
        await writer.drain()

    async def _handle_reply(
        self,
        req: ReplyRequest,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Forward to the handler; reply ack with the slot-resolution outcome."""
        ok = await self._deliver_reply(req.message_id, req.envelope)
        response = ReplyOk() if ok else ReplyUnknown()
        writer.write(encode_line(response))
        await writer.drain()

    async def _handle_status(self, writer: asyncio.StreamWriter) -> None:
        """Snapshot daemon counters and write them to the connection."""
        snapshot: StatusResponse = self._status_provider()
        writer.write(encode_line(snapshot))
        await writer.drain()

    async def _handle_shutdown(self, writer: asyncio.StreamWriter) -> None:
        """Set the global shutdown event; the daemon main loop reaps the rest."""
        writer.write(encode_line(OkResponse()))
        await writer.drain()
        self._shutdown_event.set()
