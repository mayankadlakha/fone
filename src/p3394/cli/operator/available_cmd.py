"""``fone available`` (Phase 11 §6.7).

Thin client. Auto-starts the daemon (A2) with a loud stderr banner if no
daemon is running. Reads ``.p3394/ipc.port`` + ``.p3394/ipc.token``, opens a
TCP connection to ``127.0.0.1:<port>``, sends ``auth`` then
``wait_for_inbound``, blocks until the daemon delivers an envelope, and
pretty-prints it to stdout.

With ``--timeout``, exits 124 if no envelope arrives within that window.

Plan: plan/phase-11-operator-loop.md §6.7 / A2 / A14.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

from p3394.cli.operator.lifecycle_cmd import (
    _spawn_daemon,
    _tail_log,
    _wait_for_runtime_files,
)
from p3394.operator.ipc.client import (
    IpcAuthError,
    IpcClient,
    IpcConnectionError,
    IpcProtocolError,
)
from p3394.operator.ipc.protocol import InboundDelivery
from p3394.operator.pid import clean_stale, read_pid
from p3394.operator.state_dir import StateDirLayout, ensure_state_dir

__all__ = ["register"]


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    """Register ``available`` onto the top-level subparsers."""
    parser = subparsers.add_parser(
        "available",
        help="Block until the daemon delivers an inbound envelope.",
        description=(
            "Subscribe to the operator-loop daemon and block until it "
            "delivers the next inbound envelope, then print the envelope as "
            "JSON to stdout (with '# message_id' and '# canonical_session_id' "
            "comment lines so the slot identity can be passed to "
            "'fone reply').\n\n"
            "Auto-starts the daemon with a stderr banner if it is not "
            "already running.\n\n"
            "Exit codes:\n"
            "  0   Envelope delivered (printed as JSON to stdout).\n"
            "  1   General error (no active manifest, IPC failure).\n"
            "  124 --timeout elapsed without delivery."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        metavar="SECONDS",
        help=("Exit 124 if no envelope arrives within SECONDS. Default: block indefinitely."),
    )
    parser.set_defaults(func=cmd_available)


def cmd_available(args: argparse.Namespace) -> int:
    """Implementation for ``fone available``."""
    layout = ensure_state_dir(Path.cwd())
    if not layout.active_yaml.exists():
        print(
            "No active manifest. Use 'fone manifest load <path>' to load one.",
            file=sys.stderr,
        )
        return 1

    pid = clean_stale(layout.server_pid)
    if pid is None and not _auto_start(layout):
        return 1

    client = IpcClient(layout)
    try:
        if args.timeout is None:
            delivery = asyncio.run(client.wait_for_inbound())
        else:
            delivery = asyncio.run(_wait_with_timeout(client, args.timeout))
    except _AvailableTimeout:
        print(
            f"Timed out waiting for inbound after {args.timeout} seconds.",
            file=sys.stderr,
        )
        return 124
    except (IpcConnectionError, IpcAuthError, IpcProtocolError) as exc:
        print(f"available: IPC failure: {exc}", file=sys.stderr)
        return 1

    # Pretty-print: ``# message_id`` and ``# canonical_session_id`` comments,
    # then the envelope JSON. The comments make the slot identity easy for
    # the operator (and Claude Code) to extract.
    print(f"# message_id: {delivery.message_id}")
    print(f"# canonical_session_id: {delivery.canonical_session_id}")
    payload = delivery.envelope.model_dump(mode="json")
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


class _AvailableTimeout(RuntimeError):
    """Internal sentinel raised when ``--timeout`` elapses."""


async def _wait_with_timeout(client: IpcClient, timeout: float) -> InboundDelivery:
    try:
        return await asyncio.wait_for(client.wait_for_inbound(), timeout=timeout)
    except TimeoutError as exc:
        raise _AvailableTimeout from exc


def _auto_start(layout: StateDirLayout) -> bool:
    """Auto-start the daemon with a loud stderr banner (A2). Returns True on success."""
    print(
        "[available] No daemon running — auto-starting one.",
        file=sys.stderr,
    )
    args = argparse.Namespace(
        host="127.0.0.1",
        port=8080,
        public_url=None,
        enable_elevation=False,
    )
    daemon_pid = _spawn_daemon(layout, args)
    deadline = time.monotonic() + 5.0
    if not _wait_for_runtime_files(layout, deadline=deadline):
        _tail_log(layout)
        try:
            import psutil

            psutil.Process(daemon_pid).kill()
        except Exception:  # pragma: no cover — best-effort kill
            pass
        print(
            "[available] Daemon failed to start within 5 seconds. "
            "See output above and .p3394/server.log.",
            file=sys.stderr,
        )
        return False
    actual_pid = read_pid(layout.server_pid) or daemon_pid
    url = layout.server_url.read_text(encoding="utf-8").strip()
    ipc_port = layout.ipc_port.read_text(encoding="utf-8").strip()
    print(f"[available] Server started: PID {actual_pid}, listening on {url}.", file=sys.stderr)
    print(
        f"[available] IPC: 127.0.0.1:{ipc_port} (token at .p3394/ipc.token, mode 0600)",
        file=sys.stderr,
    )
    print("[available] Daemon log: .p3394/server.log", file=sys.stderr)
    print(
        f"[available] Reminder: point your tunnel at {url} if it is not already.",
        file=sys.stderr,
    )
    return True
