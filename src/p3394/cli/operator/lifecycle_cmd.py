"""``fone start | stop | status`` (Phase 11 §6.4–§6.6).

  - ``start`` spawns the detached daemon (``python -m
    p3394.operator.daemon_entry``) and waits up to 5s for the four runtime
    files (``server.pid``, ``server.url``, ``ipc.port``, ``ipc.token``) to
    appear before reporting success. On timeout: kills the subprocess,
    prints the last 50 lines of ``server.log`` to stderr, exits 1.
  - ``stop`` performs the cross-platform graceful shutdown via the IPC
    ``shutdown`` op, then escalates to ``psutil.Process(pid).kill()`` on
    ``--force``.
  - ``status`` queries the daemon's ``status`` IPC op for waiting / queued
    counts; falls back to a "PID file present but IPC unreachable" message.

Plan: plan/phase-11-operator-loop.md §6.4 / §6.5 / §6.6 / A9 / A14.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import sys
import time
from pathlib import Path

import psutil

from p3394.operator.ipc.client import (
    IpcAuthError,
    IpcClient,
    IpcConnectionError,
    IpcProtocolError,
)
from p3394.operator.pid import clean_stale, read_pid
from p3394.operator.platform import spawn_detached_daemon
from p3394.operator.state_dir import StateDirLayout, ensure_state_dir

__all__ = ["register"]


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    """Register ``start``, ``stop``, ``status`` onto the top-level subparsers."""
    start_parser = subparsers.add_parser(
        "start",
        help="Start the operator-loop daemon (detached subprocess).",
        description=(
            "Spawn a detached subprocess that runs the operator-loop daemon "
            "against the currently-active manifest (load one with "
            "'fone manifest load' first). Once the daemon binds its HTTP "
            "and IPC sockets it writes .p3394/server.pid, .p3394/server.url, "
            ".p3394/ipc.port, and .p3394/ipc.token; this command waits up "
            "to 5 seconds for those files to appear before reporting success.\n\n"
            "Exit codes:\n"
            "  0  Daemon started, or already running.\n"
            "  1  No active manifest, or daemon failed to start within 5 seconds."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    start_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="HTTP bind host for the daemon (default: 127.0.0.1).",
    )
    start_parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="HTTP bind port for the daemon (default: 8080).",
    )
    start_parser.add_argument(
        "--public-url",
        default=None,
        help=(
            "Operator-supplied public URL for the agent (e.g. a tunnel URL). "
            "Cosmetic only — printed as a reminder so you can verify the "
            "manifest's openapi channel scope matches."
        ),
    )
    start_parser.add_argument(
        "--enable-elevation",
        action="store_true",
        default=False,
        help=(
            "Activate the elevation runtime in the daemon so that "
            "session.elevation_request / session.elevation_grant verbs are "
            "accepted. When omitted (default), elevation verbs return SEC-002."
        ),
    )
    start_parser.set_defaults(func=cmd_start)

    stop_parser = subparsers.add_parser(
        "stop",
        help="Stop the operator-loop daemon.",
        description=(
            "Send the IPC 'shutdown' op to the running daemon (graceful, "
            "cross-platform) and wait up to 10 seconds for the process to "
            "exit. With --force, escalates to an unconditional kill after the "
            "grace window or when the IPC channel is unreachable."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    stop_parser.add_argument(
        "--force",
        action="store_true",
        default=False,
        help=(
            "Escalate to a hard kill (psutil.Process(pid).kill()) if the "
            "daemon does not exit within 10 seconds, or if the IPC shutdown "
            "request fails."
        ),
    )
    stop_parser.set_defaults(func=cmd_stop)

    status_parser = subparsers.add_parser(
        "status",
        help="Show daemon status (PID, bound URL, queue depths, active manifest).",
        description=(
            "Report the daemon's PID, bound URL, the active manifest's agent "
            "ID, and the current waiting / queued message counts. If no "
            "daemon is running, prints the active manifest (if any) and exits 0."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    status_parser.set_defaults(func=cmd_status)


# ---------------------------------------------------------------------------
# start
# ---------------------------------------------------------------------------


def cmd_start(args: argparse.Namespace) -> int:
    """Implementation for ``fone start``."""
    layout = ensure_state_dir(Path.cwd())
    if not layout.active_yaml.exists():
        print(
            "No active manifest. Use 'fone manifest load <path>' to load one.",
            file=sys.stderr,
        )
        return 1

    pid = clean_stale(layout.server_pid)
    if pid is not None:
        url = (
            layout.server_url.read_text(encoding="utf-8").strip()
            if layout.server_url.exists()
            else f"http://{args.host}:{args.port}"
        )
        print(f"Server already running (PID {pid}) at {url}")
        return 0

    daemon_pid = _spawn_daemon(layout, args)
    success = _wait_for_runtime_files(layout, deadline=time.monotonic() + 5.0)
    if not success:
        # Auto-recovery (A14): kill subprocess + tail the log + self-describing exit.
        _kill_pid(daemon_pid)
        _tail_log(layout)
        print(
            "Server failed to start within 5 seconds. See output above and .p3394/server.log.",
            file=sys.stderr,
        )
        return 1

    pid_actual = read_pid(layout.server_pid) or daemon_pid
    url = layout.server_url.read_text(encoding="utf-8").strip()
    ipc_port = layout.ipc_port.read_text(encoding="utf-8").strip()
    print(f"Server started: PID {pid_actual}, listening on {url}. IPC: 127.0.0.1:{ipc_port}.")
    if args.public_url:
        print(
            f"Reminder: ensure the active manifest's openapi channel scope "
            f"matches '{args.public_url}'."
        )
    return 0


def _spawn_daemon(layout: StateDirLayout, args: argparse.Namespace) -> int:
    cmd = [
        sys.executable,
        "-m",
        "p3394.operator.daemon_entry",
        "--state-dir",
        str(layout.root),
        "--host",
        args.host,
        "--port",
        str(args.port),
    ]
    if args.public_url:
        cmd += ["--public-url", args.public_url]
    if args.enable_elevation:
        cmd += ["--enable-elevation"]
    return spawn_detached_daemon(cmd, log_path=layout.server_log, cwd=Path.cwd())


def _wait_for_runtime_files(layout: StateDirLayout, *, deadline: float) -> bool:
    """Poll every 100ms until all four runtime files are present, or deadline passes."""
    paths = (
        layout.server_pid,
        layout.server_url,
        layout.ipc_port,
        layout.ipc_token,
    )
    while time.monotonic() < deadline:
        if all(p.exists() and p.read_text(encoding="utf-8").strip() for p in paths):
            return True
        time.sleep(0.1)
    return False


# ---------------------------------------------------------------------------
# stop
# ---------------------------------------------------------------------------


def cmd_stop(args: argparse.Namespace) -> int:
    """Implementation for ``fone stop``."""
    layout = ensure_state_dir(Path.cwd())
    pid = clean_stale(layout.server_pid)
    if pid is None:
        print("No server running.")
        return 0

    # Try the IPC shutdown path first (graceful, cross-platform).
    client = IpcClient(layout)
    ipc_failed = False
    try:
        asyncio.run(client.shutdown())
    except (IpcConnectionError, IpcAuthError, IpcProtocolError):
        ipc_failed = True

    if ipc_failed:
        if not args.force:
            print(
                "IPC unreachable; daemon may be in a bad state. Re-run with --force.",
                file=sys.stderr,
            )
            return 1
        _wait_for_pid_exit(pid, timeout=1.0)
        if psutil.pid_exists(pid):
            with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
                psutil.Process(pid).kill()
    else:
        # Wait up to 10s for the process to exit on its own.
        if not _wait_for_pid_exit(pid, timeout=10.0):
            if not args.force:
                print(
                    "Server did not exit within 10s. Re-run with --force to escalate.",
                    file=sys.stderr,
                )
                return 1
            with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
                psutil.Process(pid).kill()

    # Defensive cleanup: the daemon should have removed these in its
    # finally-block, but if it crashed mid-shutdown we tidy up.
    for path in (
        layout.server_pid,
        layout.server_url,
        layout.ipc_port,
        layout.ipc_token,
    ):
        if path.exists():
            with contextlib.suppress(OSError):
                path.unlink()
    print("Server stopped.")
    return 0


def _wait_for_pid_exit(pid: int, *, timeout: float) -> bool:
    """Poll psutil every 100ms; return True if the process exited within *timeout*."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not psutil.pid_exists(pid):
            return True
        time.sleep(0.1)
    return not psutil.pid_exists(pid)


def _kill_pid(pid: int) -> None:
    """Best-effort kill — used when start fails its readiness deadline."""
    with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
        psutil.Process(pid).kill()


def _tail_log(layout: StateDirLayout, lines: int = 50) -> None:
    if not layout.server_log.exists():
        return
    try:
        text = layout.server_log.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    tail = "\n".join(text.splitlines()[-lines:])
    if tail.strip():
        print("--- last 50 lines of .p3394/server.log ---", file=sys.stderr)
        print(tail, file=sys.stderr)
        print("--- end ---", file=sys.stderr)


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------


def cmd_status(args: argparse.Namespace) -> int:
    """Implementation for ``fone status``."""
    del args
    layout = ensure_state_dir(Path.cwd())
    pid = clean_stale(layout.server_pid)
    active_id = _active_agent_id(layout)
    if pid is None:
        print(f"No server running. Active manifest: {active_id}.")
        return 0
    url = (
        layout.server_url.read_text(encoding="utf-8").strip()
        if layout.server_url.exists()
        else "<unknown>"
    )
    client = IpcClient(layout)
    try:
        snapshot = asyncio.run(client.status())
    except (IpcConnectionError, IpcAuthError, IpcProtocolError):
        print(
            f"Server PID {pid} exists but IPC unreachable. Server may be "
            "in a bad state; consider 'fone stop --force'.",
        )
        return 0
    print(
        f"Server running: PID {pid}, listening on {url}. "
        f"Active manifest: {active_id}. "
        f"{snapshot.waiting_count} messages awaiting reply, "
        f"{snapshot.queued_count} queued."
    )
    return 0


def _active_agent_id(layout: StateDirLayout) -> str:
    if not layout.active_meta_json.exists():
        return "none"
    import json

    try:
        meta = json.loads(layout.active_meta_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return "<unknown>"
    if isinstance(meta, dict):
        return str(meta.get("agent_id", "<unknown>"))
    return "<unknown>"
