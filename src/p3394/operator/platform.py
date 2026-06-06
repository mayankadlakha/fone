"""Platform-aware detached subprocess spawn (Phase 11 A1 / A20).

This module is the ONLY place where ``sys.platform`` branches in the operator
subsystem. Everywhere else uses TCP loopback IPC (cross-platform via stdlib
``asyncio``) and ``psutil`` (cross-platform process management).

POSIX: ``start_new_session=True`` — detaches from the controlling terminal so
the child survives the parent's exit. ``stdin=DEVNULL``; stdout/stderr →
``log_path`` (append).

Windows: ``creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`` —
detaches the child from the parent's console and gives it its own process
group. ``stdin=DEVNULL``; stdout/stderr → ``log_path`` (append).

Plan: plan/phase-11-operator-loop.md A1 / A20.
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

__all__ = ["spawn_detached_daemon"]


def spawn_detached_daemon(
    cmd: Sequence[str],
    *,
    log_path: Path,
    cwd: Path | None = None,
) -> int:
    """Spawn *cmd* as a detached daemon process; return its PID.

    The child:
      - has no controlling terminal (POSIX) / no inherited console (Windows);
      - has stdin redirected from ``DEVNULL``;
      - has stdout and stderr appended to *log_path*;
      - survives the parent's exit.

    Args:
        cmd: Argument list (e.g. ``[sys.executable, "-m",
            "p3394.operator.daemon_entry"]``).
        log_path: File to which stdout/stderr are appended. The parent
            directory must exist (the caller is expected to have already
            ensured the ``.p3394/`` layout).
        cwd: Optional working directory. Defaults to ``Path.cwd()``.

    Returns:
        The OS PID of the spawned child.
    """
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_handle = log_path.open("ab")
    try:
        cwd_str = str(cwd) if cwd is not None else None
        if sys.platform == "win32":  # pragma: no cover — branch covered on Windows CI
            DETACHED_PROCESS = 0x00000008
            CREATE_NEW_PROCESS_GROUP = 0x00000200
            proc = subprocess.Popen(
                list(cmd),
                stdin=subprocess.DEVNULL,
                stdout=log_handle,
                stderr=log_handle,
                cwd=cwd_str,
                close_fds=True,
                creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
            )
        else:
            proc = subprocess.Popen(
                list(cmd),
                stdin=subprocess.DEVNULL,
                stdout=log_handle,
                stderr=log_handle,
                cwd=cwd_str,
                close_fds=True,
                start_new_session=True,
            )
        return proc.pid
    finally:
        # Close our copy of the log handle; the child holds its own duplicate.
        log_handle.close()
