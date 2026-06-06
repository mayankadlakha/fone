"""PID-file lifecycle for the operator-loop daemon (Phase 11 A9 / A14).

Cross-platform via ``psutil`` — the liveness check uses ``psutil.pid_exists``
plus a process-name sanity check (``psutil.Process(pid).name()``) so a
recycled PID belonging to a non-Python process is treated as stale. Stale PID
removal is loud — a self-describing line is printed to stderr (A14) so the
operator can see that auto-recovery happened.

Plan: plan/phase-11-operator-loop.md A9 / A14.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TextIO

import psutil

__all__ = [
    "clean_stale",
    "is_alive",
    "read_pid",
    "write_pid",
]


def write_pid(pid_file: Path, pid: int) -> None:
    """Write *pid* to *pid_file* atomically (best-effort).

    Uses a temp-file-then-rename pattern so a crash mid-write cannot leave a
    truncated file that confuses ``read_pid``.
    """
    tmp = pid_file.with_suffix(pid_file.suffix + ".tmp")
    tmp.write_text(f"{pid}\n", encoding="utf-8")
    tmp.replace(pid_file)


def read_pid(pid_file: Path) -> int | None:
    """Return the integer PID stored in *pid_file*, or None if absent / unreadable.

    Treats a malformed file (non-integer content, empty) as "no PID" — the
    caller's stale-cleanup path then removes it. This is consistent with the
    "errors are self-describing, no silent failure" guidance: an unreadable
    PID file is recovered rather than crashed-on, and ``clean_stale`` emits
    the recovery banner.
    """
    if not pid_file.exists():
        return None
    try:
        text = pid_file.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def is_alive(pid: int) -> bool:
    """Return True iff *pid* corresponds to a live Python-looking process.

    Uses ``psutil.pid_exists`` (cross-platform) and a process-name sanity
    check — the operator-loop daemon is launched as ``python -m
    p3394.operator.daemon_entry`` so the process name should contain
    ``python`` on macOS and Linux and ``python.exe`` on Windows. If the PID
    exists but the process name does not look like Python, we treat the PID
    as stale (A9 — "the sanity check prevents 'I tried to stop a Python
    process that wasn't ours' failure modes").
    """
    if not psutil.pid_exists(pid):
        return False
    try:
        proc = psutil.Process(pid)
        name = (proc.name() or "").lower()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False
    return "python" in name


def clean_stale(pid_file: Path, *, stream: TextIO | None = None) -> int | None:
    """If *pid_file* points to a non-live process, remove it (loud) and return None.

    If *pid_file* points to a live process, return its PID. If *pid_file* does
    not exist, return None silently.

    *stream* is the file-like to which the recovery banner is written
    (default ``sys.stderr``). Pass an alternate stream in tests.
    """
    out: TextIO = stream if stream is not None else sys.stderr
    pid = read_pid(pid_file)
    if pid is None:
        # Either absent or malformed. If the file exists (malformed case),
        # remove it; the caller is about to start fresh.
        if pid_file.exists():
            pid_file.unlink()
            print(
                f"Stale PID file removed ({pid_file} was unreadable or empty).",
                file=out,
            )
        return None
    if is_alive(pid):
        return pid
    pid_file.unlink(missing_ok=True)
    print(
        f"Stale PID file removed (PID {pid} no longer running).",
        file=out,
    )
    return None
