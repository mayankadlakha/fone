"""Append-only audit log writer for P3394 (Phase M Step 12).

Spec: plan/phase-m-auth-uplift.md §"Client-side uplift" §6 and §X "Logging hygiene".

Provides ``AuditLogWriter`` — a file-backed sink for structured audit events.
Two singletons are exposed:
  - ``get_outbound_audit_writer()`` — ``~/.p3394/log/outbound.jsonl``
  - ``get_inbound_audit_writer()``  — ``~/.p3394/log/inbound.jsonl``

## Concurrency model

Within a single process, writes are serialized via an ``asyncio.Lock``.
This prevents interleaved JSON lines from concurrent coroutines sharing one
writer.

Cross-process safety: on POSIX systems a write of up to PIPE_BUF bytes
(typically 4 096 bytes on Linux, 512 bytes on macOS) is atomic.  Each audit
line is a single JSON object well under that limit.  Multi-worker deployments
(e.g. uvicorn with ``--workers > 1``) therefore produce valid JSONL because
each line is written atomically.  Windows does not have the PIPE_BUF
guarantee; on Windows, log lines may interleave under heavy concurrency.

## Failure behaviour

The audit log is observability infrastructure and MUST NOT break the request
path.  If a write fails (disk full, file locked, permission denied), the
writer logs a WARNING to stderr and swallows the exception.  Callers do NOT
need to wrap ``emit()`` in try/except.

## Environment override

Set ``P3394_AUDIT_DIR`` to override the ``~/.p3394/log/`` base directory.
Useful for tests and containerised deployments.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

__all__ = [
    "AuditLogWriter",
    "get_inbound_audit_writer",
    "get_outbound_audit_writer",
]

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Module-level singleton state
# ---------------------------------------------------------------------------

_outbound_writer: AuditLogWriter | None = None
_inbound_writer: AuditLogWriter | None = None


# ---------------------------------------------------------------------------
# Path resolution helper
# ---------------------------------------------------------------------------


def _resolve_audit_dir() -> Path:
    """Return the audit log directory, honouring ``P3394_AUDIT_DIR`` if set."""
    override = os.environ.get("P3394_AUDIT_DIR")
    if override:
        return Path(override)
    return Path.home() / ".p3394" / "log"


# ---------------------------------------------------------------------------
# AuditLogWriter
# ---------------------------------------------------------------------------


class AuditLogWriter:
    """Append-only audit log writer that serialises records to a ``.jsonl`` file.

    The log file is created (mode ``0600``) with its parent directory at mode
    ``0700`` on first use.  Parent directory creation reuses the
    ``security.file_mode`` module's directory-creation convention (parent
    ``mkdir`` with ``exist_ok=True``); file creation is done here because we
    need non-atomic O_CREAT rather than the atomic-write pattern used for
    wallet files.

    Args:
        path: Absolute path to the ``.jsonl`` log file.  Defaults to
            ``~/.p3394/log/<name>.jsonl`` where ``<name>`` is supplied at
            construction.  Can be overridden per-instance for tests.
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = asyncio.Lock()
        self._initialised = False

    # ------------------------------------------------------------------
    # Initialisation
    # ------------------------------------------------------------------

    def _ensure_file(self) -> None:
        """Create parent dirs (mode 0700) and the log file (mode 0600) if needed.

        Called on first ``emit()`` and therefore in an async context, but the
        filesystem operations are synchronous (they are fast, bounded, and do
        not block a thread pool).  For production async servers, this is a
        one-time cost at first write.
        """
        if self._initialised:
            return

        parent = self._path.parent
        # Create parent dirs with mode 0700 — deny group and other reads.
        parent.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            import contextlib as _ctxlib

            with _ctxlib.suppress(OSError):
                # Tighten to 0700 in case umask was loose.
                os.chmod(parent, 0o700)

        # Create the file with mode 0600 if it does not exist yet.
        if not self._path.exists():
            try:
                fd = os.open(str(self._path), os.O_CREAT | os.O_WRONLY, 0o600)
                os.close(fd)
            except OSError:
                pass  # best-effort; emit() will catch the write error

        self._initialised = True

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def emit(self, record: dict[str, Any]) -> None:
        """Append one JSON line to the log file.

        The record is serialised with ``sort_keys=True`` to produce stable,
        diff-friendly output.  Timestamps should use the ``"ts"`` key with an
        ISO-8601 value ending in ``"Z"``; this module does NOT add a timestamp
        automatically — the caller controls the exact record shape.

        Best-effort: any exception during serialisation or I/O is caught,
        logged as a WARNING to stderr, and silently dropped.  The caller's
        code path is never affected by audit log failures.

        Args:
            record: A dict that will be serialised to one JSON line.
        """
        async with self._lock:
            try:
                self._ensure_file()
                line = json.dumps(record, sort_keys=True) + "\n"
                with self._path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
            except Exception as exc:  # noqa: BLE001
                print(
                    f"WARNING p3394.audit: failed to write audit record to "
                    f"{self._path}: {type(exc).__name__}: {exc}",
                    file=sys.stderr,
                )


# ---------------------------------------------------------------------------
# Singleton accessors
# ---------------------------------------------------------------------------


def get_outbound_audit_writer(*, path: Path | None = None) -> AuditLogWriter:
    """Return the process-global outbound audit writer (lazy-initialised).

    The writer is created on first call and reused for the process lifetime.
    Cleanup (flushing OS buffers) happens implicitly at process exit.

    Args:
        path: Override the default path (``~/.p3394/log/outbound.jsonl``).
            Useful in tests.  Ignored after the first call unless the
            singleton has been reset.

    Returns:
        The singleton ``AuditLogWriter`` for outbound calls.
    """
    global _outbound_writer
    if _outbound_writer is None:
        if path is None:
            path = _resolve_audit_dir() / "outbound.jsonl"
        _outbound_writer = AuditLogWriter(path)
    return _outbound_writer


def get_inbound_audit_writer(*, path: Path | None = None) -> AuditLogWriter:
    """Return the process-global inbound audit writer (lazy-initialised).

    Args:
        path: Override the default path (``~/.p3394/log/inbound.jsonl``).
            Useful in tests.  Ignored after the first call unless the
            singleton has been reset.

    Returns:
        The singleton ``AuditLogWriter`` for inbound requests.
    """
    global _inbound_writer
    if _inbound_writer is None:
        if path is None:
            path = _resolve_audit_dir() / "inbound.jsonl"
        _inbound_writer = AuditLogWriter(path)
    return _inbound_writer


def _reset_singletons_for_tests() -> None:
    """Reset the module-level singletons.  Only for use in tests."""
    global _outbound_writer, _inbound_writer
    _outbound_writer = None
    _inbound_writer = None


def utc_now_iso() -> str:
    """Return the current UTC time as ISO-8601 with 'Z' suffix (millisecond precision)."""
    now = datetime.now(tz=UTC)
    ms = now.microsecond // 1000
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms:03d}Z"
