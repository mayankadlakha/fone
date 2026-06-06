"""Project-local `.p3394/` state-directory contract (Phase 11 A15 / A20).

The state directory is created on first use of ``manifest load``, ``start``,
``available``, or ``invoke``. Mode ``0700`` on POSIX (no-op on Windows; the
directory inherits the user-profile NTFS ACL). Layout:

  .p3394/
  ├── active.yaml          # Copy of the loaded manifest.
  ├── active.meta.json     # { source_path, loaded_at, agent_id }.
  ├── config.yaml          # Optional. Operator-loop tunables.
  ├── server.pid           # Daemon PID (cleaned on stop).
  ├── server.url           # Daemon's bound HTTP URL.
  ├── server.log           # Daemon stdout/stderr.
  ├── ipc.port             # TCP port the IPC server listens on (loopback).
  ├── ipc.token            # 32-byte hex shared secret for IPC auth (mode 0600).
  ├── inbox/<id>.json      # Per-message archive of inbound envelopes.
  ├── outbox/<id>.json     # Per-message archive of reply envelopes.
  └── peers/<host>.yaml    # ``discover <url>`` cache.

Plan: plan/phase-11-operator-loop.md §5 / A15 / A20.
"""

from __future__ import annotations

import contextlib
import os
import sys
from dataclasses import dataclass
from pathlib import Path

__all__ = [
    "STATE_DIR_NAME",
    "StateDirLayout",
    "append_to_gitignore",
    "ensure_state_dir",
]


STATE_DIR_NAME = ".p3394"


@dataclass(frozen=True)
class StateDirLayout:
    """Resolved paths inside a single ``.p3394/`` state directory."""

    root: Path

    @property
    def active_yaml(self) -> Path:
        return self.root / "active.yaml"

    @property
    def active_meta_json(self) -> Path:
        return self.root / "active.meta.json"

    @property
    def config_yaml(self) -> Path:
        return self.root / "config.yaml"

    @property
    def server_pid(self) -> Path:
        return self.root / "server.pid"

    @property
    def server_url(self) -> Path:
        return self.root / "server.url"

    @property
    def server_log(self) -> Path:
        return self.root / "server.log"

    @property
    def ipc_port(self) -> Path:
        return self.root / "ipc.port"

    @property
    def ipc_token(self) -> Path:
        return self.root / "ipc.token"

    @property
    def inbox(self) -> Path:
        return self.root / "inbox"

    @property
    def outbox(self) -> Path:
        return self.root / "outbox"

    @property
    def peers(self) -> Path:
        return self.root / "peers"


def ensure_state_dir(cwd: Path | None = None) -> StateDirLayout:
    """Create the ``.p3394/`` state directory under *cwd* (default ``Path.cwd()``).

    Idempotent. Creates the root + ``inbox/`` + ``outbox/`` + ``peers/`` if absent.
    On POSIX, sets mode ``0700`` on the root; on Windows the user-profile NTFS
    ACL is relied upon (no-op).

    If a sibling ``.gitignore`` exists, ``.p3394/`` is appended (idempotent;
    duplicate entries are not added). If no ``.gitignore`` exists, this
    function does NOT create one (A15 — the operator's repo discipline is
    their concern).
    """
    base = cwd if cwd is not None else Path.cwd()
    root = base / STATE_DIR_NAME
    root.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            os.chmod(root, 0o700)
    layout = StateDirLayout(root=root)
    layout.inbox.mkdir(parents=True, exist_ok=True)
    layout.outbox.mkdir(parents=True, exist_ok=True)
    layout.peers.mkdir(parents=True, exist_ok=True)

    gitignore = base / ".gitignore"
    if gitignore.exists():
        append_to_gitignore(gitignore)
    return layout


def append_to_gitignore(gitignore: Path) -> bool:
    """Idempotently append ``.p3394/`` to *gitignore*.

    Returns True if a write happened, False if the entry already existed.
    """
    text = gitignore.read_text(encoding="utf-8") if gitignore.exists() else ""
    lines = [line.strip() for line in text.splitlines()]
    targets = {STATE_DIR_NAME, f"{STATE_DIR_NAME}/", f"/{STATE_DIR_NAME}", f"/{STATE_DIR_NAME}/"}
    if any(line in targets for line in lines):
        return False
    suffix = "" if text.endswith("\n") or not text else "\n"
    addition = f"{suffix}{STATE_DIR_NAME}/\n"
    with gitignore.open("a", encoding="utf-8") as fh:
        fh.write(addition)
    return True
