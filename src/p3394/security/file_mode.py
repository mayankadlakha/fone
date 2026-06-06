"""Shared file-mode enforcement helper for security-sensitive config files.

# Plan: plan/phase-m-auth-uplift.md §"Server-side uplift" §1/§2

Used by:
  - wallet/store.py (peer wallet files)
  - security/principal_store.py (principals.yaml)
  - security/relationship_rules.py (relationships.yaml)

All three need the same 0600 write-atomically / reject-loose-read contract.
Factoring it here avoids duplication and gives a single place to tighten
the check if needed (e.g. extend to directory modes on POSIX).

Glob matching note: this module uses ``fnmatch`` from the stdlib for the
relationship-rule pattern matching. Callers that need glob matching should
import ``fnmatch.fnmatch`` directly — it is not re-exported here.
"""

from __future__ import annotations

import contextlib
import os
import stat
import sys
import tempfile
from pathlib import Path

__all__ = [
    "FileModeError",
    "check_file_mode",
    "write_mode_600",
]


class FileModeError(Exception):
    """Raised when a security-sensitive file has permissions looser than 0600.

    ``code`` is the domain-specific error code (e.g. ``PRINCIPALS-FILE-MODE-LOOSE``).
    ``message`` names the path, the observed mode, and the fix command.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def check_file_mode(path: Path, *, error_code: str) -> None:
    """Raise ``FileModeError`` if *path* is readable by group or other.

    No-op on Windows where Unix permission bits do not apply.

    Args:
        path:       The file to check.
        error_code: The domain-specific error code to embed in the exception
                    (e.g. ``"PRINCIPALS-FILE-MODE-LOOSE"``).

    Raises:
        FileModeError: If the file's permission bits are looser than 0600.
    """
    if sys.platform == "win32":
        return
    file_stat = path.stat()
    mode_bits = stat.S_IMODE(file_stat.st_mode)
    excess = mode_bits & ~0o600
    if excess != 0:
        bad_octal = oct(mode_bits)
        raise FileModeError(
            code=error_code,
            message=(
                f"{error_code}: {path} has permissions {bad_octal} which are looser than "
                f"the required 0600. Fix with: chmod 0600 {path}"
            ),
        )


def write_mode_600(path: Path, content: str) -> None:
    """Write *content* to *path* atomically with mode 0600.

    Uses a sibling temp file + ``os.replace()`` so the operation is atomic on
    POSIX. The temp file is created with mode 0600 from the start so the
    plaintext window is zero-length.

    Args:
        path:    Destination file path.
        content: UTF-8 text content to write.

    Raises:
        OSError: On I/O failure (temp file creation, write, or rename).
    """
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path_str = tempfile.mkstemp(dir=parent, suffix=".tmp")
    tmp_path = Path(tmp_path_str)
    try:
        if sys.platform != "win32":
            os.chmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
