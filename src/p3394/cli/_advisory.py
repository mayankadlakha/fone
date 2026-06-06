"""Agent-isolation advisory — shared helper for ``fone peers`` and ``fone keys``.

# Plan: plan/phase-13-asymmetric-keys.md §X "Agent-isolation revisited"

The advisory warns operators that wallet contents, secrets, and key material
are user-readable and therefore agent-readable when the AI agent runs as the
same OS user as the operator.  It is printed once per installation (suppressed
by a marker file) but always re-printed when:

  - A ``file``-backed key or ``env``-backed wallet entry was just generated
    (``force=True``), OR
  - ``--show-advisory`` is passed on the CLI.

This module is extracted from ``peers_cmd.py`` so that ``keys_cmd.py`` (Phase 13)
can reuse it without a circular import.  ``peers_cmd`` imports from here after
the extraction.
"""

from __future__ import annotations

import os
from pathlib import Path

from p3394.logging import CLI, get_logger

__all__ = [
    "print_agent_isolation_advisory",
]

_LOG = get_logger(CLI)

_ADVISORY_TEXT = """\
Security advisory — wallet contents are user-readable and therefore agent-readable:
  The wallet at ~/.p3394/wallet/ and its secret backends (keyring, sealed-file, env)
  all run as the same OS user as any AI agent you launch on this host. Mode 0600
  does not protect against an agent reading the file directly. Env-backed secrets are
  visible the moment an agent enumerates os.environ. Keyring-backed secrets are
  accessible via keyring.get_password(); macOS Keychain may prompt on first access,
  but most Linux Secret Service backends do not. This posture is acceptable for
  personal-laptop development — it is NOT acceptable for production agents handling
  multi-tenant credentials. Run 'fone peers list --show-advisory' to see this again.
"""

_ADVISORY_ACK_FILENAME = ".advisory_ack_agent_isolation"


def _advisory_ack_path() -> Path:
    """Return the path of the marker file that suppresses the isolation advisory.

    Stored at ``~/.p3394/.advisory_ack_agent_isolation`` (next to the wallet/
    directory, not inside it, so a missing wallet dir does not prevent ack
    persistence).
    """
    env_override = os.environ.get("P3394_WALLET_DIR")
    if env_override:
        # Tests redirect P3394_WALLET_DIR; put the marker one level up so it
        # stays alongside the wallet directory rather than inside it.
        base = Path(env_override).expanduser().resolve().parent
    else:
        base = Path.home() / ".p3394"
    return base / _ADVISORY_ACK_FILENAME


def _advisory_is_acked() -> bool:
    """Return True if the operator has acknowledged the advisory."""
    return _advisory_ack_path().exists()


def _write_advisory_ack() -> None:
    """Create the marker file that suppresses future advisory prints."""
    ack_path = _advisory_ack_path()
    try:
        ack_path.parent.mkdir(parents=True, exist_ok=True)
        ack_path.touch(exist_ok=True)
    except OSError:
        # Best-effort; failure to write the marker is not fatal.
        pass


def print_agent_isolation_advisory(*, force: bool = False) -> None:
    """Print the agent-isolation advisory if appropriate.

    Prints the advisory when:
    - *force* is True (forced reprint — always prints regardless of marker), OR
    - The marker file is absent (first run).

    After printing (when not forced), writes the ack marker so subsequent
    calls are silent.

    This helper is intentionally reusable: Phase 12 (``fone peers list``) and
    Phase 13 (``fone keys list``, ``fone keys generate`` with ``file`` backend)
    both call it.

    Args:
        force: If True, print unconditionally regardless of the marker file.
    """
    acked = _advisory_is_acked()
    should_print = force or not acked

    if not should_print:
        return

    print(_ADVISORY_TEXT)
    _LOG.warning(
        "AGENT-ISOLATION-ADVISORY: wallet/key contents are user-readable and "
        "therefore agent-readable; ack_present=%s",
        acked,
    )

    # Write the ack marker (idempotent if already present).
    if not force:
        _write_advisory_ack()
