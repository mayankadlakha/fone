"""Deterministic canonical-session-id derivation per §4 lines 226–231.

Phase 6 deliverable per plan/phase-06-session-core.md §5.5.

This module is **pre-landed by the orchestrator** with the public
signatures (``derive_canonical_session_id``, ``resolve_server_secret``,
``ServerSecretSource``). Sub-agent 6.5 fills the bodies and ships
``tests/session/test_canonical_id.py``.

Plan A6: ``HMAC-SHA256(server_secret, principal_id || ":" ||
channel_signature || ":" || nonce)``, base64url-no-padding,
prefixed ``"p3394:s:"``.

Plan A7: server_secret resolution priority is env > file > ephemeral
random; the ephemeral fallback is silent when ``persistent=False`` and
raises ``SessionStoreSecretRequiredError`` (STO-100-E) when
``persistent=True`` (i.e. a SQLite session store is in use — ephemeral
ids would not survive process restart, causing silent data divergence).

Spec: specs/04-session.md *Canonical Session ID*.
Plan: plan/phase-06-session-core.md A6 / A7, §5.5.
Phase M auth-uplift §"Server-side uplift" §5: STO-100-W removed, replaced
by STO-100-E (abort on SQLite + no secret).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from enum import StrEnum
from pathlib import Path

__all__ = [
    "SERVER_SECRET_ENV_VAR",
    "ServerSecretSource",
    "SessionStoreSecretRequiredError",
    "derive_canonical_session_id",
    "resolve_server_secret",
]


SERVER_SECRET_ENV_VAR: str = "P3394_SERVER_SECRET"
"""Environment variable consulted first by ``resolve_server_secret`` (A7)."""


class ServerSecretSource(StrEnum):
    """Origin of the server_secret returned by ``resolve_server_secret``.

    Plan A7: env > file > ephemeral. The ephemeral fallback is only
    permitted when ``persistent=False`` (in-memory session store). When
    ``persistent=True`` (SQLite store), ``resolve_server_secret`` raises
    ``SessionStoreSecretRequiredError`` (STO-100-E) instead of falling
    back to ephemeral, because ephemeral ids are not recoverable across
    restarts — using them with a persistent store causes silent data
    divergence.
    """

    ENV = "env"
    FILE = "file"
    EPHEMERAL = "ephemeral"


class SessionStoreSecretRequiredError(RuntimeError):
    """Raised by ``resolve_server_secret`` when ``persistent=True`` and no
    server secret resolves from the environment or a file.

    Error code: STO-100-E.

    The SQLite session store requires a stable server secret so that
    canonical_session_ids remain consistent across process restarts.
    An ephemeral (per-process random) secret would cause all previously
    persisted session ids to become unresolvable after restart — silent
    data divergence.

    Resolution options (either one is sufficient):
      1. Set the ``P3394_SERVER_SECRET`` environment variable to a
         stable secret value before starting the server.
      2. Pass ``--server-secret-from file:PATH`` to ``fone serve`` /
         ``fone invoke`` pointing at a file containing the secret.
      3. Drop the ``--session-store sqlite://...`` flag to use the
         default in-memory store, which does not require a stable secret.
    """

    def __init__(self, env_var: str = SERVER_SECRET_ENV_VAR) -> None:
        super().__init__(
            f"STO-100-E: SQLite session store requires a stable server secret but none "
            f"resolved. Set the {env_var!r} environment variable, pass "
            f"'--server-secret-from file:PATH', or drop '--session-store sqlite://...' "
            f"to use the in-memory default (which does not require a stable secret)."
        )
        self.error_code = "STO-100-E"
        self.env_var = env_var


# ---------------------------------------------------------------------------
# Public functions
# ---------------------------------------------------------------------------


def derive_canonical_session_id(
    *,
    server_secret: bytes,
    principal_id: str,
    channel_signature: str,
    nonce: str,
) -> str:
    """Deterministic HMAC-SHA256-derived canonical session id (plan A6).

    Returns: ``"p3394:s:" + base64url-no-padding(HMAC-SHA256(...))``.

    Invariants enforced (STO-001 / STO-002 / STO-003 — see plan §5.5
    invariants table):
      - Determinism: same inputs → same output (asserted as a property).
      - Output format: matches ``r"^p3394:s:[A-Za-z0-9_-]+$"``; never
        contains ``/``, ``+``, ``=`` (URL-safe).
      - Colon separator: explicit between fields so
        ``("a", "bc")`` and ``("ab", "c")`` cannot collide (STO-003).

    The message is ``principal_id + ":" + channel_signature + ":" + nonce``
    encoded as UTF-8. The colon separators are essential — without them
    concatenation would allow ``("a", "bc", "n")`` and ``("ab", "c", "n")``
    to produce the same HMAC input.

    Spec: specs/04-session.md lines 226–231 RECOMMENDED derivation.
    """
    msg = f"{principal_id}:{channel_signature}:{nonce}".encode()
    digest = hmac.new(server_secret, msg, hashlib.sha256).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"p3394:s:{encoded}"


def resolve_server_secret(
    *,
    env_var: str = SERVER_SECRET_ENV_VAR,
    file_path: Path | None = None,
    persistent: bool = False,
) -> tuple[bytes, ServerSecretSource]:
    """Resolve the server_secret per plan A7 priority.

    Priority: ``env_var`` → ``file_path`` (if provided) → ephemeral
    random fallback (only when ``persistent=False``).

    Args:
      env_var: Environment variable name to consult first. Default
          ``P3394_SERVER_SECRET``.
      file_path: Optional file path consulted when the env var is unset.
          When ``None``, falls through directly to the ephemeral
          fallback. The orchestrator's wire-up code in ``serve_cmd.py``
          sets the path explicitly per ``--server-secret-from`` flag
          (plan A18).
      persistent: When ``True``, indicates the caller is using a
          persistent (SQLite-backed) session store. If no secret resolves
          from the env var or file, ``SessionStoreSecretRequiredError``
          (STO-100-E) is raised instead of falling back to an ephemeral
          random secret. Pass ``False`` (the default) for in-memory
          stores where per-process ephemeral secrets are acceptable.

    Returns:
      ``(secret_bytes, source_enum)``.

    Raises:
      SessionStoreSecretRequiredError: If ``persistent=True`` and no
          secret resolves from env or file. Code ``STO-100-E``.
      OSError: If ``file_path`` is supplied and the file exists but is
          unreadable (permission error, etc.).
    """
    # 1. Environment variable — highest priority.
    env_val = os.environ.get(env_var)
    if env_val is not None and env_val.strip():
        return env_val.encode(), ServerSecretSource.ENV

    # 2. File — developer convenience (e.g. ~/.p3394/server_secret).
    if file_path is not None and file_path.is_file():
        secret_bytes = file_path.read_bytes().rstrip(b"\r\n")
        return secret_bytes, ServerSecretSource.FILE

    # 3. No secret resolved.
    if persistent:
        # STO-100-E: abort — ephemeral ids + SQLite = silent data divergence.
        raise SessionStoreSecretRequiredError(env_var)

    # 4. Ephemeral random — suitable for in-memory use only (persistent=False).
    return secrets.token_bytes(32), ServerSecretSource.EPHEMERAL
