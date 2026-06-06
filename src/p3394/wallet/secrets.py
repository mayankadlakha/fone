"""Secret backend abstraction for the P3394 wallet.

# Plan: plan/phase-m-auth-uplift.md §X (Secret backends)

Three backends:
  keyring      — OS keyring via the ``keyring`` PyPI package.
                 Service: "p3394". Username: "<alias>/<channel>/<kind>".
  sealed-file  — Read from a file at the given path (mode 0600 enforced).
                 TODO(phase-m-step-X): replace raw read with age/libsodium
                 decryption once the sealing scheme is decided.
  env          — Read from os.environ.  No prompt; value is read at use time.

secret_ref schemes:
  keyring://p3394/<alias>/<channel>/<kind>
  sealed-file:/abs/path/to/file
  env:VAR_NAME

Backend mismatch (recorded backend != ref scheme) raises SecretRefMismatchError
with a self-describing message, per the operator feedback on self-describing
errors.

Public API:
  resolve_secret(secret_ref, *, recorded_backend)  -> str
  store_secret(backend, alias, channel, kind, value) -> secret_ref: str
"""

from __future__ import annotations

import contextlib
import os
import stat
import sys
from pathlib import Path

import keyring

from p3394.wallet.store import SecretBackend

__all__ = [
    "SecretBackendError",
    "SecretRefMismatchError",
    "resolve_secret",
    "store_secret",
]

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class SecretBackendError(Exception):
    """Raised when a secret cannot be retrieved from its backend.

    Examples: keyring locked, env var not set, sealed-file missing.
    The message always names the failing ref and suggests a remedy.
    """


class SecretRefMismatchError(SecretBackendError):
    """Raised when recorded_backend does not match the ref scheme.

    This prevents silent fallback between backends, which would hide
    misconfigured entries.
    """


# ---------------------------------------------------------------------------
# Ref parsing
# ---------------------------------------------------------------------------


def _parse_ref(secret_ref: str) -> tuple[SecretBackend, str]:
    """Parse *secret_ref* and return (backend, payload).

    Payload:
      keyring  — "<alias>/<channel>/<kind>" (the username part)
      sealed-file — absolute path string
      env      — variable name

    Raises:
        SecretBackendError: If the scheme is unrecognised.
    """
    if secret_ref.startswith("keyring://"):
        # keyring://p3394/<alias>/<channel>/<kind>
        # Strip scheme, then drop the "p3394/" service prefix.
        rest = secret_ref[len("keyring://") :]
        # rest is "p3394/<alias>/<channel>/<kind>"
        parts = rest.split("/", 1)
        if len(parts) != 2 or not parts[1]:
            raise SecretBackendError(
                f"Malformed keyring secret_ref '{secret_ref}'. "
                "Expected format: keyring://p3394/<alias>/<channel>/<kind>."
            )
        return "keyring", parts[1]  # "<alias>/<channel>/<kind>"

    if secret_ref.startswith("sealed-file:"):
        path_str = secret_ref[len("sealed-file:") :]
        return "sealed-file", path_str

    if secret_ref.startswith("env:"):
        var_name = secret_ref[len("env:") :]
        return "env", var_name

    raise SecretBackendError(
        f"Unrecognised secret_ref scheme in '{secret_ref}'. "
        "Supported schemes: keyring://, sealed-file:, env:."
    )


# ---------------------------------------------------------------------------
# Backend mismatch guard
# ---------------------------------------------------------------------------

_SCHEME_TO_BACKEND: dict[str, SecretBackend] = {
    "keyring://": "keyring",
    "sealed-file:": "sealed-file",
    "env:": "env",
}


def _backend_for_ref(secret_ref: str) -> SecretBackend:
    for prefix, backend in _SCHEME_TO_BACKEND.items():
        if secret_ref.startswith(prefix):
            return backend
    raise SecretBackendError(
        f"Cannot determine backend for secret_ref '{secret_ref}'. "
        "Supported schemes: keyring://, sealed-file:, env:."
    )


def _assert_backend_matches(
    secret_ref: str,
    recorded_backend: SecretBackend,
) -> None:
    """Raise SecretRefMismatchError if the ref scheme doesn't match recorded_backend."""
    actual_backend = _backend_for_ref(secret_ref)
    if actual_backend != recorded_backend:
        raise SecretRefMismatchError(
            f"Secret ref '{secret_ref}' uses the '{actual_backend}' scheme, "
            f"but the wallet entry records backend='{recorded_backend}'. "
            "These must match.  To fix: update the entry with "
            "'fone peers edit' and choose the correct --secret-from option, "
            "or re-add the channel with the correct backend."
        )


# ---------------------------------------------------------------------------
# Keyring backend
# ---------------------------------------------------------------------------

_KEYRING_SERVICE = "p3394"


def _keyring_get(username: str, secret_ref: str) -> str:
    """Read a secret from the OS keyring.

    ``username`` is "<alias>/<channel>/<kind>".

    Raises:
        SecretBackendError: If the keyring returns None (secret not found or
            keyring locked).
    """
    value = keyring.get_password(_KEYRING_SERVICE, username)
    if value is None:
        raise SecretBackendError(
            f"Keyring returned no value for service='{_KEYRING_SERVICE}' "
            f"username='{username}' (ref: '{secret_ref}'). "
            "The keyring may be locked, or the secret was never stored. "
            "Run 'fone peers add' to store the secret, or unlock the keyring."
        )
    return value


def _keyring_set(username: str, value: str) -> None:
    """Store *value* in the OS keyring under *username*."""
    keyring.set_password(_KEYRING_SERVICE, username, value)


# ---------------------------------------------------------------------------
# Sealed-file backend
# ---------------------------------------------------------------------------


def _sealed_file_get(path_str: str, secret_ref: str) -> str:
    """Read a secret from a sealed file.

    Mode 0600 is enforced (POSIX only).

    TODO(phase-m-step-X): Replace raw file read with age/libsodium decryption
    once the sealing scheme is decided.  The key used for decryption will
    itself live in the OS keyring.

    Raises:
        SecretBackendError: If the file does not exist, has wrong mode,
            or cannot be read.
    """
    path = Path(path_str)
    if not path.exists():
        raise SecretBackendError(
            f"Sealed-file secret not found at '{path}' (ref: '{secret_ref}'). "
            "Verify the path is correct and the file has not been deleted."
        )
    if sys.platform != "win32":
        file_stat = path.stat()
        mode_bits = stat.S_IMODE(file_stat.st_mode)
        excess = mode_bits & ~0o600
        if excess != 0:
            raise SecretBackendError(
                f"Sealed-file '{path}' has permissions {oct(mode_bits)} which are "
                f"looser than the required 0600 (ref: '{secret_ref}'). "
                f"Fix with: chmod 0600 {path}"
            )
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SecretBackendError(
            f"Failed to read sealed-file '{path}' (ref: '{secret_ref}'): {exc}."
        ) from exc


def _sealed_file_set(path_str: str, value: str) -> None:
    """Write *value* to a sealed file at *path_str* with mode 0600.

    TODO(phase-m-step-X): Replace with age/libsodium encryption.
    """
    path = Path(path_str)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Write atomically: open with O_WRONLY | O_CREAT | O_TRUNC and mode 0600.
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path_str, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(value)
    except Exception:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise


# ---------------------------------------------------------------------------
# Env backend
# ---------------------------------------------------------------------------


def _env_get(var_name: str, secret_ref: str) -> str:
    """Read a secret from the process environment.

    Raises:
        SecretBackendError: If the variable is not set.
    """
    value = os.environ.get(var_name)
    if value is None:
        raise SecretBackendError(
            f"Environment variable '{var_name}' is not set (ref: '{secret_ref}'). "
            f"Export it before invoking fone: export {var_name}=<value>"
        )
    return value


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def resolve_secret(secret_ref: str, *, recorded_backend: SecretBackend) -> str:
    """Resolve *secret_ref* to the plaintext secret.

    Validates that the ref scheme matches *recorded_backend* before reading,
    so backend drift is caught immediately with a self-describing error.

    Args:
        secret_ref: The opaque reference string stored in the wallet YAML.
        recorded_backend: The backend value stored alongside the ref in the
            wallet entry.  Must match the ref scheme.

    Returns:
        The plaintext secret string.

    Raises:
        SecretRefMismatchError: If the ref scheme doesn't match recorded_backend.
        SecretBackendError: If the secret cannot be retrieved.
    """
    _assert_backend_matches(secret_ref, recorded_backend)
    backend, payload = _parse_ref(secret_ref)

    if backend == "keyring":
        return _keyring_get(payload, secret_ref)
    if backend == "sealed-file":
        return _sealed_file_get(payload, secret_ref)
    if backend == "env":
        return _env_get(payload, secret_ref)

    # Unreachable — _parse_ref raises for unknown schemes.
    raise SecretBackendError(  # pragma: no cover
        f"Internal error: unhandled backend '{backend}' for ref '{secret_ref}'."
    )


def store_secret(
    backend: SecretBackend,
    alias: str,
    channel: str,
    kind: str,
    value: str,
) -> str:
    """Store *value* in *backend* and return the canonical ``secret_ref`` string.

    Args:
        backend: Which backend to store in ("keyring", "sealed-file", "env").
        alias: Wallet alias (used to construct the keyring username / ref).
        channel: Channel id (used to construct the keyring username / ref).
        kind: Auth kind ("bearer", "api_key", "mtls") — part of the ref.
        value: The plaintext secret to store.

    Returns:
        The ``secret_ref`` string to record in the wallet YAML.

    Raises:
        SecretBackendError: If the backend cannot store the value.
        ValueError: If *backend* is "env" (env-backed secrets are read-only
            at use time; there is no value to store — the operator sets the
            env var themselves).
    """
    if backend == "keyring":
        username = f"{alias}/{channel}/{kind}"
        _keyring_set(username, value)
        return f"keyring://p3394/{alias}/{channel}/{kind}"

    if backend == "sealed-file":
        # value here is the *path* for sealed-file backend — the caller
        # receives the path from --secret-from sealed-file:PATH and writes
        # the secret interactively before calling this helper.
        raise SecretBackendError(
            "store_secret() does not accept the 'sealed-file' backend directly. "
            "Call store_secret_sealed_file() with the path and value explicitly."
        )

    if backend == "env":
        raise ValueError(
            "The 'env' backend is read-only at use time.  The operator sets "
            "the environment variable themselves.  No secret is stored by fone. "
            "The ref will be: env:<VAR_NAME>."
        )

    raise SecretBackendError(  # pragma: no cover
        f"Unknown backend '{backend}'. Supported: keyring, sealed-file, env."
    )


def store_secret_sealed_file(path_str: str, value: str) -> str:
    """Store *value* in a sealed file at *path_str* and return the secret_ref.

    Args:
        path_str: Absolute path to the sealed file.
        value: The plaintext secret to store.

    Returns:
        ``sealed-file:<path_str>``
    """
    _sealed_file_set(path_str, value)
    return f"sealed-file:{path_str}"


def build_env_ref(var_name: str) -> str:
    """Return the secret_ref string for an env-backed secret.

    No storage occurs — the value is read from the environment at use time.

    Args:
        var_name: The environment variable name.

    Returns:
        ``env:<var_name>``
    """
    return f"env:{var_name}"
