"""File-backed key store at ``~/.p3394/keys/<channel-id>/``.

# Plan: plan/phase-13-asymmetric-keys.md §1 "Key storage location and shape"
# Plan: plan/phase-13-asymmetric-keys.md §6 "Key rotation"

Layout on disk:
  <keys_root>/                mode 0700
  └── <channel-id>/           mode 0700
      ├── index.yaml           mode 0600 — kid catalog (status, alg, created, expires)
      ├── <kid>.ed25519        mode 0600 — private key bytes (or secret_ref for keyring)
      └── <kid>.public         mode 0644 — public key PEM (publishable)

Mode enforcement mirrors the wallet store (see src/p3394/wallet/store.py).

Status state machine (hard rules; no edit, no import):
  [generate]    -->  pending        (unless first key for channel → active)
  [rotate]      -->  pending → active; active → retiring; retiring → retired
  [revoke]      -->  any → revoked  (emergency; audit-only — no propagation)

Atomicity: index writes use mkstemp + os.replace in the same directory.
Private key writes use mkstemp + os.replace as well.
"""

from __future__ import annotations

import contextlib
import os
import stat
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from pydantic import ValidationError
from ulid import ULID

from p3394.keys.errors import (
    KeysBackendError,
    KeysChannelNotFoundError,
    KeysError,
    KeysFileModeError,
    KeysIndexCorruptError,
    KeysKidNotFoundError,
    KeysMissingError,
    KeysNoPendingError,
)
from p3394.keys.index import KeyIndex, KeyRecord, KeyStatus, SecretBackend

if TYPE_CHECKING:
    pass

__all__ = [
    "keys_root",
    "channel_dir",
    "generate_key",
    "load_index",
    "save_index",
    "rotate_channel",
    "revoke_key",
    "find_key_by_kid",
    "active_key_for_channel",
    "list_channels",
    "export_jwks",
]

# Default not_after hint: 90 days (operator-driven; not enforced).
_DEFAULT_NOT_AFTER_DAYS: int = 90

# ---------------------------------------------------------------------------
# Directory resolution
# ---------------------------------------------------------------------------


def keys_root() -> Path:
    """Return the keys root directory, creating it (mode 0700) if absent.

    Resolution order:
      1. ``P3394_KEYS_DIR`` env var — used by tests and CI.
      2. ``~/.p3394/keys/`` — user-scoped default.
    """
    env_override = os.environ.get("P3394_KEYS_DIR")
    if env_override:
        root = Path(env_override).expanduser().resolve()
    else:
        root = Path.home() / ".p3394" / "keys"

    root.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            os.chmod(root, 0o700)

    return root


def channel_dir(channel_id: str, *, create: bool = True) -> Path:
    """Return the directory for *channel_id*."""
    cdir = keys_root() / channel_id
    if create:
        cdir.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            with contextlib.suppress(OSError):
                os.chmod(cdir, 0o700)
    return cdir


# ---------------------------------------------------------------------------
# Mode helpers
# ---------------------------------------------------------------------------


def _check_file_mode(path: Path, *, required_bits: int = 0o600) -> None:
    """Raise KeysFileModeError if *path* has permission bits looser than *required_bits*.

    Skipped on Windows where Unix permission bits do not apply.
    """
    if sys.platform == "win32":
        return
    file_stat = path.stat()
    mode_bits = stat.S_IMODE(file_stat.st_mode)
    excess = mode_bits & ~required_bits
    if excess != 0:
        bad_octal = oct(mode_bits)
        raise KeysFileModeError(
            f"Key file {path} has permissions {bad_octal} which are looser than "
            f"the required {oct(required_bits)}.  Fix with: chmod {oct(required_bits)} {path}"
        )


def _write_atomic(path: Path, content: bytes | str, *, mode: int = 0o600) -> None:
    """Write *content* to *path* atomically with the given *mode*.

    Uses a sibling temp file + os.replace() so the operation is atomic on POSIX.
    The temp file is created with the target mode from the start so there is
    no window where the content is world-readable.
    """
    parent = path.parent
    fd, tmp_path_str = tempfile.mkstemp(dir=parent, suffix=".tmp")
    tmp_path = Path(tmp_path_str)
    try:
        if sys.platform != "win32":
            os.chmod(fd, mode)
        content_bytes = content.encode("utf-8") if isinstance(content, str) else content
        with os.fdopen(fd, "wb") as fh:
            fh.write(content_bytes)
        os.replace(tmp_path, path)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


# ---------------------------------------------------------------------------
# Index I/O
# ---------------------------------------------------------------------------


def _index_path(channel_id: str, *, create: bool = False) -> Path:
    """Return the path to ``index.yaml`` for *channel_id*."""
    return channel_dir(channel_id, create=create) / "index.yaml"


def load_index(channel_id: str) -> KeyIndex:
    """Load and validate the key index for *channel_id*.

    Raises:
        KeysChannelNotFoundError: If the channel directory or index.yaml does not exist.
        KeysFileModeError: If index.yaml has permissions looser than 0600.
        KeysIndexCorruptError: If the YAML is malformed or fails Pydantic validation.
    """
    path = _index_path(channel_id, create=False)
    if not path.exists():
        raise KeysChannelNotFoundError(
            f"No key index found for channel '{channel_id}'. "
            f"Expected: {path}. "
            "Run 'fone keys generate <channel-id>' to create keys."
        )
    _check_file_mode(path, required_bits=0o600)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise KeysIndexCorruptError(
            f"Failed to parse key index {path}: {exc}. "
            "The file may be corrupted."
        ) from exc
    if raw is None:
        raw = {}
    try:
        return KeyIndex.model_validate(raw)
    except ValidationError as exc:
        raise KeysIndexCorruptError(
            f"Key index '{channel_id}' at {path} failed schema validation: {exc}."
        ) from exc


def save_index(index: KeyIndex) -> Path:
    """Persist *index* to ``<channel_dir>/index.yaml`` at mode 0600 atomically.

    Returns the path written.

    Raises:
        KeysError: On unexpected I/O failure.
    """
    path = _index_path(index.channel_id, create=True)
    content = yaml.dump(
        index.model_dump(mode="json", exclude_none=True),
        default_flow_style=False,
        allow_unicode=True,
        sort_keys=True,
    )
    try:
        _write_atomic(path, content, mode=0o600)
    except OSError as exc:
        raise KeysError(
            f"Failed to write key index for channel '{index.channel_id}' to {path}: {exc}."
        ) from exc
    return path


# ---------------------------------------------------------------------------
# Secret backend helpers
# ---------------------------------------------------------------------------


def _build_secret_ref(
    backend: SecretBackend,
    channel_id: str,
    kid: str,
    *,
    sealed_file_path: str | None = None,
) -> str:
    """Build the secret_ref string for a newly generated key.

    Schemes:
      keyring://p3394/keys/<channel-id>/<kid>
      sealed-file:/abs/path
      file:<kid>.ed25519
    """
    if backend == "keyring":
        return f"keyring://p3394/keys/{channel_id}/{kid}"
    if backend == "sealed-file":
        if not sealed_file_path:
            raise KeysBackendError(
                "sealed-file backend requires a path (--secret-backend sealed-file:PATH)"
            )
        return f"sealed-file:{sealed_file_path}"
    if backend == "file":
        return f"file:{kid}.ed25519"
    raise KeysBackendError(f"Unrecognised backend '{backend}'.")  # pragma: no cover


def _store_private_key(
    private_key: Ed25519PrivateKey,
    backend: SecretBackend,
    channel_id: str,
    kid: str,
    *,
    sealed_file_path: str | None = None,
) -> None:
    """Store the private key according to *backend*.

    For ``file`` and ``sealed-file``: writes raw PEM bytes to the path at mode 0600.
    For ``keyring``: stores the PEM string in the OS keyring.
    """
    private_pem = private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=NoEncryption(),
    )

    if backend == "file":
        key_path = channel_dir(channel_id) / f"{kid}.ed25519"
        _write_atomic(key_path, private_pem, mode=0o600)
        return

    if backend == "sealed-file":
        if not sealed_file_path:
            raise KeysBackendError(
                "sealed-file backend requires a path (--secret-backend sealed-file:PATH)"
            )
        dest = Path(sealed_file_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        _write_atomic(dest, private_pem, mode=0o600)
        return

    if backend == "keyring":
        import keyring  # deferred — optional for CI without keyring daemon

        service = "p3394"
        username = f"keys/{channel_id}/{kid}"
        try:
            keyring.set_password(service, username, private_pem.decode("utf-8"))
        except Exception as exc:
            raise KeysBackendError(
                f"keyring.set_password failed for service={service!r} "
                f"username={username!r}: {exc}"
            ) from exc
        return

    raise KeysBackendError(f"Unrecognised backend '{backend}'.")  # pragma: no cover


def _resolve_private_key(record: KeyRecord) -> Ed25519PrivateKey:
    """Load the private key from the backend described by *record*.

    Raises:
        KeysBackendError: If the backend cannot supply the key.
    """
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    backend = record.secret_backend

    if backend == "file":
        # secret_ref: file:<kid>.ed25519 — relative to the channel directory.
        # Scan indexed channels because the record does not carry channel_id.
        kid = record.kid
        for channel_id in list_channels():
            candidate = channel_dir(channel_id, create=False) / f"{kid}.ed25519"
            if candidate.exists():
                _check_file_mode(candidate, required_bits=0o600)
                pem_bytes = candidate.read_bytes()
                key = load_pem_private_key(pem_bytes, password=None)
                if not isinstance(key, Ed25519PrivateKey):
                    raise KeysBackendError(
                        f"Key at {candidate} is not an Ed25519 private key."
                    )
                return key
        raise KeysBackendError(
            f"Private key file for kid={record.kid!r} not found under {keys_root()}."
        )

    if backend == "sealed-file":
        path_str = record.secret_ref.removeprefix("sealed-file:")
        path = Path(path_str)
        _check_file_mode(path, required_bits=0o600)
        pem_bytes = path.read_bytes()
        key = load_pem_private_key(pem_bytes, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise KeysBackendError(f"Key at {path} is not an Ed25519 private key.")
        return key

    if backend == "keyring":
        import keyring  # deferred

        service = "p3394"
        username = record.secret_ref.removeprefix("keyring://p3394/")
        pem_str = keyring.get_password(service, username)
        if pem_str is None:
            raise KeysBackendError(
                f"keyring.get_password returned None for service={service!r} "
                f"username={username!r}. The key may have been deleted."
            )
        pem_bytes = pem_str.encode("utf-8")
        key = load_pem_private_key(pem_bytes, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise KeysBackendError(f"Keyring entry for kid={record.kid!r} is not Ed25519.")
        return key

    raise KeysBackendError(  # pragma: no cover
        f"Unrecognised backend '{backend}'."
    )


# ---------------------------------------------------------------------------
# Core operations
# ---------------------------------------------------------------------------


def generate_key(
    channel_id: str,
    *,
    alg: str = "EdDSA",
    backend: SecretBackend = "keyring",
    not_after_days: int = _DEFAULT_NOT_AFTER_DAYS,
    sealed_file_path: str | None = None,
) -> tuple[KeyRecord, bytes]:
    """Generate a new Ed25519 keypair and add it to the channel index.

    Status:
      - ``active`` if this is the first key for the channel.
      - ``pending`` if an active key already exists.

    The private key is stored via *backend*; the public key PEM is written to
    ``<channel_dir>/<kid>.public`` at mode 0644 (it is public material).

    Args:
        channel_id: Target channel (must equal manifest.channels[*].id locally).
        alg: Algorithm tag; only "EdDSA" is supported in Phase 13.
        backend: Secret storage backend.
        not_after_days: Hint for key rotation; default 90.
        sealed_file_path: Required when backend == "sealed-file".

    Returns:
        (KeyRecord, public_pem_bytes)

    Raises:
        KeysBackendError: If the backend cannot store the key.
        KeysError: On I/O failure.
    """
    if alg != "EdDSA":
        raise KeysError(f"Unsupported algorithm '{alg}'; only 'EdDSA' is supported in Phase 13.")

    # Generate the keypair.
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    # Assign a ULID kid.
    kid = str(ULID())

    now = datetime.now(UTC)
    not_after = now + timedelta(days=not_after_days) if not_after_days > 0 else None

    # Load or initialise the channel index.
    try:
        index = load_index(channel_id)
    except KeysChannelNotFoundError:
        index = KeyIndex(channel_id=channel_id, keys=[])

    # Determine status: pending if active already exists, else active.
    has_active = any(r.status == "active" for r in index.keys)
    status: KeyStatus = "pending" if has_active else "active"

    # Build the secret_ref.
    secret_ref = _build_secret_ref(
        backend, channel_id, kid, sealed_file_path=sealed_file_path
    )

    # Write the public key file at mode 0644.
    pub_filename = f"{kid}.public"
    pub_path = channel_dir(channel_id) / pub_filename
    _write_atomic(pub_path, public_pem, mode=0o644)

    # Store the private key.
    _store_private_key(
        private_key,
        backend,
        channel_id,
        kid,
        sealed_file_path=sealed_file_path,
    )

    # Build and append the key record.
    record = KeyRecord(
        kid=kid,
        alg="EdDSA",
        status=status,
        created_at=now,
        not_before=now,
        not_after=not_after,
        secret_backend=backend,
        secret_ref=secret_ref,
        public_pem_path=pub_filename,
    )
    index.keys.append(record)
    save_index(index)

    return record, public_pem


def rotate_channel(channel_id: str) -> tuple[str, str]:
    """Promote the pending key to active, demote active to retiring, retire retiring.

    State transitions:
      pending   → active
      active    → retiring
      retiring  → retired   (if any)

    Atomic on the index file (write-temp + rename).

    Returns:
        (new_active_kid, demoted_kid)

    Raises:
        KeysChannelNotFoundError: If the channel has no index.
        KeysNoPendingError: If no pending key exists.
        KeysError: On I/O failure.
    """
    index = load_index(channel_id)

    pending = [r for r in index.keys if r.status == "pending"]
    if not pending:
        raise KeysNoPendingError(
            f"No pending key found for channel '{channel_id}'. "
            "Run 'fone keys generate <channel-id>' first, then 'fone keys rotate'."
        )
    # Take the oldest pending (first ULID — they are monotonic).
    new_active = pending[0]

    actives = [r for r in index.keys if r.status == "active"]
    retirees = [r for r in index.keys if r.status == "retiring"]

    # Apply transitions.
    for r in retirees:
        r.status = "retired"
    demoted_kid: str | None = None
    for r in actives:
        r.status = "retiring"
        demoted_kid = r.kid
    new_active.status = "active"

    save_index(index)
    return new_active.kid, demoted_kid or ""


def revoke_key(kid: str, *, reason: str = "") -> KeyRecord:
    """Mark *kid* as revoked in its channel index.

    Works regardless of current status.  Does NOT propagate to peers — the
    operator must out-of-band notify affected peers.

    Returns:
        The updated KeyRecord.

    Raises:
        KeysKidNotFoundError: If *kid* does not exist in any channel.
        KeysError: On I/O failure.
    """
    channel_id, record = find_key_by_kid(kid)
    index = load_index(channel_id)

    for r in index.keys:
        if r.kid == kid:
            r.status = "revoked"
            if reason:
                r.revocation_reason = reason
            record = r
            break

    save_index(index)
    return record


def find_key_by_kid(kid: str) -> tuple[str, KeyRecord]:
    """Scan all channel indexes for *kid*.

    Returns:
        (channel_id, KeyRecord)

    Raises:
        KeysKidNotFoundError: If *kid* is not found in any index.
    """
    root = keys_root()
    if not root.exists():
        raise KeysKidNotFoundError(
            f"kid={kid!r} not found (keys root {root} does not exist)."
        )
    for channel_id in list_channels():
        try:
            index = load_index(channel_id)
        except (KeysChannelNotFoundError, KeysIndexCorruptError):
            continue
        for r in index.keys:
            if r.kid == kid:
                return channel_id, r
    raise KeysKidNotFoundError(
        f"kid={kid!r} not found in any channel index under {root}."
    )


def active_key_for_channel(channel_id: str) -> KeyRecord:
    """Return the active KeyRecord for *channel_id*.

    Raises:
        KeysChannelNotFoundError: If the channel has no index.
        KeysMissingError: If no active key exists.
    """
    index = load_index(channel_id)
    active = [r for r in index.keys if r.status == "active"]
    if not active:
        raise KeysMissingError(
            f"No active key for channel '{channel_id}'. "
            "Run 'fone keys generate <channel-id>' (and 'rotate' if a pending key exists)."
        )
    return active[0]


def list_channels() -> list[str]:
    """Return sorted channel ids with key indexes, including ids containing slashes."""
    root = keys_root()
    if not root.exists():
        return []
    channels: set[str] = set()
    for path in root.rglob("index.yaml"):
        if not path.is_file():
            continue
        channel_id = path.parent.relative_to(root).as_posix()
        try:
            index = load_index(channel_id)
        except (KeysChannelNotFoundError, KeysIndexCorruptError, KeysFileModeError):
            continue
        channels.add(index.channel_id)
    return sorted(channels)


# ---------------------------------------------------------------------------
# JWKS export
# ---------------------------------------------------------------------------


def export_jwks(
    channel_id: str | None,
    *,
    include_retiring: bool = False,
) -> dict[str, object]:
    """Build a JWKS document for one channel or all channels.

    Args:
        channel_id: If given, export keys for that channel only.
                    If None, export all channels.
        include_retiring: If True, include retiring keys alongside active ones.

    Returns:
        A JWKS dict with a ``"keys"`` list of JWK dicts.

    Raises:
        KeysChannelNotFoundError: If a specific *channel_id* is given and has no index.
    """
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    channels_to_export = [channel_id] if channel_id else list_channels()

    jwk_list: list[dict[str, str]] = []
    for ch_id in channels_to_export:
        try:
            index = load_index(ch_id)
        except KeysChannelNotFoundError:
            if channel_id is not None:
                raise
            continue

        statuses = {"active"}
        if include_retiring:
            statuses.add("retiring")

        for record in index.keys:
            if record.status not in statuses:
                continue

            # Load the public key from the file.
            pub_file = channel_dir(ch_id) / record.public_pem_path
            if not pub_file.exists():
                continue

            from cryptography.hazmat.primitives.serialization import load_pem_public_key

            pub_key = load_pem_public_key(pub_file.read_bytes())
            if not isinstance(pub_key, Ed25519PublicKey):
                continue

            # Ed25519 JWK: {"kty": "OKP", "crv": "Ed25519", "x": "<base64url>", "kid": ...}
            raw_public = pub_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
            x_b64 = base64.urlsafe_b64encode(raw_public).rstrip(b"=").decode("ascii")
            jwk_list.append({
                "kty": "OKP",
                "crv": "Ed25519",
                "alg": "EdDSA",
                "use": "sig",
                "kid": record.kid,
                "x": x_b64,
            })

    return {"keys": jwk_list}
