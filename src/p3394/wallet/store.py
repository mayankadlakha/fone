"""Wallet store — file I/O and Pydantic models for the per-peer credential store.

# Plan: plan/phase-m-auth-uplift.md §1 §X
# Plan: plan/phase-13-asymmetric-keys.md §C.3 "New auth kind in the wallet"

Layout on disk:
  <wallet_dir>/          mode 0700
  └── <alias>.yaml       mode 0600 — one entry per peer alias

YAML files NEVER contain plaintext secret material.  The ``auth.secret_ref``
field holds a reference string only:
  ``keyring://p3394/<alias>/<channel>/<kind>``
  ``sealed-file:/abs/path``
  ``env:VAR_NAME``

For ``private_key_jwt`` auth there is NO ``secret_ref`` — the signing key is
resolved at call time via ``signing_channel`` from ``~/.p3394/keys/``.

Mode enforcement:
  - save_entry() writes mode 0600 atomically (via a tmp file + os.replace).
  - load_entry() rejects files whose permission bits are looser than 0600
    (e.g. 0644) with WalletFileModeError.

The wallet directory is resolved once per process via wallet_dir():
  1. P3394_WALLET_DIR env var if set.
  2. ~/.p3394/wallet/ otherwise.

Writer rejections (Phase 13):
  - ``auth.kind == "private_key_jwt"`` without ``pinning.jwks_pin_sha256``
    → WalletValidationError("private_key_jwt requires pinning.jwks_pin_sha256").
  - ``auth.kind == "private_key_jwt"`` with a ``signing_channel`` that has no
    active key in ``~/.p3394/keys/``
    → WalletValidationError("signing_channel '<id>' has no active key").
"""

from __future__ import annotations

import contextlib
import os
import stat
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "ChannelAuth",
    "ChannelEntry",
    "ChannelPinning",
    "PrivateKeyJwtAuth",
    "SecretAuth",
    "WalletEntry",
    "WalletError",
    "WalletFileModeError",
    "WalletValidationError",
    "delete_entry",
    "list_entries",
    "load_entry",
    "save_entry",
    "wallet_dir",
]

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class WalletError(Exception):
    """Base class for wallet I/O errors.

    All subclasses include a self-describing message naming what failed and
    what the operator should do.
    """


class WalletFileModeError(WalletError):
    """Raised when a wallet file has permissions looser than 0600.

    Per plan §1: loading a file with mode > 0600 is rejected to prevent
    accidental exposure of the secret_ref strings.
    """


class WalletAliasNotFoundError(WalletError):
    """Raised when an alias does not exist in the wallet."""


class WalletChannelNotFoundError(WalletError):
    """Raised when a channel id does not exist in a wallet entry."""


class WalletValidationError(WalletError):
    """Raised by save_entry() when a wallet entry fails business-rule validation.

    Distinct from Pydantic ValidationError: this fires after model construction
    for cross-field and external-state checks (e.g. "signing_channel has no
    active key").
    """


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

SecretAuthKind = Literal["bearer", "api_key", "mtls"]
SecretBackend = Literal["keyring", "sealed-file", "env"]
# All auth kinds including Phase 13 private_key_jwt.
AuthKind = Literal["bearer", "api_key", "mtls", "private_key_jwt"]


class SecretAuth(BaseModel):
    """Authentication via a stored secret (bearer / api_key / mtls).

    ``secret_ref`` is a reference string — never plaintext.
    ``secret_backend`` is recorded explicitly so that ``peers list`` can
    display it and so that resolve_secret() can validate the ref scheme
    matches the recorded backend.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    kind: SecretAuthKind
    secret_ref: str = Field(
        description=(
            "Opaque reference to the credential in the chosen backend. "
            "Schemes: keyring://p3394/<alias>/<channel>/<kind>, "
            "sealed-file:/abs/path, env:VAR_NAME."
        )
    )
    secret_backend: SecretBackend = Field(
        description=(
            "Backend that holds the secret.  Must match the scheme of secret_ref. "
            "Recorded explicitly so operators can audit which backend backs each channel."
        )
    )


class PrivateKeyJwtAuth(BaseModel):
    """Authentication via a self-signed JWT (Phase 13 private_key_jwt).

    No ``secret_ref`` — the signing key is resolved at call time via
    ``signing_channel`` from ``~/.p3394/keys/<signing_channel>/``.

    Plan: plan/phase-13-asymmetric-keys.md §C.3.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    kind: Literal["private_key_jwt"]
    signing_channel: str = Field(
        description=(
            "Channel id whose active signing key is used to sign assertions toward "
            "this peer.  MUST equal a manifest.channels[*].id for which at least one "
            "active key exists in ~/.p3394/keys/<signing_channel>/."
        )
    )
    assertion_ttl_seconds: int = Field(
        default=60,
        ge=10,
        le=300,
        description=(
            "Lifetime of each self-signed JWT assertion in seconds. "
            "Default 60; range [10, 300].  Matches the spec recommendation for "
            "short-lived client assertions (RFC 7523)."
        ),
    )
    include_principal_claims: bool = Field(
        default=True,
        description=(
            "When True (default), include person/org/role claims from the operator's "
            "ServicePrincipal profile in the JWT assertion body. "
            "Set False only for single-tenant peers where principal propagation is "
            "not required."
        ),
    )


# Discriminated union over the two auth shapes.
# Pydantic v2 discriminated union: the ``kind`` field drives dispatch.
ChannelAuth = Annotated[
    SecretAuth | PrivateKeyJwtAuth,
    Field(discriminator="kind"),
]


class ChannelPinning(BaseModel):
    """Optional TLS / JWKS pinning for a channel (informative for step 1; enforced in step 2+)."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    jwks_url: str | None = None
    jwks_pin_sha256: str | None = None
    tls_spki_pin_sha256: str | None = None


class ChannelEntry(BaseModel):
    """Per-channel connection record inside a WalletEntry.

    ``base_url`` is the channel's HTTP base URL.
    ``audience`` MUST equal ``manifest.channels[*].id`` on the remote so
    that the JWT ``aud`` and the principal-mapping target stay consistent.

    For ``private_key_jwt`` auth, ``pinning.jwks_pin_sha256`` MUST be set
    (enforced in save_entry, not here, to surface a distinct user-facing error
    rather than a Pydantic ValidationError).
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    base_url: str
    audience: str
    auth: ChannelAuth
    pinning: ChannelPinning | None = None
    last_used_at: datetime | None = None


class WalletEntry(BaseModel):
    """One entry in the wallet — represents a single peer (one or more channels).

    ``alias`` is a short operator-friendly local name.  It never appears
    on the wire; wire identity uses ``manifest.channels[*].id``.

    ``channels`` keys MUST equal the remote's ``manifest.channels[*].id``.

    ``expected_relationship`` is informative only; not enforced wire-side.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    alias: str
    channels: dict[str, ChannelEntry] = Field(default_factory=dict)
    expected_relationship: str | None = Field(
        default=None,
        description=(
            "Informative hint. Not enforced on the wire. "
            "Typical values: 'peer', 'client', 'owner'."
        ),
    )


# ---------------------------------------------------------------------------
# Wallet directory resolution
# ---------------------------------------------------------------------------


def wallet_dir() -> Path:
    """Return the wallet directory, creating it (mode 0700) if absent.

    Resolution order:
      1. ``P3394_WALLET_DIR`` env var — used by tests and CI.
      2. ``~/.p3394/wallet/`` — user-scoped default.

    On POSIX the directory is created with mode 0700 so other users on the
    host cannot list or read wallet files.  On Windows the user-profile NTFS
    ACL is relied upon (no-op).
    """
    env_override = os.environ.get("P3394_WALLET_DIR")
    if env_override:
        root = Path(env_override).expanduser().resolve()
    else:
        root = Path.home() / ".p3394" / "wallet"

    root.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            os.chmod(root, 0o700)

    return root


# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------


def _entry_path(alias: str) -> Path:
    """Return the path to ``<alias>.yaml`` in the wallet directory."""
    return wallet_dir() / f"{alias}.yaml"


def _check_file_mode(path: Path) -> None:
    """Raise WalletFileModeError if *path* is readable by group/other.

    Skipped on Windows where Unix permission bits do not apply.
    """
    if sys.platform == "win32":
        return
    file_stat = path.stat()
    # Isolate the permission bits.
    mode_bits = stat.S_IMODE(file_stat.st_mode)
    # 0600 means only owner read+write.  Any group/other bits are too loose.
    excess = mode_bits & ~0o600
    if excess != 0:
        bad_octal = oct(mode_bits)
        raise WalletFileModeError(
            f"Wallet file {path} has permissions {bad_octal} which are looser than "
            f"the required 0600.  Fix with: chmod 0600 {path}"
        )


def _write_mode_600(path: Path, content: str) -> None:
    """Write *content* to *path* atomically with mode 0600.

    Uses a sibling temp file + os.replace() so the operation is atomic on
    POSIX.  The temp file is created with mode 0600 from the start so the
    plaintext window is zero-length.
    """
    parent = path.parent
    # Write to a temp file in the same directory to allow os.replace().
    fd, tmp_path_str = tempfile.mkstemp(dir=parent, suffix=".tmp")
    tmp_path = Path(tmp_path_str)
    try:
        # Set mode before writing content.
        if sys.platform != "win32":
            os.chmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except Exception:
        # Clean up the temp file on error; suppress secondary exceptions.
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


# ---------------------------------------------------------------------------
# Public I/O helpers
# ---------------------------------------------------------------------------


def _validate_private_key_jwt_channel(
    channel_id: str,
    auth: PrivateKeyJwtAuth,
    pinning: ChannelPinning | None,
) -> None:
    """Raise WalletValidationError for a private_key_jwt channel entry that fails validation.

    Checks (Phase 13 §C.3 writer rejections):
      1. ``pinning.jwks_pin_sha256`` must be set.
      2. ``signing_channel`` must have at least one active key in ~/.p3394/keys/.

    Args:
        channel_id: The channel key in the WalletEntry.channels dict (for error messages).
        auth:       The PrivateKeyJwtAuth object to validate.
        pinning:    The ChannelPinning for the entry, or None.

    Raises:
        WalletValidationError: With a self-describing error for each violation.
    """
    # Rejection 1: pinning.jwks_pin_sha256 required.
    if pinning is None or not pinning.jwks_pin_sha256:
        raise WalletValidationError(
            f"private_key_jwt requires pinning.jwks_pin_sha256 for channel '{channel_id}'. "
            "Without a pinned JWKS, federated trust degrades to 'whoever owns the DNS name'. "
            "Set --jwks-pin when adding or editing this channel."
        )

    # Rejection 2: signing_channel must have an active key.
    # Deferred import: p3394.keys has no dependency on p3394.wallet, so no cycle.
    signing_channel = auth.signing_channel
    try:
        from p3394.keys.store import active_key_for_channel

        active_key_for_channel(signing_channel)
    except Exception as exc:
        # Catch both KeysChannelNotFoundError and KeysMissingError.
        raise WalletValidationError(
            f"signing_channel '{signing_channel}' has no active key in ~/.p3394/keys/. "
            f"Run 'fone keys generate {signing_channel}' to create a key. "
            f"(detail: {exc})"
        ) from exc


def save_entry(entry: WalletEntry) -> Path:
    """Persist *entry* to ``<wallet_dir>/<alias>.yaml`` at mode 0600.

    Phase 13 writer rejections (applied before writing):
      - ``auth.kind == "private_key_jwt"`` without ``pinning.jwks_pin_sha256``
        → WalletValidationError.
      - ``auth.kind == "private_key_jwt"`` with a ``signing_channel`` that has
        no active key in ``~/.p3394/keys/``
        → WalletValidationError.

    Returns the path written.

    Raises:
        WalletValidationError: When a business-rule check fails (Phase 13).
        WalletError: On unexpected I/O failure.
    """
    # Phase 13: validate private_key_jwt channel entries before writing.
    for channel_id, ch in entry.channels.items():
        if isinstance(ch.auth, PrivateKeyJwtAuth):
            _validate_private_key_jwt_channel(channel_id, ch.auth, ch.pinning)

    path = _entry_path(entry.alias)
    content = yaml.dump(
        entry.model_dump(mode="json", exclude_none=True),
        default_flow_style=False,
        allow_unicode=True,
        sort_keys=True,
    )
    try:
        _write_mode_600(path, content)
    except OSError as exc:
        raise WalletError(
            f"Failed to write wallet entry '{entry.alias}' to {path}: {exc}. "
            "Check that the wallet directory is writable."
        ) from exc
    return path


def load_entry(alias: str) -> WalletEntry:
    """Load and validate the wallet entry for *alias*.

    Raises:
        WalletAliasNotFoundError: If ``<alias>.yaml`` does not exist.
        WalletFileModeError: If the file has permissions looser than 0600.
        WalletError: On parse or validation failure.
    """
    path = _entry_path(alias)
    if not path.exists():
        raise WalletAliasNotFoundError(
            f"No wallet entry found for alias '{alias}'. "
            f"Expected file: {path}. "
            "Run 'fone peers add' to create an entry."
        )
    _check_file_mode(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise WalletError(
            f"Failed to parse wallet file {path}: {exc}. "
            "The file may be corrupted.  Delete it and run 'fone peers add' to recreate."
        ) from exc
    if raw is None:
        raw = {}
    try:
        return WalletEntry.model_validate(raw)
    except Exception as exc:
        raise WalletError(
            f"Wallet entry '{alias}' at {path} failed schema validation: {exc}. "
            "The file may have been manually edited and is no longer valid."
        ) from exc


def delete_entry(alias: str) -> bool:
    """Delete the wallet file for *alias*.

    Returns True if the file existed and was deleted, False if it was not found.
    """
    path = _entry_path(alias)
    if not path.exists():
        return False
    path.unlink()
    return True


def list_entries() -> list[str]:
    """Return sorted list of all alias names present in the wallet directory."""
    root = wallet_dir()
    return sorted(p.stem for p in root.glob("*.yaml"))
