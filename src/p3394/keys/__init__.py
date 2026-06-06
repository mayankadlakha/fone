"""``p3394.keys`` — agent signing key store (Phase 13).

# Plan: plan/phase-13-asymmetric-keys.md §1 §2

Public surface for Phase 13 item 1:

  - ``KeySigner``  / ``Ed25519Signer`` / ``build_signer`` — signer interface
  - ``KeyRecord``  / ``KeyIndex``                         — index models
  - ``generate_key`` / ``rotate_channel`` / ``revoke_key`` / ``export_jwks``
  - ``active_key_for_channel`` / ``find_key_by_kid``      — store queries
  - Error classes from ``errors.py``

Later waves (items 2, 3, 5) consume these directly.
"""

from __future__ import annotations

from p3394.keys.errors import (
    KeysBackendError,
    KeysChannelNotFoundError,
    KeysError,
    KeysFileModeError,
    KeysIndexCorruptError,
    KeysKidNotFoundError,
    KeysMissingError,
    KeysNoActiveError,
    KeysNoPendingError,
    KeysStatusTransitionError,
)
from p3394.keys.index import KeyAlg, KeyIndex, KeyRecord, KeyStatus, SecretBackend
from p3394.keys.signer import Ed25519Signer, KeySigner, build_signer
from p3394.keys.store import (
    active_key_for_channel,
    channel_dir,
    export_jwks,
    find_key_by_kid,
    generate_key,
    keys_root,
    list_channels,
    load_index,
    revoke_key,
    rotate_channel,
    save_index,
)

__all__ = [
    # errors
    "KeysError",
    "KeysMissingError",
    "KeysNoPendingError",
    "KeysNoActiveError",
    "KeysKidNotFoundError",
    "KeysChannelNotFoundError",
    "KeysIndexCorruptError",
    "KeysFileModeError",
    "KeysBackendError",
    "KeysStatusTransitionError",
    # index models
    "KeyRecord",
    "KeyIndex",
    "KeyStatus",
    "KeyAlg",
    "SecretBackend",
    # signer
    "KeySigner",
    "Ed25519Signer",
    "build_signer",
    # store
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
