"""Error code constants for the key store.

# Plan: plan/phase-13-asymmetric-keys.md §1 "CRUD commands"

These constants are the canonical error codes emitted by the key store and CLI.
They are bare strings — no message coupling to logging here.

Usage pattern mirrors src/p3394/adapters/errors.py: define string constants and
raise KeysError subclasses at call sites.  The CLI layer maps codes to
human-readable messages.
"""

from __future__ import annotations

__all__ = [
    "KEYS_MISSING",
    "KEYS_NO_PENDING",
    "KEYS_NO_ACTIVE",
    "KEYS_KID_NOT_FOUND",
    "KEYS_CHANNEL_NOT_FOUND",
    "KEYS_ALREADY_ACTIVE",
    "KEYS_STATUS_INVALID_TRANSITION",
    "KEYS_INDEX_CORRUPT",
    "KEYS_FILE_MODE_ERROR",
    "KEYS_BACKEND_ERROR",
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
]

# ---------------------------------------------------------------------------
# Code constants
# ---------------------------------------------------------------------------

KEYS_MISSING: str = "KEYS-MISSING"
"""Channel declares outbound.mode=private_key_jwt but has no active key."""

KEYS_NO_PENDING: str = "KEYS-NO-PENDING"
"""rotate was called but no pending key exists for the channel."""

KEYS_NO_ACTIVE: str = "KEYS-NO-ACTIVE"
"""An operation requires an active key but none exists (e.g. after revoke)."""

KEYS_KID_NOT_FOUND: str = "KEYS-KID-NOT-FOUND"
"""The requested kid does not exist in any channel index."""

KEYS_CHANNEL_NOT_FOUND: str = "KEYS-CHANNEL-NOT-FOUND"
"""The requested channel_id has no key directory / index."""

KEYS_ALREADY_ACTIVE: str = "KEYS-ALREADY-ACTIVE"
"""generate was called but an active key already exists (key becomes pending)."""

KEYS_STATUS_INVALID_TRANSITION: str = "KEYS-STATUS-INVALID-TRANSITION"
"""A state machine transition was attempted that the status machine forbids."""

KEYS_INDEX_CORRUPT: str = "KEYS-INDEX-CORRUPT"
"""The index.yaml file failed Pydantic validation or YAML parsing."""

KEYS_FILE_MODE_ERROR: str = "KEYS-FILE-MODE-ERROR"
"""A key file has permissions looser than required (e.g. 0644 instead of 0600)."""

KEYS_BACKEND_ERROR: str = "KEYS-BACKEND-ERROR"
"""Secret backend (keyring / sealed-file / file) returned an error."""

# ---------------------------------------------------------------------------
# Exception hierarchy
# ---------------------------------------------------------------------------


class KeysError(Exception):
    """Base class for all key-store errors.

    All subclasses include a self-describing message naming what failed and
    what the operator should do.
    """


class KeysMissingError(KeysError):
    """No active key exists for a channel that requires one."""


class KeysNoPendingError(KeysError):
    """rotate called but no pending key exists."""


class KeysNoActiveError(KeysError):
    """Operation requires an active key but none exists."""


class KeysKidNotFoundError(KeysError):
    """Requested kid does not exist."""


class KeysChannelNotFoundError(KeysError):
    """Requested channel_id has no key directory/index."""


class KeysIndexCorruptError(KeysError):
    """index.yaml failed validation."""


class KeysFileModeError(KeysError):
    """Key file has permissions looser than required."""


class KeysBackendError(KeysError):
    """Secret backend returned an error."""


class KeysStatusTransitionError(KeysError):
    """Forbidden status machine transition was attempted."""
