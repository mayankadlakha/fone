"""Arena storage and model errors."""

from __future__ import annotations

__all__ = [
    "ArenaError",
    "ArenaClosedError",
    "ArenaConflictError",
    "ArenaNotFoundError",
    "ArenaPolicyError",
    "ArenaStoreError",
    "JoinRequestNotFoundError",
]


class ArenaError(Exception):
    """Base class for Arena runtime failures."""


class ArenaNotFoundError(ArenaError):
    """Raised when an arena id cannot be inspected or updated."""


class ArenaClosedError(ArenaError):
    """Raised when a mutating operation targets a closing or closed arena."""


class ArenaConflictError(ArenaError):
    """Raised when an arena write observes a stale state version."""


class ArenaPolicyError(ArenaError):
    """Raised when an arena operation violates local admission or runtime policy."""


class JoinRequestNotFoundError(ArenaError):
    """Raised when an admission request id cannot be resolved."""


class ArenaStoreError(ArenaError):
    """Raised by arena storage backends on persistence failure."""
