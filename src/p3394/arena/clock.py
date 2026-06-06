"""Clock abstractions for Arena-owned timestamps."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol

__all__ = ["ArenaClock", "UtcArenaClock"]


class ArenaClock(Protocol):
    """Injectable clock for deterministic Arena deadline behavior."""

    def now(self) -> datetime:
        """Return the current Arena time."""
        ...


class UtcArenaClock:
    """Production clock backed by the UTC wall clock."""

    def now(self) -> datetime:
        return datetime.now(UTC)
