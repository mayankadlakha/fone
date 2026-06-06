"""Best-effort Arena health probes.

Health checks are informative runtime behavior. They never change the P3394
wire contract; callers inject a probe implementation that knows how to check a
peer reference in the local deployment.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from p3394.arena.models import ParticipantLease

__all__ = ["ArenaHealthProbe", "NoopArenaHealthProbe"]


@runtime_checkable
class ArenaHealthProbe(Protocol):
    """Probe one participant lease for liveness."""

    async def is_healthy(self, lease: ParticipantLease) -> bool:
        """Return ``True`` when the participant appears reachable."""
        ...


class NoopArenaHealthProbe:
    """Default health probe used when no deployment-specific probe is configured."""

    async def is_healthy(self, lease: ParticipantLease) -> bool:
        del lease
        return True
