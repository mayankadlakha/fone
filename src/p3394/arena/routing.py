"""Deterministic Arena routing decisions.

This module captures the implementation-layer choice between reusing a
correlation tag for stateless peers and creating/reusing child sessions for
owner-capable peers. The actual outbound transport remains outside this layer.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from p3394.arena.models import HostedSession, ParticipantLease, PolicyEnvelope

__all__ = ["ArenaRouteAction", "ArenaRouteDecision", "ArenaRoutingPolicy"]


class ArenaRouteAction(StrEnum):
    """Action selected for a routed peer call."""

    CORRELATION_TAG = "correlation_tag"
    CREATE_CHILD_SESSION = "create_child_session"
    REUSE_CHILD_SESSION = "reuse_child_session"


@dataclass(frozen=True)
class ArenaRouteDecision:
    """Arena-local routing decision for a peer call."""

    action: ArenaRouteAction
    target_session_id: str | None = None
    reason: str = ""


class ArenaRoutingPolicy:
    """Small policy helper for peer/session routing choices."""

    def decide(
        self,
        *,
        participant: ParticipantLease,
        current_session_id: str,
        existing_child: HostedSession | None,
        policy: PolicyEnvelope,
    ) -> ArenaRouteDecision:
        if existing_child is not None:
            return ArenaRouteDecision(
                action=ArenaRouteAction.REUSE_CHILD_SESSION,
                target_session_id=existing_child.canonical_session_id,
                reason="active child session already exists for participant",
            )

        owner_capable = "owner_capable" in participant.capabilities
        strategy = str(policy.routing.get("owner_capable_peer_strategy", "child_session"))
        if owner_capable and strategy == "child_session":
            return ArenaRouteDecision(
                action=ArenaRouteAction.CREATE_CHILD_SESSION,
                reason="owner-capable participant requires continuity",
            )

        return ArenaRouteDecision(
            action=ArenaRouteAction.CORRELATION_TAG,
            target_session_id=current_session_id,
            reason="stateless or bootstrap-only participant uses opaque correlation tag",
        )
