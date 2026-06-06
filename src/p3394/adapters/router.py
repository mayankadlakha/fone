"""HandleMessageRouter — channel-agnostic dispatch by ``envelope.message_type``.

Sub-agent 4.4 deliverable per plan/phase-04-adapters-cli.md §5.4.

The router is constructed once per adapter with two dependencies:
  - ``session_management``: a ``SessionManagementHandler`` for the reserved
    ``session.*`` types. Phase 4 ships ``SessionManagementBootstrapStub``
    (sibling module ``bootstrap_stub.py``) as the default; Phase 6 swaps in
    the real handler in a single-file replacement.
  - ``handle_message``: a ``HandleMessageHandler`` provided by the user
    (the agent's own capability runtime).

Classification rules (per route call):
  - ``message_type == "agent.error"``  → terminal sink (RTE-003).
    Returned UNCHANGED. Handlers are NOT invoked. No re-route.
  - ``message_type`` starts with ``"session."`` → ``session_management.handle``.
    If the manifest's ``session.ownership.role`` is not ``OWNER_CAPABLE``,
    raise ``_AdapterAbort`` with RTE-002 (this agent does not own
    session_management; UNKNOWN_CAPABILITY).
  - Speech-act prefix ∈ {request, command, query, configure, delegate,
    negotiate} → ``handle_message.handle``.
  - Anything else → ``_AdapterAbort`` with RTE-001 (UNKNOWN_CAPABILITY).

The router is one-pass: it does NOT re-route handler results. If a
``HandleMessageHandler`` returns an envelope with ``message_type ==
"agent.error"`` (a downstream failure), that envelope flows out
verbatim — the router's contract is single-shot dispatch.

Spec: specs/02-channel-and-channel-adapter.md *Capability Routing*,
      *session.* reserved types route through handle_message*,
      *agent.error on adapter-boundary failure*.
Plan: plan/phase-04-adapters-cli.md §3 A5/A11, §5.4.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal, Protocol

from pydantic import BaseModel, ConfigDict

from p3394.adapters.base import _AdapterAbort
from p3394.security import SecurityViolation, ViolationSeverity, extract_speech_act
from p3394.umf import ReasonCode, UmfEnvelope

if TYPE_CHECKING:
    from p3394.manifest import AgentManifest

__all__ = [
    "HandleMessageHandler",
    "HandleMessageRouter",
    "RoutingDecision",
    "SessionManagementHandler",
]


# ---------------------------------------------------------------------------
# Protocol surfaces (sub-agent 4.4 declares; sub-agent 4.5 / Phase 6 implement)
# ---------------------------------------------------------------------------


class SessionManagementHandler(Protocol):
    """Handles all reserved ``session.*`` message types.

    Phase 4 ships ``SessionManagementBootstrapStub`` (sibling module
    ``bootstrap_stub.py``) as the default; Phase 6 swaps in the real
    five-compartment Session Context handler.
    """

    async def handle(
        self,
        envelope: UmfEnvelope,
        *,
        manifest: AgentManifest,
    ) -> UmfEnvelope: ...


class HandleMessageHandler(Protocol):
    """Handles all non-``session.*`` / non-``agent.error`` message types.

    The user-supplied capability runtime that the manifest's
    ``capability.declarations[*]`` entries describe. Phase 4 does NOT
    ship a default — the orchestrator wires this at adapter construction
    time (sub-agent 4.2's ``serve_cmd.py`` provides a placeholder for
    Phase 4 demonstrations; real deployments inject their own).
    """

    async def handle(
        self,
        envelope: UmfEnvelope,
        *,
        manifest: AgentManifest,
    ) -> UmfEnvelope: ...


# ---------------------------------------------------------------------------
# RoutingDecision (audit record)
# ---------------------------------------------------------------------------


class RoutingDecision(BaseModel):
    """Audit record describing which branch ``HandleMessageRouter.route``
    selected for an inbound envelope.

    Frozen so callers cannot mutate the decision after the route
    completes — the record is what tests, observability, and the
    Phase 9 conformance harness see.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    branch: Literal["session_management", "handle_message", "agent_error_sink"]
    message_type: str
    canonical_session_id: str | None = None


# ---------------------------------------------------------------------------
# Internal violation helpers (sub-agent 4.5 will consolidate into errors.py)
# ---------------------------------------------------------------------------

_CITATION_S2 = "specs/02-channel-and-channel-adapter.md *Capability Routing*"


def _make_router_violation(
    code: str,
    message: str,
    *,
    json_pointer: str = "/message_type",
    reason_code: ReasonCode = ReasonCode.UNKNOWN_CAPABILITY,
) -> SecurityViolation:
    return SecurityViolation(
        code=code,
        severity=ViolationSeverity.ERROR,
        message=message,
        spec_citation=_CITATION_S2,
        json_pointer=json_pointer,
        reason_code=reason_code,
    )


# ---------------------------------------------------------------------------
# HandleMessageRouter
# ---------------------------------------------------------------------------


_AGENT_ERROR = "agent.error"
_SESSION_PREFIX = "session."


class HandleMessageRouter:
    """Channel-agnostic dispatcher for inbound UMF envelopes.

    Constructed once per adapter; ``route`` is called by the base
    adapter's ``_deliver_to_handle_message`` step on every inbound
    envelope that survived security / principal / relationship /
    semantic-block validation.
    """

    def __init__(
        self,
        *,
        session_management: SessionManagementHandler,
        handle_message: HandleMessageHandler,
        manifest: AgentManifest,
    ) -> None:
        self.session_management = session_management
        self.handle_message = handle_message
        self.manifest = manifest

    async def route(
        self,
        envelope: UmfEnvelope,
    ) -> tuple[UmfEnvelope, RoutingDecision]:
        """Classify by ``envelope.message_type`` and dispatch.

        Returns a (envelope, RoutingDecision) tuple. The envelope is
        whatever the chosen handler returned, EXCEPT for the agent.error
        terminal sink which returns the inbound envelope unchanged.

        Raises ``_AdapterAbort`` with RTE-001 (unknown speech-act prefix)
        or RTE-002 (session.* on a non-owner-capable manifest). RTE-003
        is observed-only — the router does not re-route handler results
        even when they are agent.error envelopes (one-pass contract).
        """
        message_type = envelope.message_type
        canonical_session_id = envelope.canonical_session_id

        # Branch 1: agent.error terminal sink (RTE-003).
        if message_type == _AGENT_ERROR:
            return envelope, RoutingDecision(
                branch="agent_error_sink",
                message_type=message_type,
                canonical_session_id=canonical_session_id,
            )

        # Branch 2: session.* family.
        if message_type.startswith(_SESSION_PREFIX):
            if not self._is_owner_capable():
                raise _AdapterAbort(
                    _make_router_violation(
                        "RTE-002",
                        f"Inbound message_type {message_type!r} is a reserved "
                        f"session.* type, but this agent's manifest does not "
                        f"declare session.ownership.role == 'owner_capable'; "
                        f"session_management is not exposed by this agent.",
                    )
                )
            routed_envelope = await self.session_management.handle(
                envelope,
                manifest=self.manifest,
            )
            return routed_envelope, RoutingDecision(
                branch="session_management",
                message_type=message_type,
                canonical_session_id=canonical_session_id,
            )

        # Branch 3: known speech-act prefix → handle_message.
        speech_act = extract_speech_act(message_type)
        if speech_act is None:
            raise _AdapterAbort(
                _make_router_violation(
                    "RTE-001",
                    f"Inbound message_type {message_type!r} is not a "
                    f"recognised type — its prefix is not a known SpeechAct "
                    f"value, not a reserved 'session.*' type, and not "
                    f"'agent.error'.",
                )
            )
        routed_envelope = await self.handle_message.handle(
            envelope,
            manifest=self.manifest,
        )
        return routed_envelope, RoutingDecision(
            branch="handle_message",
            message_type=message_type,
            canonical_session_id=canonical_session_id,
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _is_owner_capable(self) -> bool:
        """Return True iff the bound manifest declares owner-capable role."""
        from p3394.manifest import SessionOwnershipRole

        session = self.manifest.session
        # pragma: no cover — Phase 2 M-100/M-101 guarantee session+ownership
        # present for owner_capable manifests; defensive.
        if session is None or session.ownership is None:  # pragma: no cover
            return False
        return session.ownership.role == SessionOwnershipRole.OWNER_CAPABLE
