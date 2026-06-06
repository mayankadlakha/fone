"""Security context elevation runtime — closes Phase 6 SEC-002 deferral.

Phase 7 deliverable per plan/phase-07-session-nesting.md §5.5 (sub-agent 7.5).

Pre-landed by the orchestrator with the public surface (``ElevationRequest``,
``ElevationGrant``, ``ElevationRuntime`` class signature). Sub-agent 7.5 fills
in the bodies, ships ``tests/session/test_elevation.py``, and adds
``SessionElevationRequestBody`` / ``SessionElevationGrantBody`` to
``umf/session_bodies.py`` (plan A21 / A22 — file-ownership exception per §7).

Spec: specs/05-security.md *Security Context Elevation Protocol*;
      specs/04-session.md line 285 (max_elevation / timeout / cooldown).
Plan: plan/phase-07-session-nesting.md A1, A4, A8, A20, A21, A22, §5.5.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict

from p3394.security import (
    SecurityViolation,
    ViolationSeverity,
    non_escalation_allows,
    relationship_ceiling_for,
    violation_to_agent_error,
)
from p3394.umf import (
    EnvelopeMetadata,
    ReasonCode,
    SecurityContextLevel,
    ServicePrincipal,
    UmfEnvelope,
)
from p3394.umf.session_bodies import (
    SessionElevationGrantBody,
    SessionElevationRequestBody,
)

if TYPE_CHECKING:
    from p3394.manifest import AgentManifest
    from p3394.session.storage import SessionRecord, SessionStore

__all__ = [
    "ElevationGrant",
    "ElevationRequest",
    "ElevationRuntime",
]

# ---------------------------------------------------------------------------
# Invariant code constants (ESC-001..006)
# ---------------------------------------------------------------------------

ESC_001 = "ESC-001"
"""Elevation request against a session with no manifest elevation policy."""

ESC_002 = "ESC-002"
"""Elevation count would exceed max_elevation_per_session."""

ESC_003 = "ESC-003"
"""Grant expires_at - now exceeds elevation_timeout_ms."""

ESC_004 = "ESC-004"
"""Elevation request within cooldown_after_failure_ms of last denial."""

ESC_005 = "ESC-005"
"""Granted level exceeds relationship ceiling or parent_security_ceiling."""

ESC_006 = "ESC-006"
"""Denied grant: failure counter advanced, cooldown started."""

# ---------------------------------------------------------------------------
# Reserved context_variables keys for elevation state (plan §5.5)
# ---------------------------------------------------------------------------

_KEY_COUNT = "/__elevation/count"
_KEY_LAST_FAILURE_AT = "/__elevation/last_failure_at"
_KEY_EXPIRES_AT = "/__elevation/expires_at"

# Spec citation used across violations
_CITATION_ESC = "specs/05-security.md *Security Context Elevation Protocol*"
_CITATION_S4 = "specs/04-session.md line 285 (elevation constraints)"


def _utcnow() -> datetime:
    """Default clock for the elevation runtime — UTC datetime."""
    return datetime.now(tz=UTC)


# ---------------------------------------------------------------------------
# ElevationRequest — runtime record of a participant request
# ---------------------------------------------------------------------------


class ElevationRequest(BaseModel):
    """A participant's request for security context elevation.

    Issued by an authenticated participant; the runtime validates ESC-001..004
    before forwarding to the owner-side decision step.

    Spec: §5 *Security Context Elevation Protocol*; §4 line 285 (anti-abuse
          constraints).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: str
    requester_principal: ServicePrincipal
    requested_level: SecurityContextLevel
    reason: str
    requested_at: datetime


# ---------------------------------------------------------------------------
# ElevationGrant — runtime record of an owner decision
# ---------------------------------------------------------------------------


class ElevationGrant(BaseModel):
    """An owner-authored elevation decision (accepted or denied).

    Plan A20: the decision is policy-driven (auto-accept if policy allows;
    auto-deny otherwise). Interactive review is application-level (Phase 10).

    Spec: §5 elevation protocol.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: str
    granted_level: SecurityContextLevel
    expires_at: datetime
    decision: Literal["accepted", "denied"]
    reason: str
    issued_at: datetime
    issued_by_principal: ServicePrincipal


# ---------------------------------------------------------------------------
# ElevationRuntime
# ---------------------------------------------------------------------------


def _esc_violation(
    code: str,
    message: str,
    *,
    json_pointer: str = "/body",
    reason_code: ReasonCode = ReasonCode.AUTHENTICATION_FAILED,
    severity: ViolationSeverity = ViolationSeverity.ERROR,
) -> SecurityViolation:
    """Build a SecurityViolation for an ESC-xxx invariant."""
    return SecurityViolation(
        code=code,
        severity=severity,
        message=message,
        spec_citation=_CITATION_ESC,
        json_pointer=json_pointer,
        reason_code=reason_code,
    )


def _error_envelope(
    violation: SecurityViolation,
    envelope: UmfEnvelope,
) -> UmfEnvelope:
    """Lift a SecurityViolation into an ``agent.error`` response envelope."""
    return violation_to_agent_error(
        violation,
        message_id=f"esc-err:{envelope.message_id}:{uuid.uuid4().hex[:8]}",
        sender=envelope.recipient,
        recipient=envelope.sender,
        correlation_id=envelope.message_id,
        canonical_session_id=envelope.canonical_session_id,
    )


def _ack_envelope(
    envelope: UmfEnvelope,
    *,
    message_type: str,
    body: SessionElevationRequestBody | SessionElevationGrantBody,
    record: SessionRecord,
) -> UmfEnvelope:
    """Build an acknowledgement envelope for an elevation message."""
    metadata = EnvelopeMetadata(
        session_lifecycle=record.lifecycle_state,
        session_owner=record.owner,
        session_epoch=record.context.epoch,
        invoked_capability="session_management",
        security_context_level=record.security_context_level,
    )
    return UmfEnvelope(
        message_id=f"esc-ack:{envelope.message_id}:{uuid.uuid4().hex[:8]}",
        sender=envelope.recipient,
        recipient=envelope.sender,
        message_type=message_type,
        content_type="application/json",
        body=body,
        correlation_id=envelope.message_id,
        canonical_session_id=envelope.canonical_session_id,
        metadata=metadata,
    )


class ElevationRuntime:
    """Per-session elevation tracker. Closes Phase 6 SEC-002.

    Sub-agent 7.5 owns the bodies. Plan §5.5 invariants: ESC-001..006.

    The runtime tracks elevation state in reserved ``context_variables``
    entries on the ``SessionRecord`` (plan §5.5):
      - ``/__elevation/count`` (int): successful elevation count this session.
      - ``/__elevation/last_failure_at`` (ISO str | None): timestamp of last
        denied elevation attempt. Used by ESC-004 cooldown check.
      - ``/__elevation/expires_at`` (ISO str | None): expiry time of the most
        recent accepted grant. Used by lazy expiry enforcement.

    Plan A20: the runtime is policy-driven. It does NOT prompt; deployments
    that want interactive review wrap this runtime at the application layer.

    Spec: §5 elevation protocol; §4 line 285.
    """

    def __init__(
        self,
        *,
        store: SessionStore,
        clock: Callable[[], datetime] = _utcnow,
    ) -> None:
        """Initialise with store handle + injectable clock for tests.

        Args:
          store: The shared ``SessionStore``. The runtime updates the
              session's ``security_context_level`` on accepted grants and
              records elevation/failure counters in reserved
              ``context_variables`` entries.
          clock: Test seam; defaults to UTC ``datetime.now``.
        """
        self._store = store
        self._clock = clock

    def _get_elevation_count(self, record: SessionRecord) -> int:
        """Return the current elevation count from context_variables."""
        return int(record.context.context_variables.get(_KEY_COUNT, 0))

    def _get_last_failure_at(self, record: SessionRecord) -> datetime | None:
        """Return the last failure timestamp from context_variables, or None."""
        raw = record.context.context_variables.get(_KEY_LAST_FAILURE_AT)
        if raw is None:
            return None
        return datetime.fromisoformat(str(raw))

    def _get_expires_at(self, record: SessionRecord) -> datetime | None:
        """Return the grant expiry timestamp from context_variables, or None."""
        raw = record.context.context_variables.get(_KEY_EXPIRES_AT)
        if raw is None:
            return None
        return datetime.fromisoformat(str(raw))

    def _update_context_vars(
        self,
        record: SessionRecord,
        updates: dict[str, object],
    ) -> SessionRecord:
        """Return a new SessionRecord with updated context_variables.

        Merges ``updates`` into the existing context_variables dict and
        returns a new frozen record via ``model_copy``.
        """
        new_vars = dict(record.context.context_variables)
        new_vars.update(updates)
        new_context = record.context.model_copy(update={"context_variables": new_vars})
        return record.model_copy(
            update={
                "context": new_context,
                "last_activity_at": self._clock(),
            }
        )

    def check_and_reset_expired_grant(self, record: SessionRecord) -> SessionRecord:
        """Lazy expiry: if the current grant has expired, reset to STANDARD.

        Called by the dispatcher on every inbound message that is NOT
        ``session.elevation.request`` / ``session.elevation.grant``, mirroring
        the Phase 6 A19 idle-timeout pattern.

        Returns a (potentially updated) record. The caller is responsible for
        persisting the record if it changed.

        Spec: §5 elevation protocol (expiry is lazy, not timer-driven).
        Plan: plan/phase-07-session-nesting.md §5.5 "Lazy timeout enforcement".
        """
        if record.security_context_level == SecurityContextLevel.STANDARD:
            return record

        expires_at = self._get_expires_at(record)
        if expires_at is None:
            return record

        now = self._clock()
        if now >= expires_at:
            # Reset to STANDARD; clear the expires_at key.
            new_vars = dict(record.context.context_variables)
            new_vars.pop(_KEY_EXPIRES_AT, None)
            new_context = record.context.model_copy(update={"context_variables": new_vars})
            return record.model_copy(
                update={
                    "security_context_level": SecurityContextLevel.STANDARD,
                    "context": new_context,
                    "last_activity_at": now,
                }
            )
        return record

    async def request_elevation(
        self,
        envelope: UmfEnvelope,
        body: SessionElevationRequestBody,
        record: SessionRecord,
        *,
        manifest: AgentManifest,
    ) -> UmfEnvelope:
        """Validate ESC-001..004, then issue an auto-policy grant.

        Steps:
          1. ESC-001: ``manifest.security_context_policy.elevation_constraints``
             MUST be present + non-empty.
          2. ESC-002: per-session elevation count + 1 MUST NOT exceed
             ``max_elevation_per_session``.
          3. ESC-004: NOT within ``cooldown_after_failure_ms`` of last denial.
          4. Build ``ElevationRequest`` runtime record.
          5. Apply policy decision (auto-accept / auto-deny per plan A20).
          6. Build ``SessionElevationGrantBody`` envelope; call issue_grant.

        Spec: §5 elevation protocol; §4 line 285.
        Plan: plan/phase-07-session-nesting.md §5.5.
        """
        now = self._clock()
        policy = manifest.security_context_policy

        # ESC-001: elevation_constraints MUST be present and non-empty.
        if policy is None or policy.elevation_constraints is None:
            return _error_envelope(
                _esc_violation(
                    ESC_001,
                    (
                        "An elevation request requires the manifest to declare "
                        "security_context_policy.elevation_constraints; "
                        "no such policy is present in this manifest (ESC-001)."
                    ),
                    json_pointer="/manifest/security_context_policy",
                    reason_code=ReasonCode.AUTHENTICATION_FAILED,
                ),
                envelope,
            )

        constraints = policy.elevation_constraints

        # ESC-002: per-session elevation count check.
        if constraints.max_elevation_per_session is not None:
            current_count = self._get_elevation_count(record)
            if current_count + 1 > constraints.max_elevation_per_session:
                return _error_envelope(
                    _esc_violation(
                        ESC_002,
                        (
                            f"Elevation quota exhausted: "
                            f"elevations_used={current_count}, "
                            f"max_elevation_per_session="
                            f"{constraints.max_elevation_per_session}. "
                            "No further elevations are permitted this session (ESC-002)."
                        ),
                        json_pointer="/body/session_id",
                        reason_code=ReasonCode.AUTHENTICATION_FAILED,
                    ),
                    envelope,
                )

        # ESC-004: cooldown after failure check.
        if constraints.cooldown_after_failure_ms is not None:
            last_failure = self._get_last_failure_at(record)
            if last_failure is not None:
                cooldown = timedelta(milliseconds=constraints.cooldown_after_failure_ms)
                earliest_retry = last_failure + cooldown
                if now < earliest_retry:
                    return _error_envelope(
                        _esc_violation(
                            ESC_004,
                            (
                                f"Cooldown period has not elapsed. "
                                f"Last failure at {last_failure.isoformat()}; "
                                f"cooldown {constraints.cooldown_after_failure_ms} ms; "
                                f"earliest retry at {earliest_retry.isoformat()}; "
                                f"now {now.isoformat()} (ESC-004)."
                            ),
                            json_pointer="/body/session_id",
                            reason_code=ReasonCode.AUTHENTICATION_FAILED,
                        ),
                        envelope,
                    )

        # Policy auto-decision (plan A20): auto-accept if the requested level is
        # declared in the policy; otherwise auto-deny.
        requested_level = body.requested_level
        if policy.levels and requested_level in policy.levels:
            decision: Literal["accepted", "denied"] = "accepted"
            grant_reason = (
                f"Auto-accepted by policy: level {requested_level.value!r} "
                "is declared in security_context_policy.levels."
            )
        else:
            decision = "denied"
            grant_reason = (
                f"Auto-denied by policy: level {requested_level.value!r} "
                "is not declared in security_context_policy.levels."
            )

        # Build grant body with a TTL from elevation_timeout_ms (or a generous
        # default when no timeout is declared — far future).
        if constraints.elevation_timeout_ms is not None:
            expires_at = now + timedelta(milliseconds=constraints.elevation_timeout_ms)
        else:
            # No timeout declared — grant expires far in the future (24 h).
            expires_at = now + timedelta(hours=24)

        grant_body = SessionElevationGrantBody(
            session_id=body.session_id,
            granted_level=requested_level,
            expires_at=expires_at,
            decision=decision,
            reason=grant_reason,
            expected_epoch=body.expected_epoch,
        )

        return await self.issue_grant(
            envelope,
            grant_body,
            record,
            manifest=manifest,
        )

    async def issue_grant(
        self,
        envelope: UmfEnvelope,
        body: SessionElevationGrantBody,
        record: SessionRecord,
        *,
        manifest: AgentManifest,
    ) -> UmfEnvelope:
        """Apply an owner-authored elevation grant decision.

        Steps:
          1. ESC-003: ``expires_at - now <= elevation_timeout_ms``.
          2. ESC-005: ``granted_level`` MUST NOT exceed Phase 3
             ``relationship_ceiling_for(envelope.metadata.relationship)``;
             AND for child sessions, MUST NOT exceed
             ``record.nesting_link.parent_security_ceiling`` (NST-006 re-affirmed).
          3. On ``decision == "accepted"``: write
             ``record.security_context_level = granted_level`` under lock.
          4. On ``decision == "denied"``: increment failure counter;
             ``record.security_context_level`` unchanged (ESC-006 audit).
          5. Persist record; return acknowledgement envelope.

        Spec: §5 elevation; §4 lines 285, 289 (delegation ceiling at nesting).
        """
        now = self._clock()
        policy = manifest.security_context_policy
        constraints = policy.elevation_constraints if policy is not None else None

        # ESC-003: expires_at - now MUST NOT exceed elevation_timeout_ms.
        if constraints is not None and constraints.elevation_timeout_ms is not None:
            remaining_ms = (body.expires_at - now).total_seconds() * 1000
            if remaining_ms > constraints.elevation_timeout_ms:
                return _error_envelope(
                    _esc_violation(
                        ESC_003,
                        (
                            f"Grant expires_at - now ({remaining_ms:.0f} ms) exceeds "
                            f"elevation_timeout_ms ({constraints.elevation_timeout_ms} ms). "
                            "The grant TTL is too large (ESC-003)."
                        ),
                        json_pointer="/body/expires_at",
                        reason_code=ReasonCode.MALFORMED_INPUT,
                    ),
                    envelope,
                )

        # ESC-005: granted_level MUST NOT exceed the relationship ceiling.
        relationship_name = (
            envelope.metadata.relationship.value
            if envelope.metadata.relationship is not None
            else "client"  # conservative default
        )
        ceiling = relationship_ceiling_for(relationship_name, manifest)

        if not non_escalation_allows(ceiling, body.granted_level):
            return _error_envelope(
                _esc_violation(
                    ESC_005,
                    (
                        f"Granted level {body.granted_level.value!r} exceeds the "
                        f"relationship ceiling {ceiling.value!r} "
                        f"(relationship={relationship_name!r}). "
                        "Non-escalation invariant violated (ESC-005)."
                    ),
                    json_pointer="/body/granted_level",
                    reason_code=ReasonCode.AUTHENTICATION_FAILED,
                ),
                envelope,
            )

        # ESC-005 / NST-006 re-affirmed: for child sessions, granted_level MUST
        # NOT exceed nesting_link.parent_security_ceiling.
        if record.nesting_link is not None:
            parent_ceiling = record.nesting_link.parent_security_ceiling
            if not non_escalation_allows(parent_ceiling, body.granted_level):
                return _error_envelope(
                    _esc_violation(
                        ESC_005,
                        (
                            f"Granted level {body.granted_level.value!r} exceeds the "
                            f"parent_security_ceiling {parent_ceiling.value!r} "
                            "declared in nesting_link. "
                            "NST-006 re-affirmed: child sessions cannot exceed their "
                            "parent's security ceiling (ESC-005 / NST-006)."
                        ),
                        json_pointer="/body/granted_level",
                        reason_code=ReasonCode.AUTHENTICATION_FAILED,
                    ),
                    envelope,
                )

        canonical_session_id = envelope.canonical_session_id or record.canonical_session_id

        if body.decision == "accepted":
            # On accepted: update security_context_level + elevation count + expires_at.
            current_count = self._get_elevation_count(record)
            updates: dict[str, object] = {
                _KEY_COUNT: current_count + 1,
                _KEY_EXPIRES_AT: body.expires_at.isoformat(),
            }
            new_record = self._update_context_vars(record, updates)
            new_record = new_record.model_copy(
                update={"security_context_level": body.granted_level}
            )
            async with self._store.lock(canonical_session_id):
                await self._store.put(new_record)

        else:
            # ESC-006: on denied — increment failure counter, set last_failure_at.
            updates_deny: dict[str, object] = {
                _KEY_LAST_FAILURE_AT: now.isoformat(),
            }
            new_record = self._update_context_vars(record, updates_deny)
            async with self._store.lock(canonical_session_id):
                await self._store.put(new_record)

        return _ack_envelope(
            envelope,
            message_type="session.elevation.grant",
            body=body,
            record=new_record,
        )
