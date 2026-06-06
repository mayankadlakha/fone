"""Arena Session Manager core.

The manager owns Arena runtime metadata and delegates protocol session state to
the existing ``p3394.session`` store. Arena records keep only canonical session
ids, so they can share a SQLite file with sessions without sharing tables or
storage interfaces.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any, cast

from p3394.arena.addressing import (
    ArenaRecipientResolutionError,
    resolve_recipient_selector,
)
from p3394.arena.clock import ArenaClock, UtcArenaClock
from p3394.arena.commands import (
    ingest_arena_command,
    validate_command_no_append,
)
from p3394.arena.commands import (
    submit_private_command as submit_private_command_storage,
)
from p3394.arena.delivery import (
    DEFAULT_DELIVERY_MAX_ATTEMPTS,
    ArenaEventDispatcher,
    dispatch_pending_deliveries,
)
from p3394.arena.errors import (
    ArenaClosedError,
    ArenaConflictError,
    ArenaNotFoundError,
    ArenaPolicyError,
    ArenaStoreError,
    JoinRequestNotFoundError,
)
from p3394.arena.health import ArenaHealthProbe, NoopArenaHealthProbe
from p3394.arena.models import (
    AdmissionMode,
    ArenaApplicationState,
    ArenaCommand,
    ArenaCommandPolicy,
    ArenaCommandReceipt,
    ArenaCommandReceiptStatus,
    ArenaDelivery,
    ArenaDeliveryStatus,
    ArenaEvent,
    ArenaEventDraft,
    ArenaEventReplayPage,
    ArenaEventVisibility,
    ArenaInboxClaim,
    ArenaInboxCompletion,
    ArenaInboxItem,
    ArenaInboxStatus,
    ArenaInspection,
    ArenaInspectionRedaction,
    ArenaPrivateCommand,
    ArenaPrivateCommandAuditRecord,
    ArenaPrivateCommandPayload,
    ArenaPrivateCommandStatus,
    ArenaPrivateCommandTombstone,
    ArenaPrivatePayloadAuditRecord,
    ArenaPrivatePayloadCaller,
    ArenaRecipientSelector,
    ArenaRecord,
    ArenaServerPolicyContext,
    ArenaStateCAS,
    ArenaStatus,
    ArenaValidatedCommand,
    HostedSession,
    HostedSessionStatus,
    JoinRequest,
    JoinRequestStatus,
    ParticipantLease,
    ParticipantLeaseStatus,
    PolicyEnvelope,
)
from p3394.arena.redaction import (
    PRIVATE_REDACTED_VALUE,
    redact_event_projection,
    redact_private_payload_markers,
)
from p3394.arena.routing import ArenaRouteAction, ArenaRouteDecision, ArenaRoutingPolicy
from p3394.arena.store import (
    ArenaStore,
    ArenaWriteTransaction,
    decrypt_private_command_payload,
    private_command_claim_token_hmac,
    validate_event_replay_request,
)
from p3394.arena.timers import emit_timeout_event
from p3394.session.lifecycle import TERMINAL_STATES
from p3394.session.storage import SessionStore
from p3394.umf import EnvelopeMetadata, LifecycleState, ServicePrincipal, SessionMode, UmfEnvelope
from p3394.umf.session_bodies import SessionCreateBody, SpawnReason

__all__ = ["ArenaSessionManager"]

_PENDING_CHILD_PREFIX = "pending-child:"


class ArenaSessionManager:
    """Implementation-layer manager for Arena rooms and participants."""

    def __init__(
        self,
        *,
        arena_store: ArenaStore,
        session_store: SessionStore,
        session_handler: object | None = None,
        router: object | None = None,
        outbound_dispatcher: object | None = None,
        health_probe: ArenaHealthProbe | None = None,
        routing_policy: ArenaRoutingPolicy | None = None,
        clock: ArenaClock | None = None,
    ) -> None:
        self._arena_store = arena_store
        self._session_store = session_store
        self._session_handler = session_handler
        self._router = router
        self._outbound_dispatcher = outbound_dispatcher
        self._health_probe = health_probe if health_probe is not None else NoopArenaHealthProbe()
        self._routing_policy = (
            routing_policy if routing_policy is not None else ArenaRoutingPolicy()
        )
        self._clock = clock if clock is not None else UtcArenaClock()

    async def create_arena(
        self,
        policy_envelope: PolicyEnvelope | dict[str, Any] | None,
        created_by: ServicePrincipal,
        *,
        name: str | None = None,
        arena_id: str | None = None,
    ) -> ArenaRecord:
        """Create and persist an open arena record."""

        now = self._clock.now()
        policy = _coerce_policy(policy_envelope)
        if arena_id is not None and await self._arena_store.get_arena(arena_id) is not None:
            raise ArenaConflictError(f"arena id already exists: {arena_id}")
        record = ArenaRecord(
            arena_id=arena_id or f"arn:{uuid.uuid4().hex}",
            name=name or "Arena",
            policy=policy,
            created_by=created_by,
            created_at=now,
            updated_at=now,
        )
        await self._arena_store.put_arena(record)
        return record

    async def list_arenas(self) -> list[ArenaRecord]:
        """Return all known arenas."""

        return await self._arena_store.list_arenas()

    async def inspect_arena(
        self,
        arena_id: str,
        *,
        redaction: ArenaInspectionRedaction | str = ArenaInspectionRedaction.OPERATOR,
        operator: ServicePrincipal | None = None,
        reason: str | None = None,
    ) -> ArenaInspection:
        """Return a redacted arena view or raise when the id is unknown."""

        redaction_mode = _coerce_redaction(redaction)
        if redaction_mode is ArenaInspectionRedaction.BREAK_GLASS:
            if operator is None:
                raise ArenaPolicyError("break-glass inspection requires an operator principal")
            if operator.role not in {"admin", "operator", "owner"}:
                raise ArenaPolicyError("break-glass inspection requires an operator role")
            if not (reason or "").strip():
                raise ArenaPolicyError("break-glass inspection requires a reason")
        inspection = await self._arena_store.inspect_arena(arena_id)
        if inspection is None:
            raise ArenaNotFoundError(f"unknown arena id: {arena_id}")

        if redaction_mode is ArenaInspectionRedaction.BREAK_GLASS:
            audit_operator = cast(ServicePrincipal, operator)
            await self._audit_break_glass_inspection(
                arena_id,
                operator=audit_operator,
                reason=reason,
            )

        transcript = await self.export_public_transcript(arena_id)
        application_states = await self._arena_store.list_application_states(arena_id)
        events = await self._arena_store.list_event_records(arena_id)
        receipts = await self._arena_store.list_command_receipts(arena_id)
        private_access_audit = await self._arena_store.list_private_payload_audit(arena_id)
        private_command_audit = await self._arena_store.list_private_command_audit(arena_id)
        private_command_tombstones = await self._arena_store.list_private_command_tombstones(
            arena_id
        )
        metadata_update: dict[str, Any] = {
            "redaction": redaction_mode,
            "transcript": transcript.events,
            "delivery_summary": _delivery_summary(inspection.deliveries),
            "participant_summary": _participant_summary(
                inspection.participants,
                application_states,
            ),
            "application_state_summaries": _application_state_summaries(application_states),
            "audit_trail": _command_event_audit_trail(receipts, events),
            "private_access_audit": _private_access_audit_projection(private_access_audit),
            "private_command_audit": _private_command_audit_projection(private_command_audit),
            "private_command_tombstones": _private_command_tombstone_projection(
                private_command_tombstones
            ),
        }
        if redaction_mode is ArenaInspectionRedaction.PUBLIC:
            metadata_update.update(
                {
                    "hosted_sessions": [],
                    "participants": [],
                    "join_requests": [],
                    "deliveries": [],
                    "private_access_audit": [],
                    "private_command_audit": [],
                    "private_command_tombstones": [],
                }
            )
        else:
            metadata_update["hosted_sessions"] = inspection.hosted_sessions
            metadata_update["participants"] = inspection.participants
            metadata_update["join_requests"] = inspection.join_requests
            metadata_update["deliveries"] = inspection.deliveries
        return inspection.model_copy(update=metadata_update)

    async def export_public_transcript(
        self,
        arena_id: str,
        *,
        after_sequence: int = 0,
        limit: int = 1000,
    ) -> ArenaEventReplayPage:
        """Export public room transcript events without private side-channel data."""

        return await self.read_events(
            arena_id,
            after_sequence=after_sequence,
            limit=limit,
            lease_id=None,
        )

    async def host_root_session(
        self,
        arena_id: str,
        canonical_session_id: str,
    ) -> HostedSession:
        """Record an existing canonical session as an arena root session."""

        arena = await self._require_open_arena(arena_id)
        session = await self._session_store.get(canonical_session_id)
        if session is None:
            raise ArenaPolicyError(
                f"session is not known to the session store: {canonical_session_id}"
            )
        if session.lifecycle_state in TERMINAL_STATES:
            raise ArenaPolicyError("terminal sessions cannot be hosted by an arena")

        now = self._clock.now()
        hosted = HostedSession(
            arena_id=arena.arena_id,
            canonical_session_id=canonical_session_id,
            role="root",
            owner=session.owner,
            hosted_at=now,
            updated_at=now,
        )
        await self._arena_store.put_hosted_session(hosted)
        return hosted

    async def request_join(
        self,
        arena_id: str,
        principal: ServicePrincipal,
        capabilities: list[str],
        requested_roles: list[str],
        peer_ref: str | None = None,
    ) -> JoinRequest | ParticipantLease:
        """Request admission or auto-join when policy permits it."""

        arena = await self._require_open_arena(arena_id)
        roles = requested_roles or [
            str(arena.policy.participant_defaults.get("default_role", "delegate"))
        ]
        if arena.policy.admission_mode is AdmissionMode.REQUIRE_APPROVAL:
            now = self._clock.now()
            request = JoinRequest(
                arena_id=arena_id,
                request_id=f"join:{uuid.uuid4().hex}",
                principal=principal,
                capabilities=capabilities,
                requested_roles=roles,
                peer_ref=peer_ref,
                requested_at=now,
                updated_at=now,
            )
            await self._arena_store.put_join_request(request)
            return request
        return await self.join_participant(
            arena_id,
            principal,
            capabilities,
            roles,
            peer_ref=peer_ref,
        )

    async def approve_join(
        self,
        arena_id: str,
        request_id: str,
        approved_roles: list[str],
        approved_by: ServicePrincipal,
    ) -> ParticipantLease:
        """Approve a pending request and create an active participant lease."""

        async with self._arena_store.write_transaction(arena_id) as tx:
            arena = await tx.get_arena(arena_id)
            if arena is None:
                raise ArenaNotFoundError(f"unknown arena id: {arena_id}")
            if arena.status is not ArenaStatus.OPEN:
                raise ArenaClosedError(f"arena is not open: {arena_id}")

            request = await tx.get_join_request(arena_id, request_id)
            if request is None:
                raise JoinRequestNotFoundError(f"unknown join request: {request_id}")
            if request.status is not JoinRequestStatus.PENDING:
                raise ArenaPolicyError("join request has already been decided")

            active = await tx.list_active_participant_leases(arena_id)
            if len(active) >= arena.policy.max_participants:
                raise ArenaPolicyError("arena participant limit reached")

            now = self._clock.now()
            decided = request.model_copy(
                update={
                    "status": JoinRequestStatus.APPROVED,
                    "updated_at": now,
                    "decided_at": now,
                    "decided_by": approved_by,
                    "decision_reason": "approved",
                }
            )
            lease = ParticipantLease(
                arena_id=arena_id,
                lease_id=f"lease:{uuid.uuid4().hex}",
                principal=request.principal,
                capabilities=request.capabilities,
                roles=approved_roles
                or request.requested_roles
                or [str(arena.policy.participant_defaults.get("default_role", "delegate"))],
                peer_ref=request.peer_ref,
                joined_at=now,
                updated_at=now,
            )
            await tx.put_join_request(decided)
            await tx.put_participant_lease(lease)
            return lease

    async def reject_join(
        self,
        arena_id: str,
        request_id: str,
        reason: str,
        rejected_by: ServicePrincipal,
    ) -> JoinRequest:
        """Reject a pending join request without exposing room internals."""

        await self._require_arena(arena_id)
        request = await self._arena_store.get_join_request(arena_id, request_id)
        if request is None:
            raise JoinRequestNotFoundError(f"unknown join request: {request_id}")
        if request.status is not JoinRequestStatus.PENDING:
            raise ArenaPolicyError("join request has already been decided")

        now = self._clock.now()
        rejected = request.model_copy(
            update={
                "status": JoinRequestStatus.REJECTED,
                "updated_at": now,
                "decided_at": now,
                "decided_by": rejected_by,
                "decision_reason": reason,
            }
        )
        await self._arena_store.put_join_request(rejected)
        return rejected

    async def join_participant(
        self,
        arena_id: str,
        principal: ServicePrincipal,
        capabilities: list[str],
        roles: list[str],
        peer_ref: str | None = None,
    ) -> ParticipantLease:
        """Create an active participant lease."""

        async with self._arena_store.write_transaction(arena_id) as tx:
            arena = await tx.get_arena(arena_id)
            if arena is None:
                raise ArenaNotFoundError(f"unknown arena id: {arena_id}")
            if arena.status is not ArenaStatus.OPEN:
                raise ArenaClosedError(f"arena is not open: {arena_id}")

            active = await tx.list_active_participant_leases(arena_id)
            if len(active) >= arena.policy.max_participants:
                raise ArenaPolicyError("arena participant limit reached")

            now = self._clock.now()
            lease = ParticipantLease(
                arena_id=arena_id,
                lease_id=f"lease:{uuid.uuid4().hex}",
                principal=principal,
                capabilities=capabilities,
                roles=roles,
                peer_ref=peer_ref,
                joined_at=now,
                updated_at=now,
            )
            await tx.put_participant_lease(lease)
            return lease

    async def leave_participant(
        self,
        arena_id: str,
        lease_id: str,
        *,
        revoke: bool = False,
    ) -> ParticipantLease:
        """Mark a participant lease as left or revoked."""

        await self._require_arena(arena_id)
        lease = await self._arena_store.get_participant_lease(arena_id, lease_id)
        if lease is None:
            raise ArenaPolicyError(f"unknown participant lease: {lease_id}")
        if lease.status is not ParticipantLeaseStatus.ACTIVE:
            return lease
        now = self._clock.now()
        updated = lease.model_copy(
            update={
                "status": ParticipantLeaseStatus.REVOKED if revoke else ParticipantLeaseStatus.LEFT,
                "updated_at": now,
                "left_at": now,
            }
        )
        await self._arena_store.put_participant_lease(updated)
        return updated

    async def close_arena(self, arena_id: str, reason: str | None = None) -> ArenaRecord:
        """Close an arena and mark hosted sessions and participants inactive.

        Protocol session cascade remains owned by the existing session layer.
        This method records the Arena-local close state and updates referenced
        sessions to closing/closed when they are still present in the session
        store.
        """

        arena = await self._require_arena(arena_id)
        if arena.status is ArenaStatus.CLOSED:
            return arena

        now = self._clock.now()
        closing = arena.model_copy(update={"status": ArenaStatus.CLOSING, "updated_at": now})
        await self._arena_store.put_arena(closing)

        for hosted in await self._arena_store.list_hosted_sessions(arena_id):
            if _is_pending_child_session(hosted):
                await self._arena_store.delete_hosted_session(
                    hosted.arena_id,
                    hosted.canonical_session_id,
                )
                continue
            await self._close_hosted_session(hosted)
        for lease in await self._arena_store.list_participant_leases(arena_id):
            if lease.status is ParticipantLeaseStatus.ACTIVE:
                await self.leave_participant(arena_id, lease.lease_id, revoke=True)

        closed = closing.model_copy(
            update={
                "status": ArenaStatus.CLOSED,
                "updated_at": now,
                "closed_at": now,
                "close_reason": reason,
            }
        )
        await self._arena_store.put_arena(closed)
        await self._schedule_private_command_purge_after_close(closed)
        return closed

    async def reconcile(self, arena_id: str) -> ArenaInspection:
        """Run best-effort health cleanup and return the updated arena view."""

        await self._require_arena(arena_id)
        await self._remove_pending_child_placeholders(arena_id)
        for lease in await self._arena_store.list_participant_leases(arena_id):
            if lease.status is not ParticipantLeaseStatus.ACTIVE:
                continue
            if not await self._health_probe.is_healthy(lease):
                now = self._clock.now()
                stale = lease.model_copy(
                    update={
                        "status": ParticipantLeaseStatus.STALE,
                        "updated_at": now,
                        "left_at": now,
                    }
                )
                await self._arena_store.put_participant_lease(stale)
        return await self.inspect_arena(arena_id)

    async def route_agent_message(self, envelope: UmfEnvelope) -> UmfEnvelope:
        """Handle a minimal set of ordinary ``agent.*`` Arena operations."""

        operation, payload = _operation_from_envelope(envelope)
        sender_principal = envelope.metadata.service_principal or ServicePrincipal(
            person=envelope.sender,
            org="unknown",
            role="participant",
        )

        if operation == "create":
            arena = await self.create_arena(
                _policy_from_payload(payload),
                sender_principal,
                name=_optional_str(payload.get("name")) or "Arena",
                arena_id=_optional_str(payload.get("arena_id")),
            )
            return _response(
                envelope,
                {"arena": arena.model_dump(mode="json")},
                timestamp=self._clock.now(),
            )
        if operation == "inspect":
            inspection = await self.inspect_arena(
                _required_str(payload, "arena_id"),
                redaction=_optional_str(payload.get("redaction"))
                or ArenaInspectionRedaction.OPERATOR,
                operator=sender_principal,
                reason=_optional_str(payload.get("reason")),
            )
            return _response(
                envelope, inspection.model_dump(mode="json"), timestamp=self._clock.now()
            )
        if operation == "transcript":
            transcript = await self.export_public_transcript(
                _required_str(payload, "arena_id"),
                after_sequence=_optional_int(payload.get("after_sequence"), default=0),
                limit=_optional_int(payload.get("limit"), default=1000),
            )
            return _response(
                envelope,
                transcript.model_dump(mode="json"),
                timestamp=self._clock.now(),
            )
        if operation == "events":
            after_value = (
                payload["after_sequence"] if "after_sequence" in payload else payload.get("after")
            )
            lease_id = _optional_str(payload.get("lease_id"))
            page = await self.read_events(
                _required_str(payload, "arena_id"),
                after_sequence=_optional_int(after_value, default=0),
                cursor=_optional_str(payload.get("cursor")),
                limit=_optional_int(payload.get("limit"), default=100),
                lease_id=lease_id,
                caller_principal=sender_principal if lease_id is not None else None,
            )
            return _response(envelope, page.model_dump(mode="json"), timestamp=self._clock.now())
        if operation == "deliveries":
            lease_id = _optional_str(payload.get("lease_id"))
            deliveries = await self.list_deliveries(
                _required_str(payload, "arena_id"),
                event_id=_optional_str(payload.get("event_id")),
                lease_id=lease_id,
                status=_optional_delivery_status(payload.get("status")),
                caller_principal=sender_principal if lease_id is not None else None,
            )
            return _response(
                envelope,
                {"deliveries": [delivery.model_dump(mode="json") for delivery in deliveries]},
                timestamp=self._clock.now(),
            )
        if operation == "charades_summary":
            from p3394.arena.games.charades import (
                APPLICATION_ID as CHARADES_APPLICATION_ID,
            )
            from p3394.arena.games.charades import (
                final_summary_json as charades_final_summary_json,
            )
            from p3394.arena.games.charades import (
                from_arena_application_state as charades_from_arena_application_state,
            )

            arena_id = _required_str(payload, "arena_id")
            row = await self._arena_store.get_application_state(
                arena_id,
                CHARADES_APPLICATION_ID,
            )
            if row is None:
                raise ArenaNotFoundError("charades state is not initialized")
            state = charades_from_arena_application_state(row)
            summary = (
                state.completed_summary_json
                if isinstance(state.completed_summary_json, dict)
                else charades_final_summary_json(state)
            )
            deliveries = await self.list_deliveries(arena_id)
            private_audit = await self.list_private_payload_audit(arena_id)
            summary = {
                **summary,
                "delivery_status": _delivery_summary(deliveries),
                "private_payload_audit_refs": [
                    {
                        "audit_id": record.audit_id,
                        "event_id": record.event_id,
                        "lease_id": record.lease_id,
                        "decision": record.decision,
                    }
                    for record in private_audit
                ],
            }
            return _response(
                envelope,
                {"charades_summary": summary},
                timestamp=self._clock.now(),
            )
        if operation == "holdem_summary":
            from p3394.arena.games.holdem.runtime import (
                public_summary_json as holdem_public_summary_json,
            )

            summary = await holdem_public_summary_json(
                manager=self,
                store=self._arena_store,
                arena_id=_required_str(payload, "arena_id"),
            )
            return _response(
                envelope,
                {"holdem_summary": summary},
                timestamp=self._clock.now(),
            )
        if operation in {"holdem_process_inbox", "holdem_dealer_run"}:
            from p3394.arena.games.holdem.runtime import HoldemDealerRuntime

            arena_id = _required_str(payload, "arena_id")
            lease_id = _required_str(payload, "lease_id")
            await self._authorize_lease_scoped_read(
                arena_id,
                lease_id,
                sender_principal,
                operation="holdem dealer",
            )
            dealer_lease = await self._arena_store.get_participant_lease(arena_id, lease_id)
            if dealer_lease is None or dealer_lease.status is not ParticipantLeaseStatus.ACTIVE:
                raise ArenaPolicyError(f"active participant not found: {lease_id}")
            runtime = HoldemDealerRuntime(
                manager=self,
                store=self._arena_store,
                arena_id=arena_id,
                dealer_lease=dealer_lease,
                clock=self._clock,
            )
            completions = await runtime.process_pending_inbox(
                limit=_optional_int(payload.get("limit"), default=20),
            )
            return _response(
                envelope,
                {
                    "holdem_dealer_run": {
                        "processed": len(completions),
                        "completions": [
                            _sanitize_holdem_dealer_completion(completion)
                            for completion in completions
                        ],
                    }
                },
                timestamp=self._clock.now(),
            )
        if operation == "dispatch":
            dispatch_result = await self.dispatch_agent_work(
                arena_id=_required_str(payload, "arena_id"),
                actor_principal=sender_principal,
                recipient_selector=_recipient_selector_from_payload(payload),
                prompt=_required_str(payload, "prompt"),
                current_session_id=_required_str(payload, "session_id"),
                actor_lease_id=_optional_str(payload.get("lease_id")),
                command_id=_optional_str(payload.get("command_id")),
                idempotency_key=_optional_str(payload.get("idempotency_key")),
                expected_state_version=_optional_int_or_none(payload.get("expected_state_version")),
                observed_sequence=_optional_int_or_none(payload.get("observed_sequence")),
                required_roles=_str_list(payload.get("required_roles")),
                required_capabilities=_str_list(payload.get("required_capabilities")),
                body=_optional_dict(payload.get("body")),
            )
            return _response(
                envelope,
                {"dispatch": dispatch_result},
                timestamp=self._clock.now(),
            )
        if operation == "read_private_payload":
            caller = ArenaPrivatePayloadCaller(
                lease_id=_optional_str(payload.get("lease_id")),
                principal=sender_principal,
                break_glass=bool(payload.get("break_glass", False)),
            )
            if "event_id" in payload:
                private_payload = await self.read_private_payload_for_event(
                    _required_str(payload, "arena_id"),
                    _required_str(payload, "event_id"),
                    caller,
                    reason=_optional_str(payload.get("reason")),
                )
            else:
                private_payload = await self.read_private_payload(
                    _required_str(payload, "payload_ref"),
                    caller,
                    reason=_optional_str(payload.get("reason")),
                )
            return _response(
                envelope,
                {"private_payload": private_payload},
                timestamp=self._clock.now(),
            )
        if operation == "submit_private_command":
            lease_id = _required_str(payload, "lease_id")
            await self._authorize_lease_scoped_read(
                _required_str(payload, "arena_id"),
                lease_id,
                sender_principal,
                operation="private command submission",
            )
            application_id = _required_str(payload, "application_id")
            kind = _required_str(payload, "kind")
            command = ArenaCommand(
                arena_id=_required_str(payload, "arena_id"),
                command_id=_optional_str(payload.get("command_id")) or f"cmd:{uuid.uuid4().hex}",
                lease_id=lease_id,
                sender=sender_principal,
                kind=kind,
                body=_required_dict(payload, "body"),
                idempotency_key=_optional_str(payload.get("idempotency_key"))
                or f"idem:{uuid.uuid4().hex}",
                observed_sequence=_optional_int_or_none(payload.get("observed_sequence")),
                expected_state_version=_optional_int_or_none(payload.get("expected_state_version")),
                received_at=self._clock.now(),
            )
            policy_context = _private_command_policy_context_for_route(
                application_id,
                kind,
            )
            receipt = await self.submit_private_command(
                command,
                application_id=application_id,
                body_schema=_optional_str(payload.get("body_schema")),
                recipient_selector=_optional_recipient_selector_from_payload(payload),
                policy_context=policy_context,
            )
            return _response(
                envelope,
                {"receipt": receipt.model_dump(mode="json", exclude_none=True)},
                timestamp=self._clock.now(),
            )
        if operation == "list_inbox":
            items = await self.list_inbox_items(
                _required_str(payload, "arena_id"),
                caller=_caller_from_payload(payload, sender_principal),
                application_id=_optional_str(payload.get("application_id")),
                status=_optional_inbox_status(payload.get("status")),
                limit=_optional_int(payload.get("limit"), default=100),
            )
            return _response(
                envelope,
                {
                    "inbox_items": [
                        item.model_dump(mode="json", exclude_none=True) for item in items
                    ]
                },
                timestamp=self._clock.now(),
            )
        if operation == "claim_inbox":
            claim = await self.claim_inbox_item(
                _required_str(payload, "arena_id"),
                _required_str(payload, "inbox_item_id"),
                claimant=_caller_from_payload(payload, sender_principal),
            )
            return _response(
                envelope,
                {"claim": claim.model_dump(mode="json")},
                timestamp=self._clock.now(),
            )
        if operation in {"read_private_command", "read_private_command_payload"}:
            private_command_body = await self.read_private_command_payload(
                _required_str(payload, "arena_id"),
                _required_str(payload, "inbox_item_id"),
                caller=_caller_from_payload(payload, sender_principal),
                claim_token=_optional_str(payload.get("claim_token")),
                reason=_optional_str(payload.get("reason")),
            )
            return _response(
                envelope,
                {"private_command": {"body": private_command_body}},
                timestamp=self._clock.now(),
            )
        if operation == "complete_inbox":
            completion = await self.complete_inbox_item(
                _required_str(payload, "arena_id"),
                _required_str(payload, "inbox_item_id"),
                claimant=_caller_from_payload(payload, sender_principal),
                claim_token=_required_str(payload, "claim_token"),
                application_state_cas=_state_cas_from_payload(payload),
                outcome_events=_event_drafts_from_payload(payload),
                result_json=_optional_dict(payload.get("result_json")),
            )
            return _response(
                envelope,
                {"completion": completion.model_dump(mode="json", exclude_none=True)},
                timestamp=self._clock.now(),
            )
        if operation == "fail_inbox":
            completion = await self.fail_inbox_item(
                _required_str(payload, "arena_id"),
                _required_str(payload, "inbox_item_id"),
                claimant=_caller_from_payload(payload, sender_principal),
                claim_token=_required_str(payload, "claim_token"),
                error_code=_required_str(payload, "error_code"),
                sanitized_error=_optional_str(payload.get("sanitized_error")) or "",
                retryable=bool(payload.get("retryable", False)),
            )
            return _response(
                envelope,
                {"completion": completion.model_dump(mode="json", exclude_none=True)},
                timestamp=self._clock.now(),
            )
        if operation == "purge_private_commands":
            tombstones = await self.purge_private_commands(
                _required_str(payload, "arena_id"),
                reason=_optional_str(payload.get("reason")) or "retention_expired",
                limit=_optional_int(payload.get("limit"), default=100),
            )
            return _response(
                envelope,
                {
                    "tombstones": [
                        _private_command_tombstone_summary(tombstone) for tombstone in tombstones
                    ]
                },
                timestamp=self._clock.now(),
            )
        if operation == "receipt":
            receipt = await self._arena_store.get_command_receipt(
                _required_str(payload, "arena_id"),
                _required_str(payload, "idempotency_key"),
            )
            if receipt is None:
                raise ArenaNotFoundError(
                    f"unknown command receipt: {_required_str(payload, 'idempotency_key')}"
                )
            return _response(
                envelope,
                {"receipt": receipt.model_dump(mode="json", exclude_none=True)},
                timestamp=self._clock.now(),
            )
        if operation == "list":
            arenas = await self.list_arenas()
            return _response(
                envelope,
                {"arenas": [arena.model_dump(mode="json") for arena in arenas]},
                timestamp=self._clock.now(),
            )
        if operation in {"request_join", "join"}:
            result = await self.request_join(
                _required_str(payload, "arena_id"),
                sender_principal,
                _str_list(payload.get("capabilities")),
                _str_list(payload.get("roles")),
                peer_ref=_optional_str(payload.get("peer_ref"))
                or _optional_str(payload.get("peer_alias")),
            )
            return _response(
                envelope,
                {"join": result.model_dump(mode="json")},
                timestamp=self._clock.now(),
            )
        if operation == "requests":
            requests = await self._arena_store.list_join_requests(
                _required_str(payload, "arena_id"),
                status=JoinRequestStatus.PENDING,
            )
            return _response(
                envelope,
                {"requests": [request.model_dump(mode="json") for request in requests]},
                timestamp=self._clock.now(),
            )
        if operation == "approve":
            lease = await self.approve_join(
                _required_str(payload, "arena_id"),
                _required_str(payload, "request_id"),
                _str_list(payload.get("roles")),
                sender_principal,
            )
            return _response(
                envelope,
                {"participant": lease.model_dump(mode="json")},
                timestamp=self._clock.now(),
            )
        if operation == "reject":
            request = await self.reject_join(
                _required_str(payload, "arena_id"),
                _required_str(payload, "request_id"),
                _optional_str(payload.get("reason")) or "rejected",
                sender_principal,
            )
            return _response(
                envelope,
                {"join_request": request.model_dump(mode="json")},
                timestamp=self._clock.now(),
            )
        if operation == "leave":
            arena_id = _required_str(payload, "arena_id")
            peer_ref = _optional_str(payload.get("peer_ref")) or _optional_str(
                payload.get("peer_alias")
            )
            lease_id = _optional_str(payload.get("lease_id"))
            if lease_id is None:
                for lease in await self._arena_store.list_participant_leases(arena_id):
                    if lease.peer_ref == peer_ref and lease.status is ParticipantLeaseStatus.ACTIVE:
                        lease_id = lease.lease_id
                        break
            if lease_id is None:
                raise ArenaPolicyError("missing lease_id or active peer_alias for leave")
            lease = await self.leave_participant(arena_id, lease_id)
            return _response(
                envelope,
                {"participant": lease.model_dump(mode="json")},
                timestamp=self._clock.now(),
            )
        if operation == "close":
            arena = await self.close_arena(
                _required_str(payload, "arena_id"),
                reason=_optional_str(payload.get("reason")),
            )
            return _response(
                envelope,
                {"arena": arena.model_dump(mode="json")},
                timestamp=self._clock.now(),
            )
        if operation == "reconcile":
            inspection = await self.reconcile(_required_str(payload, "arena_id"))
            return _response(
                envelope, inspection.model_dump(mode="json"), timestamp=self._clock.now()
            )
        raise ArenaPolicyError(f"unknown arena operation: {operation}")

    async def spawn_child(
        self,
        parent_session_id: str,
        peer: ParticipantLease,
        passed_variables: dict[str, Any] | None = None,
        budget: dict[str, Any] | None = None,
    ) -> HostedSession:
        """Compatibility wrapper for child-session preparation.

        New integrations should call :meth:`prepare_child_session` and then
        :meth:`bind_child_session` with the canonical id returned by
        ``session.create``. This method preserves the old placeholder-returning
        surface while using the Phase 9 pending-placeholder semantics.
        """

        del passed_variables, budget
        await self.prepare_child_session(
            peer.arena_id,
            peer.lease_id,
            parent_session_id,
        )
        child = await self._get_pending_child_placeholder(
            peer.arena_id,
            peer.lease_id,
            parent_session_id,
        )
        if child is None:  # pragma: no cover - defensive guard for old callers
            raise ArenaPolicyError("child session was not prepared")
        return child

    async def prepare_child_session(
        self,
        arena_id: str,
        lease_id: str,
        parent_session_id: str,
    ) -> tuple[ArenaRouteDecision, SessionCreateBody | None]:
        """Prepare routing and a child ``session.create`` body when needed.

        The returned create body is safe transport metadata only: it contains
        the participant principal, parent id, declared channel, and a
        deterministic nonce. Private Arena payloads and event history are not
        copied into the child session request.
        """

        arena = await self._require_open_arena(arena_id)
        lease = await self._arena_store.get_participant_lease(arena_id, lease_id)
        if lease is None or lease.status is not ParticipantLeaseStatus.ACTIVE:
            raise ArenaPolicyError(f"active participant not found: {lease_id}")
        parent = await self._arena_store.get_hosted_session(arena_id, parent_session_id)
        if parent is None:
            raise ArenaPolicyError(f"parent session is not hosted: {parent_session_id}")
        if parent.status is not HostedSessionStatus.ACTIVE:
            raise ArenaPolicyError("child sessions require an active hosted parent session")

        existing = await self._find_child_for_participant(arena_id, lease_id)
        decision = self._routing_policy.decide(
            participant=lease,
            current_session_id=parent_session_id,
            existing_child=existing,
            policy=arena.policy,
        )
        if decision.action is not ArenaRouteAction.CREATE_CHILD_SESSION:
            return decision, None

        now = self._clock.now()
        pending = HostedSession(
            arena_id=arena_id,
            canonical_session_id=_pending_child_session_id(
                arena_id,
                lease_id,
                parent_session_id,
            ),
            role=_child_role(lease_id),
            owner=lease.principal,
            status=HostedSessionStatus.PENDING,
            hosted_at=now,
            updated_at=now,
        )
        existing_pending = await self._arena_store.get_hosted_session(
            arena_id,
            pending.canonical_session_id,
        )
        if existing_pending is None:
            await self._arena_store.put_hosted_session(pending)

        return decision, _child_session_create_body(
            arena_id=arena_id,
            lease=lease,
            parent_session_id=parent_session_id,
        )

    async def bind_child_session(
        self,
        arena_id: str,
        lease_id: str,
        returned_canonical_session_id: str,
    ) -> HostedSession:
        """Bind a returned child canonical session id to a participant lease."""

        await self._require_open_arena(arena_id)
        if returned_canonical_session_id.startswith(_PENDING_CHILD_PREFIX):
            raise ArenaPolicyError("returned child session id cannot be a pending placeholder")
        lease = await self._arena_store.get_participant_lease(arena_id, lease_id)
        if lease is None or lease.status is not ParticipantLeaseStatus.ACTIVE:
            raise ArenaPolicyError(f"active participant not found: {lease_id}")
        record = await self._session_store.get(returned_canonical_session_id)
        if record is None:
            raise ArenaPolicyError(
                f"child session is not known to the session store: {returned_canonical_session_id}"
            )
        if record.lifecycle_state in TERMINAL_STATES:
            raise ArenaPolicyError("terminal sessions cannot be bound as arena children")

        existing = await self._find_child_for_participant(arena_id, lease_id)
        if existing is not None and existing.canonical_session_id != returned_canonical_session_id:
            raise ArenaPolicyError("active child session already bound for participant")
        pending_for_lease = [
            hosted
            for hosted in await self._arena_store.list_hosted_sessions(arena_id)
            if hosted.role == _child_role(lease_id) and _is_pending_child_session(hosted)
        ]
        if existing is None and not pending_for_lease:
            raise ArenaPolicyError("child session was not prepared for participant")

        now = self._clock.now()
        hosted = HostedSession(
            arena_id=arena_id,
            canonical_session_id=returned_canonical_session_id,
            role=_child_role(lease_id),
            owner=lease.principal,
            hosted_at=existing.hosted_at if existing is not None else now,
            updated_at=now,
        )
        await self._remove_pending_child_placeholders(arena_id, lease_id=lease_id)
        await self._arena_store.put_hosted_session(hosted)
        return hosted

    async def route_to_participant(
        self,
        *,
        arena_id: str,
        lease_id: str,
        current_session_id: str,
    ) -> ArenaRouteDecision:
        """Return the deterministic routing decision for a participant call."""

        arena = await self._require_open_arena(arena_id)
        lease = await self._arena_store.get_participant_lease(arena_id, lease_id)
        if lease is None or lease.status is not ParticipantLeaseStatus.ACTIVE:
            raise ArenaPolicyError(f"active participant not found: {lease_id}")
        existing = await self._find_child_for_participant(arena_id, lease_id)
        return self._routing_policy.decide(
            participant=lease,
            current_session_id=current_session_id,
            existing_child=existing,
            policy=arena.policy,
        )

    async def dispatch_agent_work(
        self,
        *,
        arena_id: str,
        actor_principal: ServicePrincipal,
        recipient_selector: ArenaRecipientSelector,
        prompt: str,
        current_session_id: str,
        actor_lease_id: str | None = None,
        command_id: str | None = None,
        idempotency_key: str | None = None,
        expected_state_version: int | None = None,
        observed_sequence: int | None = None,
        required_roles: list[str] | None = None,
        required_capabilities: list[str] | None = None,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit a generic agent-dispatch command through Arena ingestion."""

        actor = await self._resolve_dispatch_actor(
            arena_id,
            actor_principal,
            actor_lease_id=actor_lease_id,
        )
        if actor is None:
            return {
                "ok": False,
                "status": "failed",
                "error": {
                    "code": "actor_resolution_failed",
                    "message": (
                        "command sender does not resolve to exactly one active participant lease"
                    ),
                    "principal": actor_principal.model_dump(mode="json", exclude_none=True),
                    "lease_id": actor_lease_id,
                },
            }

        routing: dict[str, Any] | None = None
        child_session_request: dict[str, Any] | None = None
        canonical_session_id = current_session_id
        active_leases = await self._list_active_participant_leases(arena_id)
        application_states = await self._arena_store.list_application_states(arena_id)
        try:
            resolved = resolve_recipient_selector(
                recipient_selector,
                active_leases=active_leases,
                application_states=application_states,
            )
        except ArenaRecipientResolutionError:
            resolved = None

        if resolved is not None and len(resolved.leases) == 1:
            target = resolved.leases[0]
            try:
                decision = await self.route_to_participant(
                    arena_id=arena_id,
                    lease_id=target.lease_id,
                    current_session_id=current_session_id,
                )
                if decision.action is ArenaRouteAction.CREATE_CHILD_SESSION:
                    decision, create_body = await self.prepare_child_session(
                        arena_id,
                        target.lease_id,
                        current_session_id,
                    )
                    if create_body is not None:
                        child_session_request = create_body.model_dump(
                            mode="json",
                            exclude_none=True,
                        )
                if decision.target_session_id is not None:
                    canonical_session_id = decision.target_session_id
                routing = {
                    "action": decision.action.value,
                    "target_session_id": decision.target_session_id,
                    "reason": decision.reason,
                    "target_lease_id": target.lease_id,
                }
            except ArenaPolicyError as exc:
                return {
                    "ok": False,
                    "status": "failed",
                    "error": {
                        "code": "routing_failed",
                        "message": str(exc),
                    },
                }

        now = self._clock.now()
        command_body: dict[str, Any] = {
            "prompt": prompt,
            "recipient": recipient_selector.model_dump(mode="json", exclude_none=True),
        }
        if body is not None:
            command_body["body"] = body
        command = ArenaCommand(
            arena_id=arena_id,
            command_id=command_id or f"cmd:{uuid.uuid4().hex}",
            lease_id=actor.lease_id,
            sender=actor.principal,
            kind="arena.agent.dispatch",
            body=command_body,
            idempotency_key=idempotency_key or f"idem:{uuid.uuid4().hex}",
            observed_sequence=observed_sequence,
            expected_state_version=expected_state_version,
            received_at=now,
            policy=ArenaCommandPolicy(
                required_roles=required_roles or [],
                required_capabilities=required_capabilities or [],
                recipient=recipient_selector,
            ),
        )
        receipt = await self.submit_command(
            command,
            canonical_session_id=canonical_session_id,
        )
        deliveries: list[ArenaDelivery] = []
        event_id = None
        if isinstance(receipt.result_json, dict):
            event_id = receipt.result_json.get("event_id")
        if isinstance(event_id, str):
            deliveries = await self.list_deliveries(arena_id, event_id=event_id)

        ok = receipt.status.value == "succeeded"
        result: dict[str, Any] = {
            "ok": ok,
            "status": receipt.status.value,
            "receipt": receipt.model_dump(mode="json", exclude_none=True),
            "routing": routing,
            "deliveries": [
                delivery.model_dump(mode="json", exclude_none=True) for delivery in deliveries
            ],
        }
        if child_session_request is not None:
            result["child_session_request"] = child_session_request
        if not ok:
            result["error"] = receipt.error_json
        return result

    async def submit_command(
        self,
        command: ArenaCommand,
        *,
        policy: ArenaCommandPolicy | None = None,
        application_state: ArenaApplicationState | None = None,
        event_kind: str | None = None,
        event_body: dict[str, Any] | None = None,
        canonical_session_id: str | None = None,
    ) -> ArenaCommandReceipt:
        """Ingest one generic Arena command and return its idempotent receipt."""

        return await ingest_arena_command(
            self._arena_store,
            command,
            policy=policy,
            application_state=application_state,
            event_kind=event_kind,
            event_body=event_body,
            canonical_session_id=canonical_session_id,
            clock=self._clock,
        )

    async def submit_private_command(
        self,
        command: ArenaCommand,
        *,
        application_id: str,
        body_schema: str | None = None,
        recipient_selector: ArenaRecipientSelector | None = None,
        policy_context: ArenaServerPolicyContext | None = None,
        audit_event: ArenaEvent | None = None,
    ) -> ArenaCommandReceipt:
        """Store one private command body in the Arena-owned inbox path."""

        receipt = await submit_private_command_storage(
            self._arena_store,
            command,
            application_id=application_id,
            body_schema=body_schema,
            recipient_selector=recipient_selector,
            policy_context=policy_context,
            audit_event=audit_event,
            clock=self._clock,
        )
        return receipt

    async def validate_command_no_append(
        self,
        command: ArenaCommand,
        *,
        application_id: str | None = None,
        policy_context: ArenaServerPolicyContext | None = None,
        policy: ArenaCommandPolicy | None = None,
        application_state: ArenaApplicationState | None = None,
    ) -> ArenaValidatedCommand:
        """Validate one Arena command without writing a receipt or event."""

        return await validate_command_no_append(
            self._arena_store,
            command,
            application_id=application_id,
            policy_context=policy_context,
            policy=policy,
            application_state=application_state,
            clock=self._clock,
        )

    async def read_events(
        self,
        arena_id: str,
        *,
        after_sequence: int = 0,
        cursor: str | None = None,
        limit: int = 100,
        lease_id: str | None = None,
        caller_principal: ServicePrincipal | None = None,
    ) -> ArenaEventReplayPage:
        """Return a page of visible Arena events with a stable replay cursor."""

        request = validate_event_replay_request(
            arena_id,
            after_sequence=after_sequence,
            cursor=cursor,
            limit=limit,
            lease_id=lease_id,
        )
        await self._require_arena(request.arena_id)
        await self._authorize_lease_scoped_read(
            request.arena_id,
            request.lease_id,
            caller_principal,
            operation="events",
        )
        events = await self._arena_store.read_events(
            request.arena_id,
            after_sequence=request.normalized_after_sequence,
            limit=request.limit,
            lease_id=request.lease_id,
        )
        return ArenaEventReplayPage(
            arena_id=request.arena_id,
            after_sequence=request.normalized_after_sequence,
            limit=request.limit,
            events=events,
            next_cursor=str(events[-1].sequence) if events else None,
        )

    async def read_private_payload_for_event(
        self,
        arena_id: str,
        event_id: str,
        caller: ArenaPrivatePayloadCaller,
        *,
        reason: str | None = None,
    ) -> object:
        """Explicitly read one event private payload by event id and caller lease."""

        await self._require_arena(arena_id)
        event = next(
            (
                stored
                for stored in await self._arena_store.list_event_records(arena_id)
                if stored.event_id == event_id
            ),
            None,
        )
        if event is None:
            raise ArenaNotFoundError(f"unknown arena event id: {event_id}")
        if (
            event.visibility is not ArenaEventVisibility.PRIVATE
            or event.private_payload_ref is None
        ):
            raise ArenaPolicyError("event does not have a private payload")
        return await self.read_private_payload(
            event.private_payload_ref,
            caller,
            reason=reason,
        )

    async def read_private_payload(
        self,
        payload_ref: str,
        caller: ArenaPrivatePayloadCaller,
        *,
        reason: str | None = None,
    ) -> object:
        """Explicitly read one private payload through audited store policy."""

        return await self._arena_store.read_private_payload(
            payload_ref,
            caller,
            reason=reason,
        )

    async def list_private_payload_audit(
        self,
        arena_id: str,
    ) -> list[ArenaPrivatePayloadAuditRecord]:
        """Return private-payload read audit evidence for one arena."""

        await self._require_arena(arena_id)
        return await self._arena_store.list_private_payload_audit(arena_id)

    async def list_inbox_items(
        self,
        arena_id: str,
        *,
        caller: ArenaPrivatePayloadCaller,
        application_id: str | None = None,
        status: ArenaInboxStatus | None = None,
        limit: int = 100,
    ) -> list[ArenaInboxItem]:
        """Return private-command inbox rows visible to the caller now."""

        await self._require_arena(arena_id)
        if limit < 1:
            raise ValueError("limit must be at least 1")
        raw_items = await self._arena_store.list_inbox_items(
            arena_id,
            application_id=application_id,
            status=status,
        )
        active_leases = [
            lease
            for lease in await self._arena_store.list_participant_leases(arena_id)
            if lease.status is ParticipantLeaseStatus.ACTIVE
        ]
        application_states = await self._arena_store.list_application_states(arena_id)
        visible: list[ArenaInboxItem] = []
        for item in raw_items:
            allowed, _policy = _private_command_inbox_access_policy(
                item,
                caller=caller,
                active_leases=active_leases,
                application_states=application_states,
                reason=None,
            )
            if allowed:
                visible.append(_sanitize_inbox_item(item))
            if len(visible) >= limit:
                break
        return visible

    async def claim_inbox_item(
        self,
        arena_id: str,
        inbox_item_id: str,
        *,
        claimant: ArenaPrivatePayloadCaller,
        expected_status: ArenaInboxStatus = ArenaInboxStatus.PENDING,
    ) -> ArenaInboxClaim:
        """Claim one visible private-command inbox item and return a one-time token."""

        await self._require_arena(arena_id)
        now = self._clock.now()
        denied_error: ArenaPolicyError | ArenaConflictError | None = None
        claim: ArenaInboxClaim | None = None
        async with self._arena_store.write_transaction(arena_id) as tx:
            item = await tx.get_inbox_item(arena_id, inbox_item_id)
            if item is None:
                raise ArenaNotFoundError(f"unknown inbox item id: {inbox_item_id}")
            command = await tx.get_private_command(arena_id, item.private_command_id)
            if command is None:
                raise ArenaNotFoundError(f"unknown private command id: {item.private_command_id}")
            active_leases = await tx.list_active_participant_leases(arena_id)
            application_states = await tx.list_application_states(arena_id)
            allowed, policy = _private_command_inbox_access_policy(
                item,
                caller=claimant,
                active_leases=active_leases,
                application_states=application_states,
                reason=None,
            )
            if not allowed:
                await tx.append_private_command_audit(
                    _private_command_audit_record(
                        item,
                        command,
                        operation="claim",
                        caller=claimant,
                        decision="denied",
                        reason=None,
                        policy=policy,
                        result={"error_code": "inbox_claim_denied"},
                        now=now,
                    )
                )
                denied_error = ArenaPolicyError("private command inbox claim denied")
            elif item.status is not expected_status:
                await tx.append_private_command_audit(
                    _private_command_audit_record(
                        item,
                        command,
                        operation="claim",
                        caller=claimant,
                        decision="denied",
                        reason=None,
                        policy=policy,
                        result={
                            "error_code": "inbox_status_mismatch",
                            "expected_status": expected_status.value,
                            "actual_status": item.status.value,
                        },
                        now=now,
                    )
                )
                denied_error = ArenaConflictError(
                    "inbox item status mismatch: "
                    f"expected {expected_status.value}, found {item.status.value}"
                )
            elif claimant.lease_id is None:
                raise ArenaPolicyError("inbox claim requires a caller lease")
            else:
                claim_token = secrets.token_urlsafe(32)
                token_hmac = _private_command_claim_token_hmac_for_store(
                    self._arena_store,
                    arena_id=arena_id,
                    claim_token=claim_token,
                )
                claimed_item = item.model_copy(
                    update={
                        "status": ArenaInboxStatus.CLAIMED,
                        "claim_token_hmac": token_hmac,
                        "claimed_by_lease_id": claimant.lease_id,
                        "claimed_at": now,
                        "updated_at": now,
                    }
                )
                claimed_command = command.model_copy(
                    update={"status": ArenaPrivateCommandStatus.CLAIMED}
                )
                await tx.put_inbox_item(claimed_item)
                await tx.put_private_command(claimed_command)
                await tx.append_private_command_audit(
                    _private_command_audit_record(
                        claimed_item,
                        claimed_command,
                        operation="claim",
                        caller=claimant,
                        decision="allowed",
                        reason=None,
                        policy=policy,
                        result={"claim_token_hmac": token_hmac},
                        now=now,
                    )
                )
                claim = ArenaInboxClaim(
                    arena_id=arena_id,
                    inbox_item_id=inbox_item_id,
                    private_command_id=item.private_command_id,
                    claimed_by_lease_id=claimant.lease_id,
                    claim_token=claim_token,
                    claimed_at=now,
                )
        if denied_error is not None:
            raise denied_error
        assert claim is not None
        return claim

    async def read_private_command_payload(
        self,
        arena_id: str,
        inbox_item_id: str,
        *,
        caller: ArenaPrivatePayloadCaller,
        claim_token: str | None = None,
        reason: str | None = None,
    ) -> object:
        """Read a private command body through inbox context with audit evidence."""

        await self._require_arena(arena_id)
        now = self._clock.now()
        read_error: ArenaPolicyError | ArenaStoreError | None = None
        body: object | None = None
        async with self._arena_store.write_transaction(arena_id) as tx:
            item = await tx.get_inbox_item(arena_id, inbox_item_id)
            if item is None:
                raise ArenaNotFoundError(f"unknown inbox item id: {inbox_item_id}")
            command = await tx.get_private_command(arena_id, item.private_command_id)
            if command is None:
                raise ArenaNotFoundError(f"unknown private command id: {item.private_command_id}")
            active_leases = await tx.list_active_participant_leases(arena_id)
            application_states = await tx.list_application_states(arena_id)
            allowed, policy = _private_command_inbox_access_policy(
                item,
                caller=caller,
                active_leases=active_leases,
                application_states=application_states,
                reason=reason,
            )
            token_allowed = _claim_token_allows_read(
                self._arena_store,
                item,
                caller=caller,
                claim_token=claim_token,
            )
            if item.status is ArenaInboxStatus.CLAIMED and not caller.break_glass:
                allowed = allowed and token_allowed
                policy["claim_token"] = {
                    "required": True,
                    "allowed": token_allowed,
                    "claimed_by_lease_id": item.claimed_by_lease_id,
                }
            else:
                policy["claim_token"] = {
                    "required": False,
                    "allowed": token_allowed,
                    "claimed_by_lease_id": item.claimed_by_lease_id,
                }
            if not allowed:
                await tx.append_private_command_audit(
                    _private_command_audit_record(
                        item,
                        command,
                        operation="read_payload",
                        caller=caller,
                        decision="denied",
                        reason=reason,
                        policy=policy,
                        result={"error_code": "private_command_read_denied"},
                        now=now,
                    )
                )
                read_error = ArenaPolicyError("private command payload read denied")
            else:
                payload = await tx.get_private_command_payload(
                    arena_id,
                    command.private_payload_id,
                )
                if payload is None:
                    tombstone = await tx.get_private_command_tombstone(
                        arena_id,
                        command.private_command_id,
                    )
                    if tombstone is not None or command.purged_at is not None:
                        tombstone_json = _private_command_tombstone_summary(
                            tombstone,
                            command=command,
                        )
                        await tx.append_private_command_audit(
                            _private_command_audit_record(
                                item,
                                command,
                                operation="read_payload",
                                caller=caller,
                                decision="allowed",
                                reason=reason,
                                policy=policy,
                                result={
                                    "payload_state": "purged",
                                    "tombstone": tombstone_json,
                                },
                                now=now,
                            )
                        )
                        read_error = ArenaPolicyError("private command payload is purged")
                    else:
                        await tx.append_private_command_audit(
                            _private_command_audit_record(
                                item,
                                command,
                                operation="read_payload",
                                caller=caller,
                                decision="allowed",
                                reason=reason,
                                policy=policy,
                                result={"payload_state": "missing_without_tombstone"},
                                now=now,
                            )
                        )
                        read_error = ArenaStoreError(
                            "private command payload is missing without tombstone"
                        )
                elif payload.purged_at is not None:
                    tombstone = await tx.get_private_command_tombstone(
                        arena_id,
                        command.private_command_id,
                    )
                    await tx.append_private_command_audit(
                        _private_command_audit_record(
                            item,
                            command,
                            operation="read_payload",
                            caller=caller,
                            decision="allowed",
                            reason=reason,
                            policy=policy,
                            result={
                                "payload_state": "purged",
                                "purged_at": payload.purged_at.isoformat(),
                                "tombstone": _private_command_tombstone_summary(
                                    tombstone,
                                    command=command,
                                    payload=payload,
                                ),
                            },
                            now=now,
                        )
                    )
                    read_error = ArenaPolicyError("private command payload is purged")
                else:
                    try:
                        body = decrypt_private_command_payload(
                            payload,
                            master_key=_store_private_payload_master_key(self._arena_store),
                        )
                    except Exception:
                        await tx.append_private_command_audit(
                            _private_command_audit_record(
                                item,
                                command,
                                operation="read_payload",
                                caller=caller,
                                decision="allowed",
                                reason=reason,
                                policy=policy,
                                result={"payload_state": "decrypt_failed"},
                                now=now,
                            )
                        )
                        read_error = ArenaStoreError(
                            "private command payload could not be decrypted"
                        )
                    else:
                        await tx.append_private_command_audit(
                            _private_command_audit_record(
                                item,
                                command,
                                operation="read_payload",
                                caller=caller,
                                decision="allowed",
                                reason=reason,
                                policy=policy,
                                result={
                                    "payload_state": "available",
                                    "body_digest_hmac": command.body_digest_hmac,
                                },
                                now=now,
                            )
                        )
        if read_error is not None:
            raise read_error
        return body

    async def complete_inbox_item(
        self,
        arena_id: str,
        inbox_item_id: str,
        *,
        claimant: ArenaPrivatePayloadCaller,
        claim_token: str,
        application_state_cas: ArenaStateCAS | None = None,
        outcome_events: list[ArenaEventDraft] | None = None,
        result_json: dict[str, Any] | None = None,
    ) -> ArenaInboxCompletion:
        """Atomically consume one claimed private-command inbox item."""

        await self._require_arena(arena_id)
        now = self._clock.now()
        completion: ArenaInboxCompletion | None = None
        denied_error: ArenaPolicyError | ArenaConflictError | None = None
        async with self._arena_store.write_transaction(arena_id) as tx:
            item = await tx.get_inbox_item(arena_id, inbox_item_id)
            if item is None:
                raise ArenaNotFoundError(f"unknown inbox item id: {inbox_item_id}")
            command = await tx.get_private_command(arena_id, item.private_command_id)
            if command is None:
                raise ArenaNotFoundError(f"unknown private command id: {item.private_command_id}")
            receipt = await tx.get_command_receipt(arena_id, command.idempotency_key)
            if receipt is None:
                raise ArenaNotFoundError(
                    f"unknown private command receipt id: {command.idempotency_key}"
                )
            active_leases = await tx.list_active_participant_leases(arena_id)
            token_allowed, token_policy = _claim_token_completion_policy(
                self._arena_store,
                item,
                caller=claimant,
                claim_token=claim_token,
                active_leases=active_leases,
            )
            if item.status is not ArenaInboxStatus.CLAIMED:
                await tx.append_private_command_audit(
                    _private_command_audit_record(
                        item,
                        command,
                        operation="complete",
                        caller=claimant,
                        decision="denied",
                        reason=None,
                        policy=token_policy,
                        result={
                            "error_code": "inbox_status_mismatch",
                            "expected_status": ArenaInboxStatus.CLAIMED.value,
                            "actual_status": item.status.value,
                        },
                        now=now,
                    )
                )
                denied_error = ArenaConflictError(
                    "inbox item status mismatch: "
                    f"expected {ArenaInboxStatus.CLAIMED.value}, found {item.status.value}"
                )
            elif not token_allowed:
                await tx.append_private_command_audit(
                    _private_command_audit_record(
                        item,
                        command,
                        operation="complete",
                        caller=claimant,
                        decision="denied",
                        reason=None,
                        policy=token_policy,
                        result={"error_code": "stale_or_mismatched_claim_token"},
                        now=now,
                    )
                )
                denied_error = ArenaPolicyError("private command claim token denied")
            else:
                appended_events: list[ArenaEvent] = []
                for draft in outcome_events or []:
                    if draft.arena_id != arena_id:
                        raise ArenaConflictError(
                            "outcome event arena_id does not match inbox arena_id"
                        )
                    appended_events.append(await _append_outcome_event(tx, draft, now=now))
                if application_state_cas is not None:
                    if application_state_cas.state.arena_id != arena_id:
                        raise ArenaConflictError(
                            "application state arena_id does not match inbox arena_id"
                        )
                    await tx.put_application_state(
                        application_state_cas.state,
                        expected_version=application_state_cas.expected_version,
                    )
                completed_item = item.model_copy(
                    update={
                        "status": ArenaInboxStatus.CONSUMED,
                        "completed_at": now,
                        "updated_at": now,
                    }
                )
                completed_command = command.model_copy(
                    update={"status": ArenaPrivateCommandStatus.CONSUMED}
                )
                completed_receipt = receipt.model_copy(
                    update={
                        "status": ArenaCommandReceiptStatus.COMPLETED,
                        "result_json": _completion_receipt_result(
                            receipt,
                            item=completed_item,
                            result_json=result_json,
                            outcome_events=appended_events,
                            application_state=application_state_cas.state
                            if application_state_cas is not None
                            else None,
                            now=now,
                        ),
                        "error_json": None,
                        "updated_at": now,
                    }
                )
                await tx.put_inbox_item(completed_item)
                await tx.put_private_command(completed_command)
                await tx.put_command_receipt(completed_receipt)
                await tx.append_private_command_audit(
                    _private_command_audit_record(
                        completed_item,
                        completed_command,
                        operation="complete",
                        caller=claimant,
                        decision="allowed",
                        reason=None,
                        policy=token_policy,
                        result={
                            "receipt_status": completed_receipt.status.value,
                            "outcome_events": _outcome_event_refs(appended_events),
                            "application_state": _application_state_ref(
                                application_state_cas.state
                                if application_state_cas is not None
                                else None
                            ),
                        },
                        now=now,
                    )
                )
                if _private_command_should_purge_on_completion(completed_command):
                    purge_result = await _purge_private_command_in_tx(
                        tx,
                        command=completed_command,
                        payload=await tx.get_private_command_payload(
                            arena_id,
                            completed_command.private_payload_id,
                        ),
                        inbox_items=[completed_item],
                        receipt=completed_receipt,
                        reason="completion_retention_policy",
                        now=now,
                    )
                    completed_item = cast(ArenaInboxItem, purge_result["inbox_items"][0])
                    completed_receipt = cast(ArenaCommandReceipt, purge_result["receipt"])
                completion = ArenaInboxCompletion(
                    arena_id=arena_id,
                    inbox_item_id=inbox_item_id,
                    private_command_id=command.private_command_id,
                    status=completed_item.status,
                    receipt=completed_receipt,
                    outcome_events=appended_events,
                    application_state=application_state_cas.state
                    if application_state_cas is not None
                    else None,
                    completed_at=now,
                )
        if denied_error is not None:
            raise denied_error
        assert completion is not None
        return completion

    async def fail_inbox_item(
        self,
        arena_id: str,
        inbox_item_id: str,
        *,
        claimant: ArenaPrivatePayloadCaller,
        claim_token: str,
        error_code: str,
        sanitized_error: str,
        retryable: bool = False,
    ) -> ArenaInboxCompletion:
        """Atomically record a claimed private-command inbox failure."""

        await self._require_arena(arena_id)
        now = self._clock.now()
        completion: ArenaInboxCompletion | None = None
        denied_error: ArenaPolicyError | ArenaConflictError | None = None
        async with self._arena_store.write_transaction(arena_id) as tx:
            item = await tx.get_inbox_item(arena_id, inbox_item_id)
            if item is None:
                raise ArenaNotFoundError(f"unknown inbox item id: {inbox_item_id}")
            command = await tx.get_private_command(arena_id, item.private_command_id)
            if command is None:
                raise ArenaNotFoundError(f"unknown private command id: {item.private_command_id}")
            receipt = await tx.get_command_receipt(arena_id, command.idempotency_key)
            if receipt is None:
                raise ArenaNotFoundError(
                    f"unknown private command receipt id: {command.idempotency_key}"
                )
            active_leases = await tx.list_active_participant_leases(arena_id)
            token_allowed, token_policy = _claim_token_completion_policy(
                self._arena_store,
                item,
                caller=claimant,
                claim_token=claim_token,
                active_leases=active_leases,
            )
            if item.status is not ArenaInboxStatus.CLAIMED:
                await tx.append_private_command_audit(
                    _private_command_audit_record(
                        item,
                        command,
                        operation="fail",
                        caller=claimant,
                        decision="denied",
                        reason=None,
                        policy=token_policy,
                        result={
                            "error_code": "inbox_status_mismatch",
                            "expected_status": ArenaInboxStatus.CLAIMED.value,
                            "actual_status": item.status.value,
                        },
                        now=now,
                    )
                )
                denied_error = ArenaConflictError(
                    "inbox item status mismatch: "
                    f"expected {ArenaInboxStatus.CLAIMED.value}, found {item.status.value}"
                )
            elif not token_allowed:
                await tx.append_private_command_audit(
                    _private_command_audit_record(
                        item,
                        command,
                        operation="fail",
                        caller=claimant,
                        decision="denied",
                        reason=None,
                        policy=token_policy,
                        result={"error_code": "stale_or_mismatched_claim_token"},
                        now=now,
                    )
                )
                denied_error = ArenaPolicyError("private command claim token denied")
            else:
                sanitized = str(redact_private_payload_markers(sanitized_error))
                next_status = ArenaInboxStatus.PENDING if retryable else ArenaInboxStatus.FAILED
                failed_item = item.model_copy(
                    update={
                        "status": next_status,
                        "claim_token_hmac": None if retryable else item.claim_token_hmac,
                        "claimed_by_lease_id": None if retryable else item.claimed_by_lease_id,
                        "claimed_at": None if retryable else item.claimed_at,
                        "completed_at": None if retryable else now,
                        "fail_count": item.fail_count + 1,
                        "last_error_code": error_code,
                        "last_error_sanitized": sanitized,
                        "updated_at": now,
                    }
                )
                failed_command = command.model_copy(
                    update={
                        "status": ArenaPrivateCommandStatus.PENDING
                        if retryable
                        else ArenaPrivateCommandStatus.FAILED
                    }
                )
                failed_receipt = _failure_receipt_update(
                    receipt,
                    item=failed_item,
                    error_code=error_code,
                    sanitized_error=sanitized,
                    retryable=retryable,
                    now=now,
                )
                await tx.put_inbox_item(failed_item)
                await tx.put_private_command(failed_command)
                await tx.put_command_receipt(failed_receipt)
                await tx.append_private_command_audit(
                    _private_command_audit_record(
                        failed_item,
                        failed_command,
                        operation="fail",
                        caller=claimant,
                        decision="allowed",
                        reason=None,
                        policy=token_policy,
                        result={
                            "receipt_status": failed_receipt.status.value,
                            "error_code": error_code,
                            "retryable": retryable,
                            "fail_count": failed_item.fail_count,
                        },
                        now=now,
                    )
                )
                completion = ArenaInboxCompletion(
                    arena_id=arena_id,
                    inbox_item_id=inbox_item_id,
                    private_command_id=command.private_command_id,
                    status=failed_item.status,
                    receipt=failed_receipt,
                    retryable=retryable,
                    completed_at=now,
                )
        if denied_error is not None:
            raise denied_error
        assert completion is not None
        return completion

    async def purge_private_commands(
        self,
        arena_id: str,
        *,
        reason: str = "retention_expired",
        limit: int = 100,
    ) -> list[ArenaPrivateCommandTombstone]:
        """Purge due private-command payloads and keep sanitized tombstones."""

        arena = await self._require_arena(arena_id)
        if limit < 1:
            raise ValueError("limit must be at least 1")
        now = self._clock.now()
        if arena.status is ArenaStatus.CLOSED and arena.closed_at is not None:
            await self._schedule_private_command_purge_after_close(arena)

        due = [
            command
            for command in await self._arena_store.list_private_commands(arena_id)
            if command.purged_at is None
            and command.purge_after is not None
            and command.purge_after <= now
        ][:limit]
        all_inbox_items = await self._arena_store.list_inbox_items(arena_id)
        tombstones: list[ArenaPrivateCommandTombstone] = []
        for due_command in due:
            async with self._arena_store.write_transaction(arena_id) as tx:
                command = await tx.get_private_command(
                    arena_id,
                    due_command.private_command_id,
                )
                if (
                    command is None
                    or command.purged_at is not None
                    or command.purge_after is None
                    or command.purge_after > now
                ):
                    continue
                payload = await tx.get_private_command_payload(
                    arena_id,
                    command.private_payload_id,
                )
                receipt = await tx.get_command_receipt(arena_id, command.idempotency_key)
                inbox_items = [
                    item
                    for item in all_inbox_items
                    if item.private_command_id == command.private_command_id
                ]
                purge_result = await _purge_private_command_in_tx(
                    tx,
                    command=command,
                    payload=payload,
                    inbox_items=inbox_items,
                    receipt=receipt,
                    reason=reason,
                    now=now,
                )
                tombstones.append(cast(ArenaPrivateCommandTombstone, purge_result["tombstone"]))
        return tombstones

    async def list_deliveries(
        self,
        arena_id: str,
        *,
        event_id: str | None = None,
        lease_id: str | None = None,
        status: ArenaDeliveryStatus | None = None,
        caller_principal: ServicePrincipal | None = None,
    ) -> list[ArenaDelivery]:
        """Return generic per-recipient delivery status for one arena."""

        await self._require_arena(arena_id)
        await self._authorize_lease_scoped_read(
            arena_id,
            lease_id,
            caller_principal,
            operation="deliveries",
        )
        return await self._arena_store.list_deliveries(
            arena_id,
            event_id=event_id,
            lease_id=lease_id,
            status=status,
        )

    async def _authorize_lease_scoped_read(
        self,
        arena_id: str,
        lease_id: str | None,
        caller_principal: ServicePrincipal | None,
        *,
        operation: str,
    ) -> None:
        if lease_id is None:
            return
        if caller_principal is None:
            raise ArenaPolicyError(f"{operation} lease read requires caller principal")
        lease = await self._arena_store.get_participant_lease(arena_id, lease_id)
        if (
            lease is None
            or lease.status is not ParticipantLeaseStatus.ACTIVE
            or lease.principal != caller_principal
        ):
            raise ArenaPolicyError(f"{operation} lease read denied")

    async def dispatch_pending_deliveries(
        self,
        arena_id: str,
        *,
        dispatcher: ArenaEventDispatcher | None = None,
        max_attempts: int = DEFAULT_DELIVERY_MAX_ATTEMPTS,
    ) -> list[ArenaDelivery]:
        """Dispatch pending Arena deliveries through a generic transport adapter."""

        await self._require_arena(arena_id)
        effective_dispatcher = (
            dispatcher
            if dispatcher is not None
            else cast(ArenaEventDispatcher | None, self._outbound_dispatcher)
        )
        if effective_dispatcher is None:
            raise ArenaPolicyError("arena outbound dispatcher is not configured")
        return await dispatch_pending_deliveries(
            self._arena_store,
            arena_id,
            effective_dispatcher,
            max_attempts=max_attempts,
            clock=self._clock,
        )

    async def emit_timeout_event(
        self,
        arena_id: str,
        *,
        deadline_id: str,
        deadline_at: datetime,
        kind: str = "arena.timeout",
        body: dict[str, Any] | None = None,
        correlation_id: str | None = None,
        canonical_session_id: str | None = None,
    ) -> ArenaEvent | None:
        """Append a generic timeout event once the injected clock passes a deadline."""

        return await emit_timeout_event(
            self._arena_store,
            arena_id,
            deadline_id=deadline_id,
            deadline_at=deadline_at,
            kind=kind,
            body=body,
            correlation_id=correlation_id,
            canonical_session_id=canonical_session_id,
            clock=self._clock,
        )

    async def _audit_break_glass_inspection(
        self,
        arena_id: str,
        *,
        operator: ServicePrincipal,
        reason: str | None,
    ) -> None:
        caller = ArenaPrivatePayloadCaller(
            principal=operator,
            break_glass=True,
        )
        for event in await self._arena_store.list_event_records(arena_id):
            if (
                event.visibility is not ArenaEventVisibility.PRIVATE
                or event.private_payload_ref is None
            ):
                continue
            await self._arena_store.read_private_payload(
                event.private_payload_ref,
                caller,
                reason=reason,
            )

    async def _schedule_private_command_purge_after_close(
        self,
        arena: ArenaRecord,
    ) -> None:
        if arena.closed_at is None:
            return
        purge_after = arena.closed_at + timedelta(
            seconds=_private_command_close_grace_seconds(arena)
        )
        commands = await self._arena_store.list_private_commands(arena.arena_id)
        unscheduled = [
            command
            for command in commands
            if command.purged_at is None and command.purge_after is None
        ]
        if not unscheduled:
            return
        async with self._arena_store.write_transaction(arena.arena_id) as tx:
            for command in unscheduled:
                latest = await tx.get_private_command(
                    arena.arena_id,
                    command.private_command_id,
                )
                if latest is None or latest.purged_at is not None or latest.purge_after is not None:
                    continue
                retention = dict(latest.metadata_json.get("retention") or {})
                retention["close_grace_seconds"] = _private_command_close_grace_seconds(arena)
                retention["purge_after"] = purge_after.isoformat()
                metadata_json = dict(latest.metadata_json)
                metadata_json["retention"] = retention
                await tx.put_private_command(
                    latest.model_copy(
                        update={
                            "purge_after": purge_after,
                            "metadata_json": metadata_json,
                        }
                    )
                )

    async def _require_arena(self, arena_id: str) -> ArenaRecord:
        arena = await self._arena_store.get_arena(arena_id)
        if arena is None:
            raise ArenaNotFoundError(f"unknown arena id: {arena_id}")
        return arena

    async def _resolve_dispatch_actor(
        self,
        arena_id: str,
        actor_principal: ServicePrincipal,
        *,
        actor_lease_id: str | None,
    ) -> ParticipantLease | None:
        active = await self._list_active_participant_leases(arena_id)
        if actor_lease_id is not None:
            matches = [
                lease
                for lease in active
                if lease.lease_id == actor_lease_id and lease.principal == actor_principal
            ]
        else:
            matches = [lease for lease in active if lease.principal == actor_principal]
        if len(matches) != 1:
            return None
        return matches[0]

    async def _list_active_participant_leases(self, arena_id: str) -> list[ParticipantLease]:
        return [
            lease
            for lease in await self._arena_store.list_participant_leases(arena_id)
            if lease.status is ParticipantLeaseStatus.ACTIVE
        ]

    async def _require_open_arena(self, arena_id: str) -> ArenaRecord:
        arena = await self._require_arena(arena_id)
        if arena.status is not ArenaStatus.OPEN:
            raise ArenaClosedError(f"arena is not open: {arena_id}")
        return arena

    async def _close_hosted_session(self, hosted: HostedSession) -> None:
        now = self._clock.now()
        status = HostedSessionStatus.CLOSED
        record = await self._session_store.get(hosted.canonical_session_id)
        if record is not None and record.lifecycle_state not in TERMINAL_STATES:
            async with self._session_store.lock(hosted.canonical_session_id):
                latest = await self._session_store.get(hosted.canonical_session_id)
                if latest is not None and latest.lifecycle_state not in TERMINAL_STATES:
                    new_context = latest.context.model_copy(
                        update={"epoch": latest.context.epoch + 1}
                    )
                    await self._session_store.put(
                        latest.model_copy(
                            update={
                                "lifecycle_state": LifecycleState.CLOSING,
                                "context": new_context,
                                "last_activity_at": now,
                            }
                        )
                    )
                    status = HostedSessionStatus.CLOSING
        updated = hosted.model_copy(
            update={
                "status": status,
                "updated_at": now,
                "closed_at": now,
            }
        )
        await self._arena_store.put_hosted_session(updated)

    async def _find_hosted_by_session(self, canonical_session_id: str) -> HostedSession | None:
        for arena in await self._arena_store.list_arenas():
            hosted = await self._arena_store.get_hosted_session(
                arena.arena_id,
                canonical_session_id,
            )
            if hosted is not None:
                return hosted
        return None

    async def _find_child_for_participant(
        self,
        arena_id: str,
        lease_id: str,
    ) -> HostedSession | None:
        role = _child_role(lease_id)
        for hosted in await self._arena_store.list_hosted_sessions(arena_id):
            if (
                hosted.role == role
                and hosted.status is HostedSessionStatus.ACTIVE
                and not _is_pending_child_session(hosted)
            ):
                return hosted
        return None

    async def _get_pending_child_placeholder(
        self,
        arena_id: str,
        lease_id: str,
        parent_session_id: str,
    ) -> HostedSession | None:
        hosted = await self._arena_store.get_hosted_session(
            arena_id,
            _pending_child_session_id(arena_id, lease_id, parent_session_id),
        )
        if hosted is None or not _is_pending_child_session(hosted):
            return None
        return hosted

    async def _remove_pending_child_placeholders(
        self,
        arena_id: str,
        *,
        lease_id: str | None = None,
    ) -> None:
        for hosted in await self._arena_store.list_hosted_sessions(arena_id):
            if not _is_pending_child_session(hosted):
                continue
            if lease_id is not None and hosted.role != _child_role(lease_id):
                continue
            await self._arena_store.delete_hosted_session(
                hosted.arena_id,
                hosted.canonical_session_id,
            )


def _coerce_redaction(value: ArenaInspectionRedaction | str) -> ArenaInspectionRedaction:
    if isinstance(value, ArenaInspectionRedaction):
        return value
    try:
        return ArenaInspectionRedaction(str(value))
    except ValueError as exc:
        raise ArenaPolicyError(f"unknown arena inspection redaction mode: {value!r}") from exc


def _delivery_summary(deliveries: list[ArenaDelivery]) -> dict[str, Any]:
    by_status: dict[str, int] = {}
    by_event: dict[str, dict[str, int]] = {}
    for delivery in deliveries:
        status = delivery.status.value
        by_status[status] = by_status.get(status, 0) + 1
        event_counts = by_event.setdefault(delivery.event_id, {})
        event_counts[status] = event_counts.get(status, 0) + 1
    return {
        "total": len(deliveries),
        "by_status": dict(sorted(by_status.items())),
        "by_event": {
            event_id: dict(sorted(counts.items())) for event_id, counts in by_event.items()
        },
    }


def _participant_summary(
    participants: list[ParticipantLease],
    application_states: list[ArenaApplicationState],
) -> dict[str, Any]:
    by_status: dict[str, int] = {}
    by_role: dict[str, int] = {}
    by_team: dict[str, int] = {}
    participant_rows: list[dict[str, Any]] = []
    for participant in participants:
        by_status[participant.status.value] = by_status.get(participant.status.value, 0) + 1
        for role in participant.roles:
            by_role[role] = by_role.get(role, 0) + 1
        teams = sorted(_teams_for_lease(participant.lease_id, application_states))
        for team in teams:
            by_team[team] = by_team.get(team, 0) + 1
        participant_rows.append(
            {
                "lease_id": participant.lease_id,
                "peer_ref": participant.peer_ref,
                "status": participant.status.value,
                "roles": list(participant.roles),
                "teams": teams,
            }
        )
    return {
        "total": len(participants),
        "by_status": dict(sorted(by_status.items())),
        "by_role": dict(sorted(by_role.items())),
        "by_team": dict(sorted(by_team.items())),
        "participants": participant_rows,
    }


def _application_state_summaries(
    states: list[ArenaApplicationState],
) -> list[dict[str, Any]]:
    return [
        {
            "application_id": state.application_id,
            "application_version": state.application_version,
            "state_version": state.state_version,
            "state_ref": redact_private_payload_markers(state.state_ref),
            "state_summary": redact_private_payload_markers(state.state_summary_json),
            "updated_at": state.updated_at.isoformat(),
        }
        for state in states
    ]


def _private_access_audit_projection(
    records: list[ArenaPrivatePayloadAuditRecord],
) -> list[dict[str, Any]]:
    return [
        {
            "audit_id": record.audit_id,
            "payload_ref": PRIVATE_REDACTED_VALUE,
            "arena_id": record.arena_id,
            "event_id": record.event_id,
            "lease_id": record.lease_id,
            "principal": record.principal.model_dump(mode="json", exclude_none=True),
            "decision": record.decision,
            "reason": record.reason,
            "policy": redact_private_payload_markers(record.policy),
            "created_at": record.created_at.isoformat(),
        }
        for record in records
    ]


def _private_command_audit_projection(
    records: list[ArenaPrivateCommandAuditRecord],
) -> list[dict[str, Any]]:
    return [
        {
            "audit_id": record.audit_id,
            "arena_id": record.arena_id,
            "private_command_id": record.private_command_id,
            "inbox_item_id": record.inbox_item_id,
            "operation": record.operation,
            "lease_id": record.lease_id,
            "principal": record.principal.model_dump(mode="json", exclude_none=True)
            if record.principal is not None
            else None,
            "decision": record.decision,
            "reason": record.reason,
            "policy": redact_private_payload_markers(record.policy_json),
            "result": redact_private_payload_markers(record.result_json),
            "created_at": record.created_at.isoformat(),
        }
        for record in records
    ]


def _private_command_tombstone_projection(
    tombstones: list[ArenaPrivateCommandTombstone],
) -> list[dict[str, Any]]:
    return [
        {
            "private_command_id": tombstone.private_command_id,
            "private_payload_id": PRIVATE_REDACTED_VALUE
            if tombstone.private_payload_id is not None
            else None,
            "receipt_id": tombstone.receipt_id,
            "reason": tombstone.reason,
            "body_digest_hmac": tombstone.body_digest_hmac,
            "status": tombstone.status.value,
            "created_at": tombstone.created_at.isoformat(),
            "purged_at": tombstone.purged_at.isoformat(),
            "metadata": redact_private_payload_markers(tombstone.metadata_json),
        }
        for tombstone in tombstones
    ]


def _private_command_inbox_access_policy(
    item: ArenaInboxItem,
    *,
    caller: ArenaPrivatePayloadCaller,
    active_leases: list[ParticipantLease],
    application_states: list[ArenaApplicationState],
    reason: str | None,
) -> tuple[bool, dict[str, Any]]:
    selector = ArenaRecipientSelector.model_validate(item.recipient_selector_json)
    caller_lease = next(
        (
            lease
            for lease in active_leases
            if caller.lease_id is not None
            and lease.lease_id == caller.lease_id
            and lease.principal == caller.principal
        ),
        None,
    )
    recipient_allowed = False
    try:
        resolution = resolve_recipient_selector(
            selector,
            active_leases=active_leases,
            application_states=application_states,
        )
        matched_lease_ids = [lease.lease_id for lease in resolution.leases]
        recipient_allowed = caller_lease is not None and caller_lease.lease_id in matched_lease_ids
        resolution_audit = dict(resolution.audit)
        resolution_audit["lease_ids"] = matched_lease_ids
    except ArenaRecipientResolutionError as exc:
        resolution_audit = dict(exc.audit)
        resolution_audit["lease_ids"] = [lease.lease_id for lease in exc.matches]

    reason_text = reason.strip() if reason is not None else ""
    operator_allowed = (
        caller.break_glass
        and caller.principal.role in {"admin", "operator", "owner"}
        and bool(reason_text)
    )
    policy = {
        "allowed": recipient_allowed or operator_allowed,
        "recipient": {
            "allowed": recipient_allowed,
            "lease_id": caller.lease_id,
            "principal_matches_active_lease": caller_lease is not None,
            "selector": selector.model_dump(mode="json", exclude_none=True),
            "resolution": resolution_audit,
        },
        "break_glass": {
            "allowed": operator_allowed,
            "requested": caller.break_glass,
            "operator_role": caller.principal.role,
            "reason_required": True,
            "reason_present": bool(reason_text),
        },
    }
    return bool(policy["allowed"]), policy


def _claim_token_allows_read(
    store: ArenaStore,
    item: ArenaInboxItem,
    *,
    caller: ArenaPrivatePayloadCaller,
    claim_token: str | None,
) -> bool:
    if item.claim_token_hmac is None:
        return claim_token is None
    if caller.lease_id is None or caller.lease_id != item.claimed_by_lease_id:
        return False
    if claim_token is None:
        return False
    token_hmac = _private_command_claim_token_hmac_for_store(
        store,
        arena_id=item.arena_id,
        claim_token=claim_token,
    )
    return secrets.compare_digest(token_hmac, item.claim_token_hmac)


def _claim_token_completion_policy(
    store: ArenaStore,
    item: ArenaInboxItem,
    *,
    caller: ArenaPrivatePayloadCaller,
    claim_token: str,
    active_leases: list[ParticipantLease],
) -> tuple[bool, dict[str, Any]]:
    active_claimant = next(
        (
            lease
            for lease in active_leases
            if caller.lease_id is not None
            and lease.lease_id == caller.lease_id
            and lease.principal == caller.principal
        ),
        None,
    )
    token_hmac = _private_command_claim_token_hmac_for_store(
        store,
        arena_id=item.arena_id,
        claim_token=claim_token,
    )
    token_matches = item.claim_token_hmac is not None and secrets.compare_digest(
        token_hmac, item.claim_token_hmac
    )
    lease_matches_claim = (
        caller.lease_id is not None and caller.lease_id == item.claimed_by_lease_id
    )
    allowed = active_claimant is not None and lease_matches_claim and token_matches
    policy = {
        "allowed": allowed,
        "claimant": {
            "lease_id": caller.lease_id,
            "principal_matches_active_lease": active_claimant is not None,
            "claimed_by_lease_id": item.claimed_by_lease_id,
            "lease_matches_claim": lease_matches_claim,
        },
        "claim_token": {
            "required": True,
            "matched": token_matches,
            "stored_hmac_present": item.claim_token_hmac is not None,
            "provided_hmac": token_hmac,
        },
    }
    return allowed, policy


async def _append_outcome_event(
    tx: ArenaWriteTransaction,
    draft: ArenaEventDraft,
    *,
    now: datetime,
) -> ArenaEvent:
    sequence = await tx.next_event_sequence(draft.arena_id)
    event = ArenaEvent(
        arena_id=draft.arena_id,
        event_id=draft.event_id,
        sequence=sequence,
        kind=draft.kind,
        visibility=draft.visibility,
        recipients=draft.recipients,
        sender=draft.sender,
        body=draft.body,
        idempotency_key=draft.idempotency_key,
        correlation_id=draft.correlation_id,
        canonical_session_id=draft.canonical_session_id,
        created_at=draft.created_at or now,
    )
    return await tx.append_event(event, private_payload=draft.private_payload)


def _completion_receipt_result(
    receipt: ArenaCommandReceipt,
    *,
    item: ArenaInboxItem,
    result_json: dict[str, Any] | None,
    outcome_events: list[ArenaEvent],
    application_state: ArenaApplicationState | None,
    now: datetime,
) -> dict[str, Any]:
    result = dict(receipt.result_json) if isinstance(receipt.result_json, dict) else {}
    result["completion"] = {
        "status": item.status.value,
        "inbox_item_id": item.inbox_item_id,
        "completed_at": now.isoformat(),
        "result": result_json or {},
        "outcome_events": _outcome_event_refs(outcome_events),
        "application_state": _application_state_ref(application_state),
    }
    return cast(dict[str, Any], redact_private_payload_markers(result))


def _failure_receipt_update(
    receipt: ArenaCommandReceipt,
    *,
    item: ArenaInboxItem,
    error_code: str,
    sanitized_error: str,
    retryable: bool,
    now: datetime,
) -> ArenaCommandReceipt:
    result = dict(receipt.result_json) if isinstance(receipt.result_json, dict) else {}
    result["last_failure"] = {
        "status": item.status.value,
        "inbox_item_id": item.inbox_item_id,
        "failed_at": now.isoformat(),
        "error_code": error_code,
        "sanitized_error": sanitized_error,
        "retryable": retryable,
        "fail_count": item.fail_count,
    }
    error_json = (
        None
        if retryable
        else {
            "code": error_code,
            "message": sanitized_error,
            "retryable": False,
        }
    )
    return receipt.model_copy(
        update={
            "status": ArenaCommandReceiptStatus.ACCEPTED
            if retryable
            else ArenaCommandReceiptStatus.FAILED,
            "result_json": cast(dict[str, Any], redact_private_payload_markers(result)),
            "error_json": error_json,
            "updated_at": now,
        }
    )


def _outcome_event_refs(events: list[ArenaEvent]) -> list[dict[str, Any]]:
    return [
        {
            "event_id": event.event_id,
            "sequence": event.sequence,
            "kind": event.kind,
            "visibility": event.visibility.value,
        }
        for event in events
    ]


def _application_state_ref(
    state: ArenaApplicationState | None,
) -> dict[str, Any] | None:
    if state is None:
        return None
    return {
        "application_id": state.application_id,
        "application_version": state.application_version,
        "state_version": state.state_version,
    }


def _private_command_claim_token_hmac_for_store(
    store: ArenaStore,
    *,
    arena_id: str,
    claim_token: str,
) -> str:
    return private_command_claim_token_hmac(
        arena_id=arena_id,
        claim_token=claim_token,
        master_key=_store_private_payload_master_key(store),
    )


def _store_private_payload_master_key(store: ArenaStore) -> bytes | None:
    value = getattr(store, "_private_payload_master_key", None)
    return value if isinstance(value, bytes) else None


def _private_command_should_purge_on_completion(command: ArenaPrivateCommand) -> bool:
    retention = command.metadata_json.get("retention")
    return isinstance(retention, dict) and bool(retention.get("purge_on_completion"))


async def _purge_private_command_in_tx(
    tx: ArenaWriteTransaction,
    *,
    command: ArenaPrivateCommand,
    payload: ArenaPrivateCommandPayload | None,
    inbox_items: list[ArenaInboxItem],
    receipt: ArenaCommandReceipt | None,
    reason: str,
    now: datetime,
) -> dict[str, object]:
    prior_status = command.status
    metadata_json = {
        "application_id": command.application_id,
        "kind": command.kind,
        "body_schema": command.body_schema,
        "recipient_selector": command.recipient_selector_json,
        "sender_lease_id": command.sender_lease_id,
        "prior_status": prior_status.value,
        "retention_policy_id": command.retention_policy_id,
        "purge_after": command.purge_after.isoformat() if command.purge_after is not None else None,
    }
    tombstone = ArenaPrivateCommandTombstone(
        arena_id=command.arena_id,
        private_command_id=command.private_command_id,
        private_payload_id=command.private_payload_id,
        receipt_id=command.receipt_id,
        reason=reason,
        body_digest_hmac=command.body_digest_hmac,
        status=ArenaPrivateCommandStatus.PURGED,
        created_at=command.received_at,
        purged_at=now,
        metadata_json=cast(dict[str, Any], redact_private_payload_markers(metadata_json)),
    )
    tombstone_json = _private_command_tombstone_summary(tombstone, command=command)
    if payload is not None:
        await tx.put_private_command_payload(
            payload.model_copy(
                update={
                    "ciphertext": "",
                    "nonce": "",
                    "purged_at": now,
                    "tombstone_json": tombstone_json,
                }
            )
        )
    purged_command = command.model_copy(
        update={
            "status": ArenaPrivateCommandStatus.PURGED,
            "purged_at": now,
            "tombstone_reason": reason,
        }
    )
    await tx.put_private_command(purged_command)
    await tx.put_private_command_tombstone(tombstone)

    purged_items: list[ArenaInboxItem] = []
    for item in inbox_items:
        purged_item = item.model_copy(
            update={
                "status": ArenaInboxStatus.PURGED,
                "completed_at": item.completed_at or now,
                "updated_at": now,
            }
        )
        await tx.put_inbox_item(purged_item)
        purged_items.append(purged_item)

    purged_receipt: ArenaCommandReceipt | None = None
    if receipt is not None:
        result = dict(receipt.result_json) if isinstance(receipt.result_json, dict) else {}
        result["purge"] = tombstone_json
        purged_receipt = receipt.model_copy(
            update={
                "status": ArenaCommandReceiptStatus.PURGED,
                "result_json": cast(
                    dict[str, Any],
                    redact_private_payload_markers(result),
                ),
                "updated_at": now,
            }
        )
        await tx.put_command_receipt(purged_receipt)

    await tx.append_private_command_audit(
        ArenaPrivateCommandAuditRecord(
            arena_id=command.arena_id,
            private_command_id=command.private_command_id,
            inbox_item_id=purged_items[0].inbox_item_id if purged_items else None,
            operation="purge",
            decision="recorded",
            policy_json={
                "reason": reason,
                "retention_policy_id": command.retention_policy_id,
                "purge_after": command.purge_after.isoformat()
                if command.purge_after is not None
                else None,
            },
            result_json=tombstone_json,
            created_at=now,
        )
    )
    return {
        "command": purged_command,
        "receipt": purged_receipt or receipt,
        "inbox_items": purged_items,
        "tombstone": tombstone,
    }


def _private_command_close_grace_seconds(arena: ArenaRecord) -> int:
    raw_value = arena.policy.raw.get("private_command_retention_grace_seconds")
    if raw_value is None:
        return 0
    try:
        value = int(raw_value)
    except (TypeError, ValueError) as exc:
        raise ArenaPolicyError("private command retention grace must be an integer") from exc
    if value < 0:
        raise ArenaPolicyError("private command retention grace must be non-negative")
    return value


def _private_command_tombstone_summary(
    tombstone: ArenaPrivateCommandTombstone | None,
    *,
    command: ArenaPrivateCommand,
    payload: ArenaPrivateCommandPayload | None = None,
) -> dict[str, Any]:
    if tombstone is not None:
        return {
            "private_command_id": tombstone.private_command_id,
            "private_payload_id": PRIVATE_REDACTED_VALUE
            if tombstone.private_payload_id is not None
            else None,
            "reason": tombstone.reason,
            "body_digest_hmac": tombstone.body_digest_hmac,
            "status": tombstone.status.value,
            "created_at": tombstone.created_at.isoformat(),
            "purged_at": tombstone.purged_at.isoformat(),
            "metadata": redact_private_payload_markers(tombstone.metadata_json),
        }
    return {
        "private_command_id": command.private_command_id,
        "private_payload_id": PRIVATE_REDACTED_VALUE,
        "reason": command.tombstone_reason,
        "body_digest_hmac": command.body_digest_hmac,
        "status": command.status.value,
        "created_at": command.received_at.isoformat(),
        "purged_at": (payload.purged_at or command.purged_at).isoformat()
        if (payload is not None and payload.purged_at is not None) or command.purged_at is not None
        else None,
        "metadata": redact_private_payload_markers(
            payload.tombstone_json if payload is not None else {}
        ),
    }


def _sanitize_inbox_item(item: ArenaInboxItem) -> ArenaInboxItem:
    return item.model_copy(update={"claim_token_hmac": None})


def _sanitize_holdem_dealer_completion(completion: ArenaInboxCompletion) -> dict[str, Any]:
    receipt = completion.receipt
    return {
        "arena_id": completion.arena_id,
        "inbox_item_id": completion.inbox_item_id,
        "private_command_id": completion.private_command_id,
        "status": completion.status.value,
        "receipt": {
            "idempotency_key": receipt.idempotency_key,
            "command_id": receipt.command_id,
            "status": receipt.status.value,
            "kind": receipt.kind,
            "application_id": receipt.application_id,
            "result_json": redact_private_payload_markers(receipt.result_json),
            "error_json": redact_private_payload_markers(receipt.error_json),
        },
        "outcome_events": [
            {
                "event_id": event.event_id,
                "sequence": event.sequence,
                "kind": event.kind,
                "visibility": event.visibility.value,
            }
            for event in completion.outcome_events
        ],
        "retryable": completion.retryable,
        "completed_at": completion.completed_at.isoformat(),
    }


def _private_command_audit_record(
    item: ArenaInboxItem,
    command: ArenaPrivateCommand,
    *,
    operation: str,
    caller: ArenaPrivatePayloadCaller,
    decision: str,
    reason: str | None,
    policy: dict[str, Any],
    result: dict[str, Any],
    now: datetime,
) -> ArenaPrivateCommandAuditRecord:
    return ArenaPrivateCommandAuditRecord(
        arena_id=item.arena_id,
        private_command_id=command.private_command_id,
        inbox_item_id=item.inbox_item_id,
        operation=operation,
        lease_id=caller.lease_id,
        principal=caller.principal,
        decision=decision,
        reason=reason,
        policy_json=cast(dict[str, Any], redact_private_payload_markers(policy)),
        result_json=cast(dict[str, Any], redact_private_payload_markers(result)),
        created_at=now,
    )


def _command_event_audit_trail(
    receipts: list[ArenaCommandReceipt],
    events: list[ArenaEvent],
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for receipt in receipts:
        if receipt.kind is None or not _is_operator_audit_kind(receipt.kind):
            continue
        entries.append(
            {
                "source": "command_receipt",
                "audit_type": "command",
                "command_id": receipt.command_id,
                "idempotency_key": receipt.idempotency_key,
                "kind": receipt.kind,
                "lease_id": receipt.lease_id,
                "principal": receipt.sender.model_dump(mode="json", exclude_none=True)
                if receipt.sender is not None
                else None,
                "status": receipt.status.value,
                "result": _audit_receipt_result(receipt.result_json),
                "error": redact_private_payload_markers(receipt.error_json),
                "created_at": receipt.created_at.isoformat(),
            }
        )
    for event in events:
        if not _is_operator_audit_kind(event.kind):
            continue
        projected = redact_event_projection(event)
        entries.append(
            {
                "source": "event",
                "audit_type": "event",
                "event_id": projected.event_id,
                "sequence": projected.sequence,
                "kind": projected.kind,
                "visibility": projected.visibility.value,
                "recipients": list(projected.recipients),
                "sender": redact_private_payload_markers(projected.sender),
                "correlation_id": projected.correlation_id,
                "canonical_session_id": projected.canonical_session_id,
                "created_at": projected.created_at.isoformat(),
            }
        )
    return sorted(entries, key=lambda entry: (str(entry.get("created_at")), entry["source"]))


def _audit_receipt_result(value: object) -> object:
    if not isinstance(value, dict):
        return redact_private_payload_markers(value)
    allowed = {
        "event_id",
        "sequence",
        "kind",
        "policy",
        "recipient_resolution",
        "application_state",
    }
    return redact_private_payload_markers(
        {key: item for key, item in value.items() if key in allowed}
    )


def _is_operator_audit_kind(kind: str) -> bool:
    normalized = kind.lower().replace("-", ".").replace("_", ".")
    tokens = {token for token in normalized.split(".") if token}
    return "judge" in tokens or "score" in tokens


def _teams_for_lease(
    lease_id: str,
    states: list[ArenaApplicationState],
) -> set[str]:
    teams: set[str] = set()
    for state in states:
        for payload in (state.state_summary_json, state.state_json):
            teams.update(_team_names_from_payload(payload, lease_id))
    return teams


def _team_names_from_payload(payload: object, lease_id: str) -> set[str]:
    if not isinstance(payload, dict):
        return set()
    teams: set[str] = set()
    team_map = payload.get("teams")
    if isinstance(team_map, dict):
        for team, value in team_map.items():
            if lease_id in _member_ids_from_team_value(value):
                teams.add(str(team))
    memberships = payload.get("team_memberships")
    if isinstance(memberships, dict):
        value = memberships.get(lease_id)
        if isinstance(value, str):
            teams.add(value)
        elif isinstance(value, list):
            teams.update(str(item) for item in value if str(item))
    for key in ("participants", "leases"):
        teams.update(_team_names_from_participants(payload.get(key), lease_id))
    return teams


def _member_ids_from_team_value(value: object) -> set[str]:
    if isinstance(value, str):
        return {value}
    if isinstance(value, list):
        members: set[str] = set()
        for item in value:
            if isinstance(item, str):
                members.add(item)
            elif isinstance(item, dict):
                found = _lease_id_from_mapping(item)
                if found is not None:
                    members.add(found)
        return members
    if isinstance(value, dict):
        for key in ("members", "lease_ids", "leases", "participants"):
            if key in value:
                return _member_ids_from_team_value(value[key])
    return set()


def _team_names_from_participants(participants: object, lease_id: str) -> set[str]:
    teams: set[str] = set()
    items: Iterable[tuple[object, object]]
    if isinstance(participants, dict):
        items = participants.items()
    elif isinstance(participants, list):
        items = ((None, item) for item in participants)
    else:
        return teams
    for fallback_lease_id, value in items:
        if not isinstance(value, dict):
            continue
        participant_lease_id = _lease_id_from_mapping(value) or (
            str(fallback_lease_id) if fallback_lease_id is not None else None
        )
        if participant_lease_id != lease_id:
            continue
        value_teams = value.get("team", value.get("teams"))
        if isinstance(value_teams, str):
            teams.add(value_teams)
        elif isinstance(value_teams, list):
            teams.update(str(item) for item in value_teams if str(item))
    return teams


def _lease_id_from_mapping(value: dict[str, object]) -> str | None:
    for key in ("lease_id", "lease", "participant_lease_id"):
        candidate = value.get(key)
        if isinstance(candidate, str) and candidate:
            return candidate
    return None


def _child_role(lease_id: str) -> str:
    return f"child:{lease_id}"


def _pending_child_session_id(
    arena_id: str,
    lease_id: str,
    parent_session_id: str,
) -> str:
    digest = hashlib.sha256(f"{arena_id}\0{lease_id}\0{parent_session_id}".encode()).hexdigest()[
        :32
    ]
    return f"{_PENDING_CHILD_PREFIX}{digest}"


def _child_session_create_body(
    *,
    arena_id: str,
    lease: ParticipantLease,
    parent_session_id: str,
) -> SessionCreateBody:
    digest = hashlib.sha256(
        f"session.create\0{arena_id}\0{lease.lease_id}\0{parent_session_id}".encode()
    ).hexdigest()
    return SessionCreateBody(
        requested_mode=SessionMode.SESSION,
        initiator_principal=lease.principal,
        declared_channel=f"arena:{arena_id}:child:{lease.lease_id}",
        nonce=f"arena-child:{digest[:32]}",
        parent_session_id=parent_session_id,
        spawn_reason=SpawnReason.SUB_AGENT_WORK,
    )


def _is_pending_child_session(hosted: HostedSession) -> bool:
    return hosted.status is HostedSessionStatus.PENDING or (
        hosted.role.startswith("child:")
        and hosted.canonical_session_id.startswith(_PENDING_CHILD_PREFIX)
    )


def _coerce_policy(policy: PolicyEnvelope | dict[str, Any] | None) -> PolicyEnvelope:
    if policy is None:
        return PolicyEnvelope()
    if isinstance(policy, PolicyEnvelope):
        return policy
    arena_policy = policy.get("arena", policy)
    admission = arena_policy.get("admission", {})
    participants = arena_policy.get("participants", {})
    return PolicyEnvelope(
        admission_mode=AdmissionMode(admission.get("mode", AdmissionMode.REQUIRE_APPROVAL.value)),
        max_participants=int(admission.get("max_participants", 12)),
        default_budget=dict(arena_policy.get("default_budget", {})),
        routing=dict(arena_policy.get("routing", {})),
        failover=dict(arena_policy.get("failover", {})),
        participant_defaults=dict(participants),
        raw=dict(policy),
    )


def _operation_from_envelope(envelope: UmfEnvelope) -> tuple[str, dict[str, Any]]:
    body = envelope.body
    if isinstance(body, dict):
        payload = body
    elif isinstance(body, str):
        payload = {"operation": body.strip()}
    else:
        payload = body.model_dump(mode="json")
    operation = (
        _optional_str(payload.get("operation"))
        or _optional_str(payload.get("arena_operation"))
        or envelope.message_type.rsplit(".", 1)[-1]
    )
    return operation, payload


def _policy_from_payload(payload: dict[str, Any]) -> PolicyEnvelope | dict[str, Any] | None:
    policy = payload.get("policy")
    return policy if isinstance(policy, dict | PolicyEnvelope) else None


def _required_str(payload: dict[str, Any], key: str) -> str:
    value = _optional_str(payload.get(key))
    if value is None:
        raise ArenaPolicyError(f"missing required field: {key}")
    return value


def _optional_str(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    return str(value)


def _optional_int(value: object, *, default: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool):
        raise ArenaPolicyError("integer field must not be boolean")
    if isinstance(value, int):
        return value
    try:
        return int(cast(Any, value))
    except (TypeError, ValueError) as exc:
        raise ArenaPolicyError(f"integer field is malformed: {value!r}") from exc


def _optional_int_or_none(value: object) -> int | None:
    if value is None:
        return None
    return _optional_int(value, default=0)


def _optional_dict(value: object) -> dict[str, Any] | None:
    if value is None:
        return None
    if isinstance(value, dict):
        return dict(value)
    raise ArenaPolicyError("object field is malformed")


def _required_dict(payload: dict[str, Any], key: str) -> dict[str, Any]:
    value = _optional_dict(payload.get(key))
    if value is None:
        raise ArenaPolicyError(f"missing required field: {key}")
    return value


def _str_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    return [str(value)]


def _recipient_selector_from_payload(payload: dict[str, Any]) -> ArenaRecipientSelector:
    value = payload.get("recipient_selector") or payload.get("recipient") or payload.get("target")
    if value is None:
        peer_ref = _optional_str(payload.get("peer_ref")) or _optional_str(
            payload.get("peer_alias")
        )
        lease_id = _optional_str(payload.get("target_lease_id"))
        role = _optional_str(payload.get("target_role"))
        role = role or _optional_str(payload.get("recipient_role"))
        team = _optional_str(payload.get("target_team"))
        team = team or _optional_str(payload.get("recipient_team"))
        lease_id = lease_id or _optional_str(payload.get("recipient_lease_id"))
        peer_ref = peer_ref or _optional_str(payload.get("recipient_peer_ref"))
        ref = _optional_str(payload.get("recipient_ref"))
        if peer_ref is None and lease_id is None and role is None and team is None and ref is None:
            raise ArenaPolicyError("missing recipient selector")
        return ArenaRecipientSelector(
            lease_id=lease_id,
            peer_ref=peer_ref,
            role=role,
            team=team,
            ref=ref,
        )
    if isinstance(value, ArenaRecipientSelector):
        return value
    if isinstance(value, dict):
        return ArenaRecipientSelector.model_validate(value)
    if isinstance(value, str):
        return ArenaRecipientSelector(ref=value)
    raise ArenaPolicyError("recipient selector is malformed")


def _optional_recipient_selector_from_payload(
    payload: dict[str, Any],
) -> ArenaRecipientSelector | None:
    selector_keys = {
        "recipient_selector",
        "recipient",
        "target",
        "peer_ref",
        "peer_alias",
        "target_lease_id",
        "target_role",
        "recipient_role",
        "target_team",
        "recipient_team",
        "recipient_lease_id",
        "recipient_peer_ref",
        "recipient_ref",
    }
    if not any(key in payload for key in selector_keys):
        return None
    return _recipient_selector_from_payload(payload)


def _optional_delivery_status(value: object) -> ArenaDeliveryStatus | None:
    text = _optional_str(value)
    if text is None:
        return None
    try:
        return ArenaDeliveryStatus(text)
    except ValueError as exc:
        raise ArenaPolicyError(f"unknown delivery status: {text}") from exc


def _optional_inbox_status(value: object) -> ArenaInboxStatus | None:
    text = _optional_str(value)
    if text is None:
        return None
    try:
        return ArenaInboxStatus(text)
    except ValueError as exc:
        raise ArenaPolicyError(f"unknown inbox status: {text}") from exc


def _caller_from_payload(
    payload: dict[str, Any],
    principal: ServicePrincipal,
) -> ArenaPrivatePayloadCaller:
    return ArenaPrivatePayloadCaller(
        lease_id=_optional_str(payload.get("lease_id")),
        principal=principal,
        break_glass=bool(payload.get("break_glass", False)),
    )


def _private_command_policy_context_for_route(
    application_id: str,
    kind: str,
) -> ArenaServerPolicyContext | None:
    if application_id == "charades" and kind.startswith("charades."):
        from p3394.arena.games.charades import CharadesRefereeRuntime

        return CharadesRefereeRuntime.private_command_policy_context()
    if application_id == "holdem" and kind.startswith("holdem."):
        from p3394.arena.games.holdem import HoldemDealerRuntime

        return HoldemDealerRuntime.private_command_policy_context()
    return None


def _state_cas_from_payload(payload: dict[str, Any]) -> ArenaStateCAS | None:
    value = payload.get("application_state_cas")
    if value is None:
        return None
    if isinstance(value, ArenaStateCAS):
        return value
    if isinstance(value, dict):
        return ArenaStateCAS.model_validate(value)
    raise ArenaPolicyError("application_state_cas field is malformed")


def _event_drafts_from_payload(payload: dict[str, Any]) -> list[ArenaEventDraft] | None:
    value = payload.get("outcome_events")
    if value is None:
        return None
    if not isinstance(value, list):
        raise ArenaPolicyError("outcome_events field is malformed")
    return [
        item if isinstance(item, ArenaEventDraft) else ArenaEventDraft.model_validate(item)
        for item in value
    ]


def _response(
    envelope: UmfEnvelope,
    body: dict[str, Any],
    *,
    timestamp: datetime,
) -> UmfEnvelope:
    return UmfEnvelope(
        message_id=f"arena:{uuid.uuid4().hex}",
        sender=envelope.recipient,
        recipient=envelope.sender,
        message_type="agent.response",
        content_type="application/json",
        body=body,
        correlation_id=envelope.message_id,
        canonical_session_id=envelope.canonical_session_id,
        timestamp=timestamp,
        metadata=EnvelopeMetadata(
            session_lifecycle=envelope.metadata.session_lifecycle,
            session_owner=envelope.metadata.session_owner,
            session_epoch=envelope.metadata.session_epoch,
            service_principal=envelope.metadata.service_principal,
            relationship=envelope.metadata.relationship,
            invoked_capability=envelope.metadata.invoked_capability,
            extensions={"arena_operation": True},
        ),
    )
