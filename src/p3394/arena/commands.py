"""Generic Arena command ingestion."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any, cast

from p3394.arena.addressing import (
    ArenaRecipientResolutionError,
    resolve_recipient_selector,
)
from p3394.arena.clock import ArenaClock, UtcArenaClock
from p3394.arena.delivery import enqueue_event_deliveries
from p3394.arena.errors import ArenaClosedError, ArenaNotFoundError, ArenaPolicyError
from p3394.arena.models import (
    ArenaApplicationState,
    ArenaCommand,
    ArenaCommandPolicy,
    ArenaCommandReceipt,
    ArenaCommandReceiptStatus,
    ArenaCommandScope,
    ArenaEvent,
    ArenaEventVisibility,
    ArenaInboxItem,
    ArenaInboxStatus,
    ArenaPrivateCommand,
    ArenaPrivateCommandAuditRecord,
    ArenaPrivateCommandPolicyConfig,
    ArenaPrivateCommandRetentionPolicy,
    ArenaPrivateCommandStatus,
    ArenaRecipientSelector,
    ArenaServerPolicyContext,
    ArenaStatus,
    ArenaValidatedCommand,
    ParticipantLease,
)
from p3394.arena.policy import evaluate_command_policy
from p3394.arena.redaction import redact_private_payload_markers
from p3394.arena.store import (
    ArenaStore,
    ArenaWriteTransaction,
    encrypt_private_command_payload,
    private_command_body_digest_hmac,
    private_command_payload_key_ref,
)

__all__ = ["ingest_arena_command", "submit_private_command", "validate_command_no_append"]


async def validate_command_no_append(
    store: ArenaStore,
    command: ArenaCommand,
    *,
    application_id: str | None = None,
    policy_context: ArenaServerPolicyContext | None = None,
    policy: ArenaCommandPolicy | None = None,
    application_state: ArenaApplicationState | None = None,
    clock: ArenaClock | None = None,
) -> ArenaValidatedCommand:
    """Validate one command without reserving a receipt or appending an event."""

    effective_clock = clock if clock is not None else UtcArenaClock()
    timed_command = command.model_copy(update={"received_at": effective_clock.now()})
    async with store.write_transaction(timed_command.arena_id) as tx:
        return await _validate_command_in_tx(
            tx,
            timed_command,
            application_id=application_id,
            policy_context=policy_context,
            policy=policy,
            application_state=application_state,
        )


async def ingest_arena_command(
    store: ArenaStore,
    command: ArenaCommand,
    *,
    policy: ArenaCommandPolicy | None = None,
    application_state: ArenaApplicationState | None = None,
    event_kind: str | None = None,
    event_body: dict[str, Any] | None = None,
    canonical_session_id: str | None = None,
    clock: ArenaClock | None = None,
) -> ArenaCommandReceipt:
    """Validate and ingest one generic command inside an Arena transaction.

    Receipts intentionally exclude command and event payload bodies. A duplicate
    idempotency key from the same active lease returns the stored receipt before
    another event or state update can be written.
    """

    effective_clock = clock if clock is not None else UtcArenaClock()
    received_at = effective_clock.now()
    timed_command = command.model_copy(update={"received_at": received_at})

    async with store.write_transaction(timed_command.arena_id) as tx:
        validation = await _validate_command_in_tx(
            tx,
            timed_command,
            policy=policy,
            application_state=application_state,
        )
        if validation.duplicate_receipt is not None:
            return validation.duplicate_receipt
        if validation.error_receipt is not None:
            return await _reserve_receipt(tx, validation.error_receipt)
        assert validation.lease is not None

        sequence = await tx.next_event_sequence(timed_command.arena_id)
        event = ArenaEvent(
            arena_id=timed_command.arena_id,
            event_id=f"evt:{uuid.uuid4().hex}",
            sequence=sequence,
            kind=event_kind or timed_command.kind,
            visibility=ArenaEventVisibility.PUBLIC,
            recipients=validation.recipients,
            sender={
                "lease_id": validation.lease.lease_id,
                "principal": timed_command.sender.model_dump(mode="json"),
            },
            body=timed_command.body if event_body is None else event_body,
            idempotency_key=timed_command.idempotency_key,
            correlation_id=timed_command.command_id,
            canonical_session_id=canonical_session_id,
            created_at=timed_command.received_at,
        )
        stored_event = await tx.append_event(event)
        await enqueue_event_deliveries(
            tx,
            stored_event,
            active_leases=validation.active_leases,
            now=timed_command.received_at,
        )
        if application_state is not None:
            await tx.put_application_state(
                application_state,
                expected_version=command.expected_state_version,
            )

        return await _reserve_receipt(
            tx,
            _success_receipt(
                timed_command,
                stored_event,
                application_state,
                policy_audit=validation.policy_audit,
                recipient_audit=validation.recipient_audit,
            ),
        )


async def submit_private_command(
    store: ArenaStore,
    command: ArenaCommand,
    *,
    application_id: str,
    body_schema: str | None = None,
    recipient_selector: ArenaRecipientSelector | None = None,
    policy_context: ArenaServerPolicyContext | None = None,
    audit_event: ArenaEvent | None = None,
    clock: ArenaClock | None = None,
) -> ArenaCommandReceipt:
    """Validate and store one private command submission without public replay."""

    effective_clock = clock if clock is not None else UtcArenaClock()
    received_at = effective_clock.now()
    timed_command = command.model_copy(update={"received_at": received_at})
    config = _private_policy_config(
        timed_command,
        application_id=application_id,
        policy_context=policy_context,
    )
    effective_body_schema = config.body_schema if config is not None else body_schema
    effective_selector = (
        config.recipient_selector if config is not None else recipient_selector
    )
    if effective_body_schema is None or effective_selector is None:
        raise ArenaPolicyError("private command submission policy is not configured")

    master_key = _store_private_payload_master_key(store)
    body_digest_hmac = private_command_body_digest_hmac(
        arena_id=timed_command.arena_id,
        body=timed_command.body,
        master_key=master_key,
    )

    async with store.write_transaction(timed_command.arena_id) as tx:
        validation = await _validate_command_in_tx(
            tx,
            timed_command,
            application_id=application_id,
            policy_context=policy_context,
        )
        if validation.duplicate_receipt is not None:
            return validation.duplicate_receipt
        if validation.error_receipt is not None:
            return await _reserve_receipt(
                tx,
                _private_failed_receipt(
                    validation.error_receipt,
                    private_command_id=f"pcmd:{uuid.uuid4().hex}",
                    application_id=application_id,
                    body_schema=effective_body_schema,
                    body_digest_hmac=body_digest_hmac,
                ),
            )
        assert validation.lease is not None

        current_states = await tx.list_application_states(timed_command.arena_id)
        try:
            recipient_resolution = resolve_recipient_selector(
                effective_selector,
                active_leases=validation.active_leases,
                application_states=current_states,
            )
        except ArenaRecipientResolutionError as exc:
            return await _reserve_receipt(
                tx,
                _private_failed_receipt(
                    _failed_receipt(
                        timed_command,
                        code="recipient_resolution_failed",
                        message=str(exc),
                        metadata={
                            "recipient_resolution": _recipient_audit_for_storage(
                                exc.audit
                            )
                        },
                    ),
                    private_command_id=f"pcmd:{uuid.uuid4().hex}",
                    application_id=application_id,
                    body_schema=effective_body_schema,
                    body_digest_hmac=body_digest_hmac,
                ),
            )

        private_command_id = f"pcmd:{uuid.uuid4().hex}"
        private_payload_id = f"pcmd-payload:{uuid.uuid4().hex}"
        inbox_item_id = f"inbox:{uuid.uuid4().hex}"
        selector_json = effective_selector.model_dump(mode="json", exclude_none=True)
        stored_recipient_audit = _recipient_audit_for_storage(
            recipient_resolution.audit
        )
        metadata_json: dict[str, Any] = {
            "recipient_resolution": stored_recipient_audit,
            "policy": validation.policy_audit,
        }
        if config is not None:
            metadata_json["policy_config"] = redact_private_payload_markers(
                config.metadata_json
            )
        retention = _resolve_private_command_retention(config, policy_context)
        purge_after = (
            timed_command.received_at + timedelta(seconds=retention.purge_after_seconds)
            if retention is not None and retention.purge_after_seconds is not None
            else None
        )
        if retention is not None:
            metadata_json["retention"] = {
                "retention_policy_id": retention.retention_policy_id,
                "purge_on_completion": retention.purge_on_completion,
                "purge_after": purge_after.isoformat()
                if purge_after is not None
                else None,
            }

        command_record = ArenaPrivateCommand(
            arena_id=timed_command.arena_id,
            private_command_id=private_command_id,
            command_id=timed_command.command_id,
            receipt_id=timed_command.idempotency_key,
            idempotency_key=timed_command.idempotency_key,
            sender_lease_id=validation.lease.lease_id,
            sender_principal=timed_command.sender,
            kind=timed_command.kind,
            body_schema=effective_body_schema,
            body_digest_hmac=body_digest_hmac,
            private_payload_id=private_payload_id,
            private_payload_key_ref=private_command_payload_key_ref(
                timed_command.arena_id,
                master_key=master_key,
            ),
            recipient_selector_json=selector_json,
            application_id=application_id,
            observed_sequence=timed_command.observed_sequence,
            expected_state_version=timed_command.expected_state_version,
            deadline_at=timed_command.deadline_at,
            retention_policy_id=retention.retention_policy_id
            if retention is not None
            else None,
            purge_after=purge_after,
            received_at=timed_command.received_at,
            status=ArenaPrivateCommandStatus.PENDING,
            correlation_id=timed_command.command_id,
            metadata_json=metadata_json,
        )
        payload_record = encrypt_private_command_payload(
            private_command=command_record,
            payload=timed_command.body,
            payload_id=private_payload_id,
            created_at=timed_command.received_at,
            master_key=master_key,
        )
        inbox_item = ArenaInboxItem(
            arena_id=timed_command.arena_id,
            inbox_item_id=inbox_item_id,
            private_command_id=private_command_id,
            recipient_selector_json=selector_json,
            application_id=application_id,
            status=ArenaInboxStatus.PENDING,
            updated_at=timed_command.received_at,
        )
        receipt = _private_accepted_receipt(
            timed_command,
            private_command_id=private_command_id,
            inbox_item_ids=[inbox_item_id],
            application_id=application_id,
            body_schema=effective_body_schema,
            body_digest_hmac=body_digest_hmac,
            policy_audit=validation.policy_audit,
            recipient_audit=stored_recipient_audit,
            selector_json=selector_json,
        )
        audit_record = ArenaPrivateCommandAuditRecord(
            arena_id=timed_command.arena_id,
            private_command_id=private_command_id,
            inbox_item_id=inbox_item_id,
            operation="submit",
            lease_id=validation.lease.lease_id,
            principal=timed_command.sender,
            decision="recorded",
            policy_json={
                "policy": validation.policy_audit,
                "recipient_resolution": stored_recipient_audit,
            },
            result_json={
                "receipt_status": receipt.status.value,
                "body_digest_hmac": body_digest_hmac,
            },
            created_at=timed_command.received_at,
        )

        await tx.put_private_command_submission(
            receipt=receipt,
            private_command=command_record,
            private_payload=payload_record,
            inbox_items=[inbox_item],
            audit_record=audit_record,
        )

        if audit_event is not None or (config is not None and config.emit_audit_event):
            event = _private_command_audit_event(
                timed_command,
                receipt,
                audit_event=audit_event,
                sequence=await tx.next_event_sequence(timed_command.arena_id),
            )
            await tx.append_event(event)

        return receipt


async def _validate_command_in_tx(
    tx: ArenaWriteTransaction,
    timed_command: ArenaCommand,
    *,
    application_id: str | None = None,
    policy_context: ArenaServerPolicyContext | None = None,
    policy: ArenaCommandPolicy | None = None,
    application_state: ArenaApplicationState | None = None,
) -> ArenaValidatedCommand:
    arena = await tx.get_arena(timed_command.arena_id)
    if arena is None:
        raise ArenaNotFoundError(f"unknown arena id: {timed_command.arena_id}")
    if arena.status is not ArenaStatus.OPEN:
        raise ArenaClosedError(f"arena is not open: {timed_command.arena_id}")

    active_leases = await tx.list_active_participant_leases(timed_command.arena_id)
    lease = _resolve_active_lease(active_leases, timed_command)
    if lease is None:
        return _validation_error(
            timed_command,
            code="unauthorized",
            message="command sender does not match an active participant lease",
            latest_sequence=await tx.latest_event_sequence(timed_command.arena_id),
            active_leases=active_leases,
            application_id=application_id,
        )

    duplicate = await tx.get_command_receipt(
        timed_command.arena_id,
        timed_command.idempotency_key,
    )
    if duplicate is not None:
        if duplicate.lease_id != timed_command.lease_id:
            raise ArenaPolicyError("idempotency key belongs to another lease")
        return ArenaValidatedCommand(
            command=timed_command,
            lease=lease,
            active_leases=active_leases,
            duplicate_receipt=duplicate,
            latest_sequence=await tx.latest_event_sequence(timed_command.arena_id),
            application_id=application_id,
        )

    malformed = _malformed_application_state(timed_command, application_state)
    if malformed is not None:
        return _validation_error(
            timed_command,
            code="malformed_command",
            message=malformed,
            lease=lease,
            active_leases=active_leases,
            latest_sequence=await tx.latest_event_sequence(timed_command.arena_id),
            application_id=application_id,
        )

    latest_sequence = await tx.latest_event_sequence(timed_command.arena_id)
    if (
        timed_command.observed_sequence is not None
        and latest_sequence > timed_command.observed_sequence
    ):
        return _validation_error(
            timed_command,
            code="stale_observed_sequence",
            message=(
                "observed sequence is stale: "
                f"observed {timed_command.observed_sequence}, latest {latest_sequence}"
            ),
            lease=lease,
            active_leases=active_leases,
            latest_sequence=latest_sequence,
            application_id=application_id,
        )

    if (
        timed_command.deadline_at is not None
        and timed_command.received_at > timed_command.deadline_at
    ):
        return _validation_error(
            timed_command,
            code="late_deadline",
            message="command was received after its deadline",
            lease=lease,
            active_leases=active_leases,
            latest_sequence=latest_sequence,
            application_id=application_id,
            metadata={
                "policy": _deadline_audit(timed_command, allowed=False),
            },
        )

    state_error = await _state_version_error(tx, timed_command, application_state)
    if state_error is not None:
        return _validation_error(
            timed_command,
            code="stale_state_version",
            message=state_error,
            lease=lease,
            active_leases=active_leases,
            latest_sequence=latest_sequence,
            application_id=application_id,
            metadata={
                "policy": _state_version_audit(
                    timed_command,
                    application_state=application_state,
                    allowed=False,
                ),
            },
        )

    current_states = await tx.list_application_states(timed_command.arena_id)
    effective_policy = _effective_command_policy(
        timed_command,
        application_id=application_id,
        policy_context=policy_context,
        policy=policy,
    )
    recipients: list[str] = []
    recipient_audit: dict[str, Any] | None = None
    if effective_policy is not None and effective_policy.recipient is not None:
        try:
            recipient_resolution = resolve_recipient_selector(
                effective_policy.recipient,
                active_leases=active_leases,
                application_states=current_states,
            )
        except ArenaRecipientResolutionError as exc:
            return _validation_error(
                timed_command,
                code="recipient_resolution_failed",
                message=str(exc),
                lease=lease,
                active_leases=active_leases,
                latest_sequence=latest_sequence,
                application_id=application_id,
                metadata={"recipient_resolution": exc.audit},
            )
        recipients = [resolved.lease_id for resolved in recipient_resolution.leases]
        recipient_audit = recipient_resolution.audit

    policy_result = evaluate_command_policy(
        timed_command,
        lease,
        active_leases=active_leases,
        application_states=current_states,
        policy=effective_policy,
    )
    if not policy_result.allowed:
        return _validation_error(
            timed_command,
            code="policy_denied",
            message=policy_result.message or "arena policy denied command",
            lease=lease,
            active_leases=active_leases,
            latest_sequence=latest_sequence,
            application_id=application_id,
            metadata={"policy": policy_result.audit},
        )

    return ArenaValidatedCommand(
        command=timed_command,
        lease=lease,
        active_leases=active_leases,
        recipients=recipients,
        policy_audit=policy_result.audit,
        recipient_audit=recipient_audit,
        latest_sequence=latest_sequence,
        application_id=application_id,
    )


def _resolve_active_lease(
    active_leases: list[ParticipantLease],
    command: ArenaCommand,
) -> ParticipantLease | None:
    for lease in active_leases:
        if lease.lease_id == command.lease_id and lease.principal == command.sender:
            return lease
    return None


def _effective_command_policy(
    command: ArenaCommand,
    *,
    application_id: str | None,
    policy_context: ArenaServerPolicyContext | None,
    policy: ArenaCommandPolicy | None,
) -> ArenaCommandPolicy | None:
    if policy_context is None:
        return policy or command.policy
    if (
        application_id is not None
        and command.kind in policy_context.private_command_policies
    ):
        return policy_context.private_command_policies[command.kind].submitter_policy
    if policy_context.command_policy is not None:
        return policy_context.command_policy
    return policy


def _private_policy_config(
    command: ArenaCommand,
    *,
    application_id: str,
    policy_context: ArenaServerPolicyContext | None,
) -> ArenaPrivateCommandPolicyConfig | None:
    if policy_context is None:
        return None
    if (
        policy_context.application_id is not None
        and policy_context.application_id != application_id
    ):
        raise ArenaPolicyError("private command policy context application_id mismatch")
    return policy_context.private_command_policies.get(command.kind)


def _resolve_private_command_retention(
    config: ArenaPrivateCommandPolicyConfig | None,
    policy_context: ArenaServerPolicyContext | None,
) -> ArenaPrivateCommandRetentionPolicy | None:
    if config is None or policy_context is None:
        return None
    if config.retention_policy_id is not None:
        retention = policy_context.private_command_retention_policies[
            config.retention_policy_id
        ]
        if config.retention_seconds is not None:
            retention = retention.model_copy(
                update={"purge_after_seconds": config.retention_seconds}
            )
        if config.purge_on_completion and not retention.purge_on_completion:
            retention = retention.model_copy(update={"purge_on_completion": True})
        return retention
    if config.retention_seconds is None and not config.purge_on_completion:
        return None
    return ArenaPrivateCommandRetentionPolicy(
        retention_policy_id="inline",
        purge_after_seconds=config.retention_seconds,
        purge_on_completion=config.purge_on_completion,
    )


def _validation_error(
    command: ArenaCommand,
    *,
    code: str,
    message: str,
    latest_sequence: int,
    lease: ParticipantLease | None = None,
    active_leases: list[ParticipantLease] | None = None,
    application_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> ArenaValidatedCommand:
    return ArenaValidatedCommand(
        command=command,
        lease=lease,
        active_leases=active_leases or [],
        error_receipt=_failed_receipt(
            command,
            code=code,
            message=message,
            metadata=metadata,
        ),
        latest_sequence=latest_sequence,
        application_id=application_id,
    )


def _malformed_application_state(
    command: ArenaCommand,
    application_state: ArenaApplicationState | None,
) -> str | None:
    if application_state is None:
        return None
    if application_state.arena_id != command.arena_id:
        return "application state arena_id does not match command arena_id"
    return None


async def _state_version_error(
    tx: ArenaWriteTransaction,
    command: ArenaCommand,
    application_state: ArenaApplicationState | None,
) -> str | None:
    if application_state is None:
        return None
    current = await tx.get_application_state(
        application_state.arena_id,
        application_state.application_id,
    )
    expected = command.expected_state_version
    if current is None:
        if expected is not None:
            return (
                "application state does not exist: "
                f"{application_state.arena_id}/{application_state.application_id}"
            )
        return None
    if expected != current.state_version:
        return (
            f"stale application state version: expected {expected}, found {current.state_version}"
        )
    return None


async def _reserve_receipt(
    tx: ArenaWriteTransaction,
    receipt: ArenaCommandReceipt,
) -> ArenaCommandReceipt:
    duplicate = await tx.reserve_idempotency_key(receipt)
    return receipt if duplicate is None else duplicate


def _success_receipt(
    command: ArenaCommand,
    event: ArenaEvent,
    application_state: ArenaApplicationState | None,
    *,
    policy_audit: dict[str, Any],
    recipient_audit: dict[str, Any] | None,
) -> ArenaCommandReceipt:
    result: dict[str, Any] = {
        "event_id": event.event_id,
        "sequence": event.sequence,
        "kind": event.kind,
        "policy": policy_audit,
    }
    if recipient_audit is not None:
        result["recipient_resolution"] = recipient_audit
    if application_state is not None:
        result["application_state"] = {
            "application_id": application_state.application_id,
            "application_version": application_state.application_version,
            "state_version": application_state.state_version,
        }
    return _receipt(
        command,
        status=ArenaCommandReceiptStatus.SUCCEEDED,
        result_json=result,
        error_json=None,
    )


def _failed_receipt(
    command: ArenaCommand,
    *,
    code: str,
    message: str,
    metadata: dict[str, Any] | None = None,
) -> ArenaCommandReceipt:
    error_json = {
        "code": code,
        "message": redact_private_payload_markers(message),
    }
    if metadata:
        error_json.update(cast(dict[str, Any], redact_private_payload_markers(metadata)))
    return _receipt(
        command,
        status=ArenaCommandReceiptStatus.FAILED,
        result_json=None,
        error_json=error_json,
    )


def _private_failed_receipt(
    receipt: ArenaCommandReceipt,
    *,
    private_command_id: str,
    application_id: str,
    body_schema: str,
    body_digest_hmac: str,
) -> ArenaCommandReceipt:
    return receipt.model_copy(
        update={
            "command_scope": ArenaCommandScope.PRIVATE,
            "status": ArenaCommandReceiptStatus.REJECTED,
            "private_command_id": private_command_id,
            "application_id": application_id,
            "body_schema": body_schema,
            "body_digest_hmac": body_digest_hmac,
            "updated_at": receipt.updated_at,
        }
    )


def _private_accepted_receipt(
    command: ArenaCommand,
    *,
    private_command_id: str,
    inbox_item_ids: list[str],
    application_id: str,
    body_schema: str,
    body_digest_hmac: str,
    policy_audit: dict[str, Any],
    recipient_audit: dict[str, Any],
    selector_json: dict[str, Any],
) -> ArenaCommandReceipt:
    result_json = {
        "private_command_id": private_command_id,
        "inbox_item_ids": inbox_item_ids,
        "application_id": application_id,
        "body_schema": body_schema,
        "body_digest_hmac": body_digest_hmac,
        "policy": policy_audit,
        "recipient_resolution": recipient_audit,
        "recipient_selector": selector_json,
    }
    return _receipt(
        command,
        status=ArenaCommandReceiptStatus.ACCEPTED,
        result_json=cast(dict[str, Any], redact_private_payload_markers(result_json)),
        error_json=None,
    ).model_copy(
        update={
            "command_scope": ArenaCommandScope.PRIVATE,
            "private_command_id": private_command_id,
            "inbox_item_ids": inbox_item_ids,
            "application_id": application_id,
            "body_schema": body_schema,
            "body_digest_hmac": body_digest_hmac,
            "sanitized_policy_json": {
                "policy": policy_audit,
                "recipient_resolution": recipient_audit,
            },
        }
    )


def _private_command_audit_event(
    command: ArenaCommand,
    receipt: ArenaCommandReceipt,
    *,
    audit_event: ArenaEvent | None,
    sequence: int,
) -> ArenaEvent:
    if audit_event is not None and audit_event.visibility is not ArenaEventVisibility.PUBLIC:
        raise ArenaPolicyError("private command audit events must be public sanitized events")
    body = (
        audit_event.body
        if audit_event is not None
        else {
            "private_command_id": receipt.private_command_id,
            "status": receipt.status.value,
            "kind": command.kind,
            "application_id": receipt.application_id,
            "body_digest_hmac": receipt.body_digest_hmac,
        }
    )
    return ArenaEvent(
        arena_id=command.arena_id,
        event_id=audit_event.event_id if audit_event is not None else f"evt:{uuid.uuid4().hex}",
        sequence=sequence,
        kind=audit_event.kind if audit_event is not None else "arena.private_command.submitted",
        visibility=ArenaEventVisibility.PUBLIC,
        recipients=[],
        sender={
            "lease_id": command.lease_id,
            "principal": command.sender.model_dump(mode="json"),
        },
        body=redact_private_payload_markers(body),
        idempotency_key=(
            audit_event.idempotency_key
            if audit_event is not None
            else f"{command.idempotency_key}:audit"
        ),
        correlation_id=command.command_id,
        canonical_session_id=audit_event.canonical_session_id if audit_event is not None else None,
        created_at=command.received_at,
    )


def _store_private_payload_master_key(store: ArenaStore) -> bytes | None:
    value = getattr(store, "_private_payload_master_key", None)
    return value if isinstance(value, bytes) else None


def _recipient_audit_for_storage(audit: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in audit.items()
        if key not in {"lease_ids", "principals"}
    }


def _receipt(
    command: ArenaCommand,
    *,
    status: ArenaCommandReceiptStatus,
    result_json: dict[str, Any] | None,
    error_json: dict[str, Any] | None,
) -> ArenaCommandReceipt:
    return ArenaCommandReceipt(
        arena_id=command.arena_id,
        idempotency_key=command.idempotency_key,
        command_id=command.command_id,
        lease_id=command.lease_id,
        kind=command.kind,
        sender=command.sender,
        observed_sequence=command.observed_sequence,
        expected_state_version=command.expected_state_version,
        deadline_at=command.deadline_at,
        status=status,
        result_json=result_json,
        error_json=error_json,
        created_at=command.received_at,
        updated_at=command.received_at,
    )


def _deadline_audit(command: ArenaCommand, *, allowed: bool) -> dict[str, Any]:
    return {
        "allowed": allowed,
        "lease_id": command.lease_id,
        "principal": command.sender.model_dump(mode="json", exclude_none=True),
        "predicates": [
            {
                "predicate": "deadline",
                "required": command.deadline_at.isoformat()
                if command.deadline_at is not None
                else None,
                "actual": command.received_at.isoformat(),
                "allowed": allowed,
            }
        ],
    }


def _state_version_audit(
    command: ArenaCommand,
    *,
    application_state: ArenaApplicationState | None,
    allowed: bool,
) -> dict[str, Any]:
    return {
        "allowed": allowed,
        "lease_id": command.lease_id,
        "principal": command.sender.model_dump(mode="json", exclude_none=True),
        "application_id": (
            application_state.application_id if application_state is not None else None
        ),
        "predicates": [
            {
                "predicate": "state_version",
                "required": command.expected_state_version,
                "actual": None,
                "allowed": allowed,
            }
        ],
    }
