"""Small private-command Arena application used by tests and examples."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from p3394.arena.models import (
    ArenaApplicationState,
    ArenaCommandPolicy,
    ArenaEventDraft,
    ArenaEventVisibility,
    ArenaInboxCompletion,
    ArenaInboxStatus,
    ArenaPrivateCommandPolicyConfig,
    ArenaPrivatePayloadCaller,
    ArenaRecipientSelector,
    ArenaServerPolicyContext,
    ArenaStateCAS,
)

if TYPE_CHECKING:
    from p3394.arena.manager import ArenaSessionManager

__all__ = ["FakeArenaPrivateCommandApplication"]


class FakeArenaPrivateCommandApplication:
    """Consume private commands and publish sanitized public outcome events.

    This is deliberately generic: it stores only command refs and normalized
    facts in application state, then completes the inbox item transactionally.
    """

    def __init__(
        self,
        *,
        application_id: str = "fake-arena-app",
        command_kind: str = "fake.private.submit",
        body_schema: str = "fake.private.v1",
        submitter_role: str = "player",
        consumer_role: str = "referee",
        outcome_kind: str = "fake.private.outcome",
    ) -> None:
        self.application_id = application_id
        self.command_kind = command_kind
        self.body_schema = body_schema
        self.submitter_role = submitter_role
        self.consumer_role = consumer_role
        self.outcome_kind = outcome_kind

    def policy_context(self) -> ArenaServerPolicyContext:
        """Return the server-owned policy for this fake app."""

        return ArenaServerPolicyContext(
            application_id=self.application_id,
            private_command_policies={
                self.command_kind: ArenaPrivateCommandPolicyConfig(
                    application_id=self.application_id,
                    kind=self.command_kind,
                    body_schema=self.body_schema,
                    submitter_policy=ArenaCommandPolicy(required_roles=[self.submitter_role]),
                    recipient_selector=ArenaRecipientSelector(role=self.consumer_role),
                    emit_audit_event=True,
                )
            },
        )

    async def consume_next(
        self,
        manager: ArenaSessionManager,
        arena_id: str,
        *,
        caller: ArenaPrivatePayloadCaller,
    ) -> ArenaInboxCompletion | None:
        """Claim, read, normalize, and complete the next visible pending item."""

        items = await manager.list_inbox_items(
            arena_id,
            caller=caller,
            application_id=self.application_id,
            status=ArenaInboxStatus.PENDING,
            limit=1,
        )
        if not items:
            return None

        item = items[0]
        claim = await manager.claim_inbox_item(
            arena_id,
            item.inbox_item_id,
            claimant=caller,
        )
        payload = await manager.read_private_command_payload(
            arena_id,
            item.inbox_item_id,
            caller=caller,
            claim_token=claim.claim_token,
        )
        safe_outcome = self.normalize_payload(payload)
        now = _manager_now(manager)
        current_state = await manager._arena_store.get_application_state(  # noqa: SLF001
            arena_id,
            self.application_id,
        )
        previous_processed = _processed_refs(current_state)
        next_version = 1 if current_state is None else current_state.state_version + 1
        state = ArenaApplicationState(
            arena_id=arena_id,
            application_id=self.application_id,
            application_version="fake-1",
            state_version=next_version,
            state_json={
                "processed_private_command_ids": [
                    *previous_processed,
                    item.private_command_id,
                ],
                "last_outcome": safe_outcome,
            },
            state_summary_json={
                "processed_count": len(previous_processed) + 1,
                "last_private_command_id": item.private_command_id,
            },
            updated_at=now,
        )
        outcome = ArenaEventDraft(
            arena_id=arena_id,
            event_id=f"evt:fake-outcome:{uuid.uuid4().hex}",
            kind=self.outcome_kind,
            visibility=ArenaEventVisibility.PUBLIC,
            sender={"lease_id": caller.lease_id, "application_id": self.application_id},
            body={
                "private_command_id": item.private_command_id,
                "application_id": self.application_id,
                "outcome": safe_outcome,
            },
            correlation_id=item.private_command_id,
        )
        return await manager.complete_inbox_item(
            arena_id,
            item.inbox_item_id,
            claimant=caller,
            claim_token=claim.claim_token,
            application_state_cas=ArenaStateCAS(
                state=state,
                expected_version=None if current_state is None else current_state.state_version,
            ),
            outcome_events=[outcome],
            result_json={"decision": "accepted", "normalized": safe_outcome},
        )

    def normalize_payload(self, payload: object) -> dict[str, Any]:
        """Return a deterministic non-secret projection of a raw payload."""

        if isinstance(payload, dict):
            return {"body_type": "object", "fields": sorted(str(key) for key in payload)}
        if isinstance(payload, list):
            return {"body_type": "array", "length": len(payload)}
        return {"body_type": type(payload).__name__}


def _processed_refs(state: ArenaApplicationState | None) -> list[str]:
    if state is None or not isinstance(state.state_json, dict):
        return []
    refs = state.state_json.get("processed_private_command_ids")
    if not isinstance(refs, list):
        return []
    return [str(ref) for ref in refs]


def _manager_now(manager: ArenaSessionManager) -> datetime:
    clock = getattr(manager, "_clock", None)
    if clock is None:
        return datetime.now(UTC)
    return clock.now()
