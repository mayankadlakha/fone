"""Deterministic local Charades workshop playback.

This module is intentionally transport-free. It exercises the same Arena
records used by the real runtime while keeping all delivery in process.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from p3394.arena import (
    AdmissionMode,
    ArenaCommand,
    ArenaEvent,
    ArenaPrivatePayloadCaller,
    ArenaSessionManager,
    InMemoryArenaStore,
    ParticipantLease,
    PolicyEnvelope,
)
from p3394.arena.clock import ArenaClock
from p3394.arena.games.charades import (
    APPLICATION_ID,
    CharadesCommandKind,
    CharadesRefereeRuntime,
    DeterministicFakeJudge,
    Participant,
    PromptCard,
    Team,
)
from p3394.session.in_memory_store import InMemorySessionStore
from p3394.umf import EnvelopeMetadata, ServicePrincipal, UmfEnvelope

ARENA_ID = "charades-workshop-local"
GAME_ID = "charades-room"
SECRET_PHRASE = "typing on a laptop"
SEMANTIC_GUESS = "the laptop typing clue"
START = datetime(2026, 5, 19, 12, 0, tzinfo=UTC)


class FixedClock(ArenaClock):
    """Stable clock for reproducible workshop playback."""

    def now(self) -> datetime:
        return START


@dataclass
class InProcessDelivery:
    """In-memory delivery adapter for the local milestone."""

    delivered_events: list[tuple[str, ArenaEvent]]

    async def dispatch_arena_event(
        self,
        *,
        lease: ParticipantLease,
        event: ArenaEvent,
    ) -> None:
        self.delivered_events.append((lease.lease_id, event))


def _principal(person: str, role: str = "participant") -> ServicePrincipal:
    return ServicePrincipal(person=person, org="p3394-workshop", role=role)


def _caller(lease: ParticipantLease) -> ArenaPrivatePayloadCaller:
    return ArenaPrivatePayloadCaller(lease_id=lease.lease_id, principal=lease.principal)


def _private_command(
    lease: ParticipantLease,
    *,
    kind: CharadesCommandKind,
    body: dict[str, object],
    command_id: str,
) -> ArenaCommand:
    return ArenaCommand(
        arena_id=ARENA_ID,
        command_id=command_id,
        lease_id=lease.lease_id,
        sender=lease.principal,
        kind=kind.value,
        body=body,
        idempotency_key=f"idem:{command_id}",
        received_at=START,
    )


async def run_local_demo() -> dict[str, Any]:
    """Run one complete local game and return public-safe observability exports."""

    store = InMemoryArenaStore()
    manager = ArenaSessionManager(
        arena_store=store,
        session_store=InMemorySessionStore(),
        clock=FixedClock(),
    )
    await manager.create_arena(
        PolicyEnvelope(admission_mode=AdmissionMode.OPEN),
        _principal("host", "operator"),
        arena_id=ARENA_ID,
        name="Charades Workshop Local",
    )
    actor = await manager.join_participant(
        ARENA_ID,
        _principal("actor-a", "charades-player"),
        [],
        ["player"],
        peer_ref="actor-a",
    )
    guesser = await manager.join_participant(
        ARENA_ID,
        _principal("guesser-a", "charades-player"),
        [],
        ["player"],
        peer_ref="guesser-a",
    )
    observer = await manager.join_participant(
        ARENA_ID,
        _principal("observer-b", "charades-player"),
        [],
        ["player", "observer"],
        peer_ref="observer-b",
    )
    referee = await manager.join_participant(
        ARENA_ID,
        _principal("referee", "charades-referee"),
        [],
        ["referee", "owner"],
        peer_ref="referee",
    )

    transport = InProcessDelivery(delivered_events=[])
    runtime = CharadesRefereeRuntime(
        manager=manager,
        store=store,
        arena_id=ARENA_ID,
        referee_lease=referee,
        judge=DeterministicFakeJudge(guess_matches={SEMANTIC_GUESS: True}),
        clock=FixedClock(),
    )
    await runtime.initialize_lobby(
        game_id=GAME_ID,
        teams=[
            Team(
                team_id="team-a", name="Team A", member_lease_ids=[actor.lease_id, guesser.lease_id]
            ),
            Team(team_id="team-b", name="Team B", member_lease_ids=[observer.lease_id]),
        ],
        participants=[
            Participant(lease_id=actor.lease_id, team_id="team-a"),
            Participant(lease_id=guesser.lease_id, team_id="team-a"),
            Participant(lease_id=observer.lease_id, team_id="team-b"),
        ],
    )
    await runtime.start_game(referee_term=1)
    await runtime.start_turn(
        round_id="round-1",
        prompt=PromptCard(
            prompt_id="prompt-laptop",
            phrase=SECRET_PHRASE,
            category="workshop",
            difficulty="easy",
        ),
        judge_lease_id=referee.lease_id,
        referee_term=1,
    )

    await manager.dispatch_pending_deliveries(ARENA_ID, dispatcher=transport)
    prompt_envelopes = await runtime.actor_prompt_envelopes(actor=actor)
    prompt_payload = await manager.read_private_payload(
        prompt_envelopes[0]["prompt_ref"],
        _caller(actor),
    )

    actor_receipt = await manager.submit_private_command(
        _private_command(
            actor,
            kind=CharadesCommandKind.ACTOR_ACTION,
            body={"action": "mimes typing quickly without saying any words"},
            command_id="cmd-actor-action-1",
        ),
        application_id=APPLICATION_ID,
        policy_context=CharadesRefereeRuntime.private_command_policy_context(),
    )
    await runtime.process_pending_inbox(referee_term=1)
    guess_receipt = await manager.submit_private_command(
        _private_command(
            guesser,
            kind=CharadesCommandKind.GUESS_SUBMIT,
            body={"guess": SEMANTIC_GUESS, "guess_id": "guess-semantic-1"},
            command_id="cmd-guess-1",
        ),
        application_id=APPLICATION_ID,
        policy_context=CharadesRefereeRuntime.private_command_policy_context(),
    )
    await runtime.process_pending_inbox(referee_term=1)
    await runtime.complete_game(referee_term=1)
    await manager.dispatch_pending_deliveries(ARENA_ID, dispatcher=transport)

    transcript = await manager.export_public_transcript(ARENA_ID)
    state = await store.get_application_state(ARENA_ID, APPLICATION_ID)
    assert state is not None
    receipts = await store.list_command_receipts(ARENA_ID)
    deliveries = await manager.list_deliveries(ARENA_ID)
    summary_envelope = await manager.route_agent_message(
        _summary_request(sender=referee.principal.person)
    )
    summary = dict(summary_envelope.body["charades_summary"])

    exports: dict[str, Any] = {
        "arena_id": ARENA_ID,
        "game_id": GAME_ID,
        "prompt_payload_schema": prompt_payload["payload_schema"],
        "submitted_receipts": [
            actor_receipt.model_dump(mode="json"),
            guess_receipt.model_dump(mode="json"),
        ],
        "public_transcript": transcript.model_dump(mode="json"),
        "judge_decisions": summary["judge_outcomes"],
        "final_score": summary["scores"],
        "delivery_status": summary["delivery_status"],
        "deliveries": [delivery.model_dump(mode="json") for delivery in deliveries],
        "command_receipts": [receipt.model_dump(mode="json") for receipt in receipts],
        "private_payload_audit_refs": summary["private_payload_audit_refs"],
        "delivered_event_count": len(transport.delivered_events),
    }
    _assert_public_safe(exports)
    return exports


def run_local_demo_sync() -> dict[str, Any]:
    """Synchronous wrapper for scripts and tests."""

    return asyncio.run(run_local_demo())


def _summary_request(*, sender: str) -> UmfEnvelope:
    return UmfEnvelope(
        message_id="charades-workshop-summary",
        sender=sender,
        recipient="arena-service@arena",
        message_type="request.handle_message",
        content_type="application/json",
        body={"arena_operation": "charades_summary", "arena_id": ARENA_ID},
        metadata=EnvelopeMetadata(invoked_capability="arena.charades_summary"),
    )


def _assert_public_safe(exports: dict[str, Any]) -> None:
    public_json = json.dumps(
        {
            "public_transcript": exports["public_transcript"],
            "judge_decisions": exports["judge_decisions"],
            "final_score": exports["final_score"],
            "delivery_status": exports["delivery_status"],
            "command_receipts": exports["command_receipts"],
            "private_payload_audit_refs": exports["private_payload_audit_refs"],
        },
        sort_keys=True,
    )
    if SECRET_PHRASE in public_json:
        raise AssertionError("secret prompt leaked into public workshop exports")


def main() -> int:
    print(json.dumps(run_local_demo_sync(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
