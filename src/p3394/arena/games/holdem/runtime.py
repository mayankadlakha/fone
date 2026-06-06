"""Arena-backed dealer runtime for Hold'em."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from p3394.arena.clock import ArenaClock, UtcArenaClock
from p3394.arena.delivery import enqueue_event_deliveries
from p3394.arena.errors import ArenaConflictError, ArenaPolicyError, ArenaStoreError
from p3394.arena.manager import ArenaSessionManager
from p3394.arena.models import (
    ArenaCommandPolicy,
    ArenaEvent,
    ArenaEventDraft,
    ArenaEventVisibility,
    ArenaInboxCompletion,
    ArenaInboxStatus,
    ArenaPrivateCommand,
    ArenaPrivateCommandPolicyConfig,
    ArenaPrivatePayloadCaller,
    ArenaRecipientSelector,
    ArenaRole,
    ArenaServerPolicyContext,
    ParticipantLease,
    ParticipantLeaseStatus,
)
from p3394.arena.store import ArenaStore, ArenaWriteTransaction

from .cards import format_cards, parse_cards
from .commands import SpeakingToken, parse_final_action
from .config import APPLICATION_ID, APPLICATION_VERSION, HoldemConfig
from .events import HoldemCommandKind, HoldemEventKind
from .state import (
    HoldemTableState,
    Seat,
    from_arena_application_state,
    state_summary_json,
    to_arena_application_state,
)
from .transitions import (
    HoldemTransitionError,
    PrivateHand,
    TransitionResult,
    advance_without_action,
    apply_player_action,
    initialize_table,
    legal_actions,
    reveal_board,
    settle_showdown,
    start_hand,
)

PRIVATE_ACTION_SCHEMA = "holdem.player_action.v1"
PRIVATE_SHOWDOWN_SCHEMA = "holdem.showdown_response.v1"
PLAYER_PROMPT_SCHEMA = "holdem.private_prompt.v1"
DEALER_PRIVATE_HAND_SCHEMA = "holdem.dealer_private_hand.v1"


def derive_hand_seed(
    room_seed: int | str | None,
    *,
    arena_id: str,
    game_id: str,
    hand_number: int,
) -> str:
    """Derive the actual deck seed for one hand from stable room/game inputs."""

    seed_prefix = "unseeded" if room_seed is None else str(room_seed)
    return f"{seed_prefix}:arena={arena_id}:game={game_id}:hand={hand_number}"


def generate_game_id() -> str:
    """Return a unique Hold'em game id for workshop table initialization."""

    return f"game-{uuid.uuid4().hex}"


@dataclass(frozen=True)
class DealerCommit:
    """One committed dealer transition."""

    state: HoldemTableState
    state_version: int
    events: list[ArenaEvent]


class HoldemDealerRuntime:
    """Single-authority Hold'em coordinator backed by Arena state and inboxes."""

    def __init__(
        self,
        *,
        manager: ArenaSessionManager,
        store: ArenaStore,
        arena_id: str,
        dealer_lease: ParticipantLease,
        clock: ArenaClock | None = None,
    ) -> None:
        self.manager = manager
        self.store = store
        self.arena_id = arena_id
        self.dealer_lease = dealer_lease
        self.clock = clock or UtcArenaClock()
        self._private_hands: dict[str, PrivateHand] = {}

    @property
    def caller(self) -> ArenaPrivatePayloadCaller:
        """Return the Arena caller identity for dealer inbox/private reads."""

        return ArenaPrivatePayloadCaller(
            lease_id=self.dealer_lease.lease_id,
            principal=self.dealer_lease.principal,
        )

    @staticmethod
    def private_command_policy_context() -> ArenaServerPolicyContext:
        """Return private-command policies for player actions and showdown replies."""

        return ArenaServerPolicyContext(
            application_id=APPLICATION_ID,
            private_command_policies={
                HoldemCommandKind.PLAYER_ACTION.value: ArenaPrivateCommandPolicyConfig(
                    application_id=APPLICATION_ID,
                    kind=HoldemCommandKind.PLAYER_ACTION.value,
                    body_schema=PRIVATE_ACTION_SCHEMA,
                    submitter_policy=ArenaCommandPolicy(
                        current_actor=True,
                        application_id=APPLICATION_ID,
                    ),
                    recipient_selector=ArenaRecipientSelector(role=ArenaRole.REFEREE.value),
                ),
                HoldemCommandKind.SHOWDOWN_RESPONSE.value: ArenaPrivateCommandPolicyConfig(
                    application_id=APPLICATION_ID,
                    kind=HoldemCommandKind.SHOWDOWN_RESPONSE.value,
                    body_schema=PRIVATE_SHOWDOWN_SCHEMA,
                    submitter_policy=ArenaCommandPolicy(
                        required_roles=[ArenaRole.PLAYER.value],
                        application_id=APPLICATION_ID,
                    ),
                    recipient_selector=ArenaRecipientSelector(role=ArenaRole.REFEREE.value),
                ),
            },
        )

    async def initialize_table(
        self,
        *,
        game_id: str | None = None,
        seats: list[tuple[str, str, str]],
        config: HoldemConfig | None = None,
    ) -> DealerCommit:
        """Create the initial public-safe table state."""

        self._require_active_dealer_lease()
        now = self.clock.now()
        resolved_game_id = generate_game_id() if game_id is None else game_id
        state = initialize_table(
            game_id=resolved_game_id,
            arena_id=self.arena_id,
            seats=seats,
            config=config,
            now=now,
        )
        row = to_arena_application_state(state, state_version=0, updated_at=now)
        async with self.store.write_transaction(self.arena_id) as tx:
            await tx.put_application_state(row, expected_version=None)
            event = await self._append_public_event(
                tx,
                kind=HoldemEventKind.TABLE_INITIALIZED,
                body={
                    "application_id": APPLICATION_ID,
                    "game_id": resolved_game_id,
                    "summary": state_summary_json(state),
                },
                idempotency_key=f"holdem:{resolved_game_id}:table:init",
                now=now,
            )
            await enqueue_event_deliveries(
                tx,
                event,
                active_leases=await tx.list_active_participant_leases(self.arena_id),
                now=now,
            )
        return DealerCommit(state=state, state_version=0, events=[event])

    async def start_seeded_hand(self, *, seed: int | str | None) -> DealerCommit:
        """Start a seeded hand and privately prompt the first actor."""

        row, state = await self._load_state()
        self._require_active_dealer_lease()
        hand_seed = derive_hand_seed(
            seed,
            arena_id=self.arena_id,
            game_id=state.game_id,
            hand_number=state.hand_number + 1,
        )
        result, private = start_hand(
            state,
            seed=hand_seed,
            now=self.clock.now(),
            current_state_version=row.state_version,
        )
        assert result.state.hand is not None
        self._private_hands[result.state.hand.hand_id] = private
        return await self._commit_transition(
            result,
            extra_events=[
                self._private_hand_event(
                    result.state,
                    private,
                    state_version=result.arena_state.state_version,
                ),
                self._prompt_event(result.state, private),
            ],
        )

    async def player_prompt_envelopes(self, *, player: ParticipantLease) -> list[dict[str, Any]]:
        """Return private prompt event envelopes visible to one player."""

        events = await self.store.list_event_records(self.arena_id)
        deliveries = await self.store.list_deliveries(self.arena_id, lease_id=player.lease_id)
        delivered_event_ids = {delivery.event_id for delivery in deliveries}
        envelopes = []
        for event in events:
            if (
                event.kind == HoldemEventKind.PLAYER_PROMPT.value
                and event.event_id in delivered_event_ids
                and player.lease_id in event.recipients
                and event.private_payload_ref is not None
                and isinstance(event.body, dict)
            ):
                envelopes.append(
                    {
                        "event_id": event.event_id,
                        "prompt_ref": event.private_payload_ref,
                        "payload_schema": event.body.get("payload_schema"),
                        "recipient_lease_id": event.body.get("recipient_lease_id"),
                        "decision_id": event.body.get("decision_id") or event.correlation_id,
                    }
                )
        return envelopes

    async def process_pending_inbox(self, *, limit: int = 20) -> list[ArenaInboxCompletion]:
        """Claim, read, validate, and complete pending player actions."""

        self._require_active_dealer_lease()
        completions: list[ArenaInboxCompletion] = []
        items = await self.manager.list_inbox_items(
            self.arena_id,
            caller=self.caller,
            application_id=APPLICATION_ID,
            status=ArenaInboxStatus.PENDING,
            limit=limit,
        )
        for item in items:
            claim = await self.manager.claim_inbox_item(
                self.arena_id,
                item.inbox_item_id,
                claimant=self.caller,
            )
            private_command = await self._private_command(item.private_command_id)
            try:
                body = await self.manager.read_private_command_payload(
                    self.arena_id,
                    item.inbox_item_id,
                    caller=self.caller,
                    claim_token=claim.claim_token,
                    reason="holdem dealer adjudication",
                )
                if not isinstance(body, dict):
                    raise HoldemTransitionError(
                        "malformed_private_command",
                        "body must be an object",
                    )
                row, state = await self._load_state()
                hand = state.hand
                if hand is None or hand.speaking_token is None:
                    raise HoldemTransitionError(
                        "no_pending_decision",
                        "no player action is pending",
                    )
                _require_not_late(private_command, hand.speaking_token)
                response_text = str(body.get("response") or body.get("action") or "")
                parsed = parse_final_action(response_text)
                result = apply_player_action(
                    state,
                    action=parsed,
                    lease_id=private_command.sender_lease_id,
                    token_id=str(body.get("decision_id") or hand.speaking_token.token_id),
                    now=self.clock.now(),
                    current_state_version=row.state_version,
                )
                result, extra_events = await self._prepare_followup(result)
                event = ArenaEventDraft(
                    arena_id=self.arena_id,
                    event_id=f"evt:holdem:{result.arena_state.state_version}:outcome",
                    kind=result.event_kind.value,
                    visibility=ArenaEventVisibility.PUBLIC,
                    sender=self._sender(),
                    body=result.event_body,
                    idempotency_key=(
                        f"holdem:{result.state.game_id}:"
                        f"{result.event_kind.value}:{result.arena_state.state_version}"
                    ),
                    correlation_id=(
                        f"holdem:{result.state.game_id}:"
                        f"{result.event_kind.value}:{result.arena_state.state_version}"
                    ),
                )
                completion = await self.manager.complete_inbox_item(
                    self.arena_id,
                    item.inbox_item_id,
                    claimant=self.caller,
                    claim_token=claim.claim_token,
                    application_state_cas=result.arena_state_cas,
                    outcome_events=[event, *extra_events],
                    result_json={
                        "event_kind": result.event_kind.value,
                        "outcome": "accepted",
                        "public_text": result.event_body.get("public_text"),
                    },
                )
                async with self.store.write_transaction(self.arena_id) as tx:
                    active_leases = await tx.list_active_participant_leases(self.arena_id)
                    for outcome_event in completion.outcome_events:
                        await enqueue_event_deliveries(
                            tx,
                            outcome_event,
                            active_leases=active_leases,
                            now=self.clock.now(),
                        )
            except (HoldemTransitionError, ValueError) as exc:
                completion = await self.manager.fail_inbox_item(
                    self.arena_id,
                    item.inbox_item_id,
                    claimant=self.caller,
                    claim_token=claim.claim_token,
                    error_code=_private_action_error_code(exc),
                    sanitized_error=_private_action_sanitized_error(exc),
                    retryable=False,
                )
            completions.append(completion)
        return completions

    async def public_summary(self) -> dict[str, Any]:
        """Return a public-safe state, transcript, and summary projection."""

        return await public_summary_json(
            manager=self.manager,
            store=self.store,
            arena_id=self.arena_id,
        )

    async def _prepare_followup(
        self,
        result: TransitionResult,
    ) -> tuple[TransitionResult, list[ArenaEventDraft]]:
        state = result.state
        hand = state.hand
        if hand is None:
            return result, []
        extra_events: list[ArenaEventDraft] = []
        private = await self._private_hand(state)
        private_changed = False
        while hand.phase.value in {"flop", "turn", "river"}:
            expected_board = {"flop": 3, "turn": 4, "river": 5}[hand.phase.value]
            if len(hand.board) < expected_board:
                state, private = reveal_board(state, private, now=self.clock.now())
                self._private_hands[hand.hand_id] = private
                private_changed = True
                result = result.__class__(
                    state=state,
                    arena_state=to_arena_application_state(
                        state,
                        state_version=result.arena_state.state_version,
                        updated_at=self.clock.now(),
                    ),
                    arena_state_cas=result.arena_state_cas.model_copy(
                        update={
                            "state": to_arena_application_state(
                                state,
                                state_version=result.arena_state.state_version,
                                updated_at=self.clock.now(),
                            )
                        }
                    ),
                    event_kind=result.event_kind,
                    event_body={**result.event_body, "summary": state_summary_json(state)},
                )
                hand = state.hand
                continue
            if hand.speaking_token is None:
                advanced = advance_without_action(state, now=self.clock.now())
                if advanced == state:
                    break
                state = advanced
                result = result.__class__(
                    state=state,
                    arena_state=to_arena_application_state(
                        state,
                        state_version=result.arena_state.state_version,
                        updated_at=self.clock.now(),
                    ),
                    arena_state_cas=result.arena_state_cas.model_copy(
                        update={
                            "state": to_arena_application_state(
                                state,
                                state_version=result.arena_state.state_version,
                                updated_at=self.clock.now(),
                            )
                        }
                    ),
                    event_kind=result.event_kind,
                    event_body={**result.event_body, "summary": state_summary_json(state)},
                )
                hand = state.hand
                continue
            break
        if hand is not None and hand.phase.value == "showdown":
            settled = settle_showdown(
                state,
                private,
                now=self.clock.now(),
                current_state_version=result.arena_state_cas.expected_version,
            )
            return settled, []
        if private_changed:
            extra_events.append(
                self._private_hand_event(
                    state,
                    private,
                    state_version=result.arena_state.state_version,
                )
            )
        if hand is not None and hand.speaking_token is not None:
            extra_events.append(self._prompt_event(state, private))
        return result, extra_events

    async def _private_hand(self, state: HoldemTableState) -> PrivateHand:
        hand = state.hand
        if hand is None:
            raise HoldemTransitionError("dealer_private_hand_unavailable", "no active hand")
        private = self._private_hands.get(hand.hand_id)
        if private is not None:
            return private
        private = await self._recover_private_hand(state)
        self._private_hands[hand.hand_id] = private
        return private

    async def _recover_private_hand(self, state: HoldemTableState) -> PrivateHand:
        hand = state.hand
        if hand is None:
            raise HoldemTransitionError("dealer_private_hand_unavailable", "no active hand")
        events = await self.store.list_event_records(self.arena_id)
        correlation_id = _private_hand_correlation_id(state.game_id, hand.hand_id)
        candidates = [
            event
            for event in events
            if event.kind == HoldemEventKind.DEALER_NOTICE.value
            and event.correlation_id == correlation_id
            and event.private_payload_ref is not None
            and self.dealer_lease.lease_id in event.recipients
        ]
        if not candidates:
            raise HoldemTransitionError(
                "dealer_private_hand_unavailable",
                "dealer private hand material is unavailable",
            )
        latest = max(candidates, key=lambda event: event.sequence)
        try:
            payload = await self.manager.read_private_payload(
                latest.private_payload_ref or "",
                self.caller,
                reason="holdem dealer private hand recovery",
            )
            return _private_hand_from_payload(
                payload,
                game_id=state.game_id,
                hand_id=hand.hand_id,
            )
        except (
            ArenaPolicyError,
            ArenaStoreError,
            HoldemTransitionError,
            TypeError,
            ValueError,
            KeyError,
        ) as exc:
            raise HoldemTransitionError(
                "dealer_private_hand_unavailable",
                "dealer private hand material is unavailable",
            ) from exc

    def _private_hand_event(
        self,
        state: HoldemTableState,
        private: PrivateHand,
        *,
        state_version: int,
    ) -> ArenaEventDraft:
        hand = state.hand
        if hand is None:
            raise HoldemTransitionError("dealer_private_hand_unavailable", "no active hand")
        correlation_id = _private_hand_correlation_id(state.game_id, hand.hand_id)
        payload_ref = _private_hand_payload_ref(state.game_id, hand.hand_id, state_version)
        return ArenaEventDraft(
            arena_id=self.arena_id,
            event_id=(
                f"evt:holdem:{state.game_id}:{hand.hand_id}:"
                f"dealer-secret:{state_version}"
            ),
            kind=HoldemEventKind.DEALER_NOTICE.value,
            visibility=ArenaEventVisibility.PRIVATE,
            recipients=[self.dealer_lease.lease_id],
            sender=self._sender(),
            body={
                "application_id": APPLICATION_ID,
                "payload_schema": DEALER_PRIVATE_HAND_SCHEMA,
                "payload_ref": payload_ref,
                "hand_id": hand.hand_id,
            },
            private_payload=_private_hand_payload(
                state,
                private,
                payload_ref=payload_ref,
            ),
            idempotency_key=(
                f"holdem:{state.game_id}:{hand.hand_id}:"
                f"dealer-secret:{state_version}"
            ),
            correlation_id=correlation_id,
        )

    def _prompt_event(self, state: HoldemTableState, private: PrivateHand) -> ArenaEventDraft:
        hand = state.hand
        if hand is None or hand.speaking_token is None:
            raise HoldemTransitionError("no_prompt", "no speaking token is pending")
        seat = next(item for item in state.seats if item.seat_id == hand.speaking_token.seat_id)
        current_legal_actions = legal_actions(state, seat.seat_id)
        prompt_ref = f"arena-private-payload:holdem:{state.game_id}:{hand.speaking_token.token_id}"
        prompt_text = _render_prompt(state, private, seat)
        return ArenaEventDraft(
            arena_id=self.arena_id,
            event_id=f"evt:holdem:{state.game_id}:{hand.speaking_token.token_id}:prompt",
            kind=HoldemEventKind.PLAYER_PROMPT.value,
            visibility=ArenaEventVisibility.PRIVATE,
            recipients=[seat.lease_id, self.dealer_lease.lease_id],
            sender=self._sender(),
            body={
                "application_id": APPLICATION_ID,
                "payload_schema": PLAYER_PROMPT_SCHEMA,
                "prompt_ref": prompt_ref,
                "recipient_lease_id": seat.lease_id,
                "decision_id": hand.speaking_token.token_id,
            },
            private_payload={
                "payload_schema": PLAYER_PROMPT_SCHEMA,
                "game_id": state.game_id,
                "hand_id": hand.hand_id,
                "seat_id": seat.seat_id,
                "hole_cards": format_cards(private.hole_cards[seat.seat_id]),
                "board": format_cards(hand.board),
                "decision_id": hand.speaking_token.token_id,
                "legal_actions": [
                    action.model_dump(mode="json", exclude_none=True)
                    for action in current_legal_actions
                ],
                "prompt": prompt_text,
            },
            idempotency_key=f"holdem:{state.game_id}:{hand.speaking_token.token_id}:prompt",
            correlation_id=hand.speaking_token.token_id,
        )

    async def _commit_transition(
        self,
        result: TransitionResult,
        *,
        extra_events: list[ArenaEventDraft] | None = None,
    ) -> DealerCommit:
        events: list[ArenaEvent] = []
        now = self.clock.now()
        async with self.store.write_transaction(self.arena_id) as tx:
            await tx.put_application_state(
                result.arena_state_cas.state,
                expected_version=result.arena_state_cas.expected_version,
            )
            active_leases = await tx.list_active_participant_leases(self.arena_id)
            for draft in extra_events or []:
                event = await self._append_draft(tx, draft, now=now)
                await enqueue_event_deliveries(tx, event, active_leases=active_leases, now=now)
                events.append(event)
            public = await self._append_public_event(
                tx,
                kind=result.event_kind,
                body=result.event_body,
                idempotency_key=(
                    f"holdem:{result.state.game_id}:"
                    f"{result.event_kind.value}:{result.arena_state.state_version}"
                ),
                now=now,
            )
            await enqueue_event_deliveries(tx, public, active_leases=active_leases, now=now)
            events.append(public)
        return DealerCommit(
            state=result.state,
            state_version=result.arena_state.state_version,
            events=events,
        )

    async def _load_state(self) -> tuple[Any, HoldemTableState]:
        stored_lease = await self.store.get_participant_lease(
            self.arena_id,
            self.dealer_lease.lease_id,
        )
        if stored_lease is not None:
            self.dealer_lease = stored_lease
        row = await self.store.get_application_state(self.arena_id, APPLICATION_ID)
        if row is None:
            raise ArenaConflictError("holdem state is not initialized")
        return row, from_arena_application_state(row)

    async def _private_command(self, private_command_id: str) -> ArenaPrivateCommand:
        command = await self.store.get_private_command(self.arena_id, private_command_id)
        if command is None:
            raise ArenaConflictError(f"unknown private command id: {private_command_id}")
        return command

    def _sender(self) -> dict[str, Any]:
        return {
            "lease_id": self.dealer_lease.lease_id,
            "principal": self.dealer_lease.principal.model_dump(mode="json"),
            "application_id": APPLICATION_ID,
            "application_version": APPLICATION_VERSION,
        }

    async def _append_public_event(
        self,
        tx: ArenaWriteTransaction,
        *,
        kind: HoldemEventKind,
        body: dict[str, Any],
        idempotency_key: str,
        now: datetime,
    ) -> ArenaEvent:
        return await tx.append_event(
            ArenaEvent(
                arena_id=self.arena_id,
                event_id=f"evt:holdem:{uuid.uuid5(uuid.NAMESPACE_URL, idempotency_key).hex}",
                sequence=await tx.next_event_sequence(self.arena_id),
                kind=kind.value,
                visibility=ArenaEventVisibility.PUBLIC,
                sender=self._sender(),
                body=body,
                idempotency_key=idempotency_key,
                created_at=now,
            )
        )

    async def _append_draft(
        self,
        tx: ArenaWriteTransaction,
        draft: ArenaEventDraft,
        *,
        now: datetime,
    ) -> ArenaEvent:
        event = ArenaEvent(
            arena_id=draft.arena_id,
            event_id=draft.event_id,
            sequence=await tx.next_event_sequence(draft.arena_id),
            kind=draft.kind,
            visibility=draft.visibility,
            recipients=draft.recipients,
            sender=draft.sender,
            body=draft.body,
            private_payload_ref=_draft_private_payload_ref(draft),
            idempotency_key=draft.idempotency_key,
            correlation_id=draft.correlation_id,
            canonical_session_id=draft.canonical_session_id,
            created_at=draft.created_at or now,
        )
        return await tx.append_event(event, private_payload=draft.private_payload)

    def _require_active_dealer_lease(self) -> None:
        now = self.clock.now()
        if self.dealer_lease.status is not ParticipantLeaseStatus.ACTIVE:
            raise ArenaPolicyError("dealer lease is not active")
        if ArenaRole.REFEREE.value not in self.dealer_lease.roles:
            raise ArenaPolicyError("lease does not have referee role")
        if self.dealer_lease.expires_at is not None and self.dealer_lease.expires_at <= now:
            raise ArenaPolicyError("dealer lease is expired")


def _private_hand_payload(
    state: HoldemTableState,
    private: PrivateHand,
    *,
    payload_ref: str,
) -> dict[str, Any]:
    hand = state.hand
    if hand is None:
        raise HoldemTransitionError("dealer_private_hand_unavailable", "no active hand")
    return {
        "payload_schema": DEALER_PRIVATE_HAND_SCHEMA,
        "payload_ref": payload_ref,
        "game_id": state.game_id,
        "hand_id": hand.hand_id,
        "seed": private.seed,
        "deck": format_cards(private.deck),
        "hole_cards": {
            seat_id: format_cards(cards)
            for seat_id, cards in sorted(private.hole_cards.items())
        },
        "burn_cards": format_cards(private.burn_cards),
    }


def _private_hand_from_payload(
    payload: object,
    *,
    game_id: str,
    hand_id: str,
) -> PrivateHand:
    if not isinstance(payload, dict):
        raise HoldemTransitionError("dealer_private_hand_unavailable", "private hand is malformed")
    if payload.get("payload_schema") != DEALER_PRIVATE_HAND_SCHEMA:
        raise HoldemTransitionError("dealer_private_hand_unavailable", "private hand is malformed")
    if payload.get("game_id") != game_id or payload.get("hand_id") != hand_id:
        raise HoldemTransitionError("dealer_private_hand_unavailable", "private hand is stale")
    hole_payload = payload.get("hole_cards")
    if not isinstance(hole_payload, dict):
        raise HoldemTransitionError("dealer_private_hand_unavailable", "private hand is malformed")
    hole_cards = {}
    for seat_id, cards in hole_payload.items():
        parsed = tuple(parse_cards(cards))
        if len(parsed) != 2:
            raise HoldemTransitionError(
                "dealer_private_hand_unavailable",
                "private hand is malformed",
            )
        hole_cards[str(seat_id)] = (parsed[0], parsed[1])
    return PrivateHand(
        deck=tuple(parse_cards(payload["deck"])),
        hole_cards=hole_cards,
        burn_cards=tuple(parse_cards(payload.get("burn_cards") or [])),
        seed=payload.get("seed"),
    )


def _private_hand_correlation_id(game_id: str, hand_id: str) -> str:
    return f"holdem:{game_id}:{hand_id}:dealer-secret"


def _private_hand_payload_ref(game_id: str, hand_id: str, state_version: int) -> str:
    return f"arena-private-payload:holdem:{game_id}:{hand_id}:dealer-secret:{state_version}"


def _draft_private_payload_ref(draft: ArenaEventDraft) -> str | None:
    if isinstance(draft.body, dict):
        prompt_ref = draft.body.get("prompt_ref")
        if isinstance(prompt_ref, str):
            return prompt_ref
        payload_ref = draft.body.get("payload_ref")
        if isinstance(payload_ref, str):
            return payload_ref
    return None


async def public_summary_json(
    *,
    manager: ArenaSessionManager,
    store: ArenaStore,
    arena_id: str,
) -> dict[str, Any]:
    """Build the Hold'em public summary used by runtime and Arena routes."""

    row = await store.get_application_state(arena_id, APPLICATION_ID)
    if row is None:
        raise ArenaConflictError("holdem state is not initialized")
    state = from_arena_application_state(row)
    transcript = await manager.export_public_transcript(arena_id)
    deliveries = await manager.list_deliveries(arena_id)
    private_audit = await manager.list_private_payload_audit(arena_id)
    summary: dict[str, Any] = {
        "application_id": APPLICATION_ID,
        "game_id": state.game_id,
        "state_version": row.state_version,
        "public_state": state_summary_json(state),
        "public_hand_history": _public_hand_history(state),
        "public_transcript": [
            {
                "sequence": event.sequence,
                "kind": event.kind,
                "visibility": event.visibility.value,
                "body": event.body,
            }
            for event in transcript.events
        ],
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
    if isinstance(state.completed_summary_json, dict):
        summary["completed_summary"] = state.completed_summary_json
    return summary


def _render_prompt(state: HoldemTableState, private: PrivateHand, seat: Seat) -> str:
    hand = state.hand
    assert hand is not None and hand.speaking_token is not None
    legal = "; ".join(
        action.verb.value
        if action.amount is None and action.min_amount is None
        else f"{action.verb.value} {action.amount}"
        if action.amount is not None
        else f"{action.verb.value} {action.min_amount}-{action.max_amount}"
        for action in legal_actions(state, seat.seat_id)
    )
    history = ", ".join(record.public_text for record in hand.action_history) or "No actions yet."
    stacks = ", ".join(
        f"{item.label} {item.stack} behind, committed {item.committed_total}, {item.status.value}"
        for item in state.seats
    )
    return "\n".join(
        [
            f"Game {state.game_id}, {hand.hand_id}. You are {seat.label} in {seat.seat_id}.",
            f"Your hole cards: {' '.join(format_cards(private.hole_cards[seat.seat_id]))}.",
            f"Board: {' '.join(format_cards(hand.board)) or 'none'}.",
            "Pot: "
            f"{hand.pot}. Current bet to call: "
            f"{max(0, hand.current_bet - seat.street_commitment)}.",
            f"Stacks: {stacks}.",
            f"Legal actions: {legal}.",
            f"Action history this hand: {history}",
            f"Decision id: {hand.speaking_token.token_id}.",
            "Write your reasoning in natural language. End with exactly one line:",
            "ACTION: <fold|check|call|bet|raise|all_in> [amount=<chips>]",
        ]
    )


def _require_not_late(command: ArenaPrivateCommand, token: SpeakingToken) -> None:
    if token.expires_at is not None and command.received_at > token.expires_at:
        raise HoldemTransitionError("late_speaking_token", "speaking token has expired")
    if command.deadline_at is not None and command.received_at > command.deadline_at:
        raise HoldemTransitionError("late_deadline", "command was received after its deadline")


def _private_action_error_code(exc: Exception) -> str:
    if isinstance(exc, HoldemTransitionError):
        return exc.code
    return "malformed_private_action"


def _private_action_sanitized_error(exc: Exception) -> str:
    code = _private_action_error_code(exc)
    return f"holdem private action rejected: {code}"


def _public_hand_history(state: HoldemTableState) -> list[dict[str, Any]]:
    if state.hand is None:
        return []
    return [
        record.model_dump(mode="json", exclude_none=True)
        for record in state.hand.action_history
    ]


def _delivery_summary(deliveries: list[Any]) -> dict[str, Any]:
    by_status: dict[str, int] = {}
    for delivery in deliveries:
        status = str(delivery.status.value)
        by_status[status] = by_status.get(status, 0) + 1
    return {"total": len(deliveries), "by_status": by_status}
