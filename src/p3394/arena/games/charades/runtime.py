"""Referee runtime/service for Charades on Arena."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from p3394.arena.clock import ArenaClock, UtcArenaClock
from p3394.arena.delivery import enqueue_event_deliveries
from p3394.arena.errors import ArenaConflictError, ArenaPolicyError
from p3394.arena.manager import ArenaSessionManager
from p3394.arena.models import (
    ArenaCommandPolicy,
    ArenaEvent,
    ArenaEventDraft,
    ArenaEventVisibility,
    ArenaInboxStatus,
    ArenaPrivateCommandPolicyConfig,
    ArenaPrivatePayloadCaller,
    ArenaRecipientSelector,
    ArenaRole,
    ArenaServerPolicyContext,
    ParticipantLease,
    ParticipantLeaseStatus,
)
from p3394.arena.store import ArenaStore

from .commands import (
    ActorActionCommand,
    ActorActionDecision,
    GuessCommand,
    GuessDecision,
    PrivateAttemptRef,
    PromptRef,
    StartGameCommand,
    StartTurnCommand,
    TransitionContext,
)
from .config import APPLICATION_ID, APPLICATION_VERSION, CharadesConfig
from .deck import PromptCard, normalize_prompt_text, prompt_hash
from .events import CharadesCommandKind, CharadesEventKind
from .judge import CharadesJudge, JudgeVerdict, judged_with_timeout
from .state import (
    CharadesGameState,
    GameStatus,
    JudgeDecision,
    Participant,
    RoundStatus,
    Team,
    final_summary_json,
    from_arena_application_state,
    state_summary_json,
    to_arena_application_state,
)
from .transitions import CharadesTransitionError, TransitionResult, apply_transition


PRIVATE_ACTOR_ACTION_SCHEMA = "charades.actor_action.v1"
PRIVATE_GUESS_SCHEMA = "charades.guess.v1"
ACTOR_PROMPT_SCHEMA = "charades.actor_prompt.v1"


@dataclass(frozen=True)
class RefereeCommit:
    """One committed runtime transition."""

    state: CharadesGameState
    state_version: int
    events: list[ArenaEvent]


class CharadesRefereeRuntime:
    """Single-authority Charades coordinator backed by Arena state and inboxes."""

    def __init__(
        self,
        *,
        manager: ArenaSessionManager,
        store: ArenaStore,
        arena_id: str,
        referee_lease: ParticipantLease,
        judge: CharadesJudge,
        clock: ArenaClock | None = None,
        judge_timeout_seconds: float = 2.0,
    ) -> None:
        self.manager = manager
        self.store = store
        self.arena_id = arena_id
        self.referee_lease = referee_lease
        self.judge = judge
        self.clock = clock or UtcArenaClock()
        self.judge_timeout_seconds = judge_timeout_seconds

    @property
    def caller(self) -> ArenaPrivatePayloadCaller:
        """Return the Arena caller identity for private reads/claims."""

        return ArenaPrivatePayloadCaller(
            lease_id=self.referee_lease.lease_id,
            principal=self.referee_lease.principal,
        )

    @staticmethod
    def private_command_policy_context() -> ArenaServerPolicyContext:
        """Return private-command policies for actor actions and guesses."""

        return ArenaServerPolicyContext(
            application_id=APPLICATION_ID,
            private_command_policies={
                CharadesCommandKind.ACTOR_ACTION.value: ArenaPrivateCommandPolicyConfig(
                    application_id=APPLICATION_ID,
                    kind=CharadesCommandKind.ACTOR_ACTION.value,
                    body_schema=PRIVATE_ACTOR_ACTION_SCHEMA,
                    submitter_policy=ArenaCommandPolicy(
                        current_actor=True,
                        application_id=APPLICATION_ID,
                    ),
                    recipient_selector=ArenaRecipientSelector(role=ArenaRole.REFEREE.value),
                ),
                CharadesCommandKind.GUESS_SUBMIT.value: ArenaPrivateCommandPolicyConfig(
                    application_id=APPLICATION_ID,
                    kind=CharadesCommandKind.GUESS_SUBMIT.value,
                    body_schema=PRIVATE_GUESS_SCHEMA,
                    submitter_policy=ArenaCommandPolicy(
                        required_roles=[ArenaRole.PLAYER.value],
                        application_id=APPLICATION_ID,
                    ),
                    recipient_selector=ArenaRecipientSelector(role=ArenaRole.REFEREE.value),
                ),
            },
        )

    async def initialize_lobby(
        self,
        *,
        game_id: str,
        teams: list[Team],
        participants: list[Participant] | None = None,
        config: CharadesConfig | None = None,
    ) -> RefereeCommit:
        """Create the initial Charades application state and public lobby event."""

        now = self.clock.now()
        state = CharadesGameState(
            game_id=game_id,
            arena_id=self.arena_id,
            teams=teams,
            participants=participants or [],
            scores={team.team_id: 0 for team in teams},
            config=config or CharadesConfig(),
            referee_term=1,
            updated_at=now,
        )
        row = to_arena_application_state(state, state_version=0, updated_at=now)
        async with self.store.write_transaction(self.arena_id) as tx:
            await tx.put_application_state(row, expected_version=None)
            event = await self._append_public_event(
                tx,
                kind=CharadesEventKind.LOBBY_UPDATED,
                body={
                    "application_id": APPLICATION_ID,
                    "status": state.status.value,
                    "teams": state_summary_json(state)["teams"],
                    "referee_term": state.referee_term,
                },
                idempotency_key=f"charades:{game_id}:lobby:init",
                now=now,
            )
            await enqueue_event_deliveries(
                tx,
                event,
                active_leases=await tx.list_active_participant_leases(self.arena_id),
                now=now,
            )
        return RefereeCommit(state=state, state_version=0, events=[event])

    async def assign_team(
        self,
        *,
        lease_id: str,
        team_id: str,
        referee_term: int,
    ) -> RefereeCommit:
        """Assign one participant to a team while the game is in lobby."""

        row, state = await self._load_state()
        self._require_referee_term(state, referee_term)
        if state.status is not GameStatus.LOBBY:
            raise CharadesTransitionError("teams_locked", "teams are locked after lobby")
        if team_id not in {team.team_id for team in state.teams}:
            raise CharadesTransitionError("unknown_team", "team does not exist")
        teams = []
        for team in state.teams:
            members = [member for member in team.member_lease_ids if member != lease_id]
            if team.team_id == team_id and lease_id not in members:
                members.append(lease_id)
            teams.append(team.model_copy(update={"member_lease_ids": members}))
        participants_by_lease = {item.lease_id: item for item in state.participants}
        participants_by_lease[lease_id] = Participant(lease_id=lease_id, team_id=team_id)
        next_state = state.model_copy(
            update={
                "teams": teams,
                "participants": sorted(
                    participants_by_lease.values(),
                    key=lambda item: item.lease_id,
                ),
                "updated_at": self.clock.now(),
            }
        )
        body = {
            "application_id": APPLICATION_ID,
            "status": next_state.status.value,
            "lease_id": lease_id,
            "team_id": team_id,
            "teams": state_summary_json(next_state)["teams"],
            "referee_term": next_state.referee_term,
        }
        return await self._commit_state_and_public_event(
            row,
            next_state,
            CharadesEventKind.LOBBY_UPDATED,
            body,
            idempotency_key=f"charades:{state.game_id}:assign:{lease_id}:{team_id}:{row.state_version + 1}",
        )

    async def start_game(self, *, referee_term: int) -> RefereeCommit:
        """Start the game from lobby."""

        row, state = await self._load_state()
        result = self._transition(
            state,
            row.state_version,
            StartGameCommand(
                command_id=f"charades:{state.game_id}:start",
                lease_id=self.referee_lease.lease_id,
                expected_state_version=row.state_version,
                received_at=self.clock.now(),
            ),
            referee_term=referee_term,
        )
        return await self._commit_transition(result)

    async def start_turn(
        self,
        *,
        round_id: str,
        prompt: PromptCard,
        judge_lease_id: str,
        referee_term: int,
    ) -> RefereeCommit:
        """Start a round and privately deliver the prompt to the current actor."""

        row, state = await self._load_state()
        self._require_referee_term(state, referee_term)
        team = self._next_team_for_runtime(state)
        if not team.member_lease_ids:
            raise CharadesTransitionError("invalid_teams", "selected team has no members")
        actor_lease_id = team.member_lease_ids[team.next_actor_index % len(team.member_lease_ids)]
        prompt_ref = f"arena-private-payload:charades:{state.game_id}:{round_id}"
        result = self._transition(
            state,
            row.state_version,
            StartTurnCommand(
                command_id=f"charades:{state.game_id}:turn:{round_id}",
                lease_id=self.referee_lease.lease_id,
                expected_state_version=row.state_version,
                received_at=self.clock.now(),
                round_id=round_id,
                judge_lease_id=judge_lease_id,
                prompt=PromptRef(
                    prompt_ref=prompt_ref,
                    prompt_hash=prompt_hash(prompt.phrase),
                    category=prompt.category,
                ),
            ),
            referee_term=referee_term,
        )
        prompt_event = ArenaEventDraft(
            arena_id=self.arena_id,
            event_id=f"evt:charades:{state.game_id}:{round_id}:prompt",
            kind=CharadesEventKind.ACTOR_PROMPT.value,
            visibility=ArenaEventVisibility.PRIVATE,
            recipients=[actor_lease_id, self.referee_lease.lease_id],
            sender=self._sender(),
            body={
                "application_id": APPLICATION_ID,
                "payload_schema": ACTOR_PROMPT_SCHEMA,
                "prompt_ref": prompt_ref,
            },
            private_payload={
                "payload_schema": ACTOR_PROMPT_SCHEMA,
                "round_id": round_id,
                "secret_phrase": prompt.phrase,
                "category": prompt.category,
                "difficulty": prompt.difficulty,
                "constraints": ["Do not say or spell the answer."],
            },
            idempotency_key=f"charades:{state.game_id}:{round_id}:prompt",
            correlation_id=round_id,
        )
        return await self._commit_transition(result, extra_events=[prompt_event])

    async def pause(self, *, referee_term: int) -> RefereeCommit:
        """Pause active gameplay."""

        return await self._set_status(GameStatus.PAUSED, referee_term=referee_term)

    async def resume(self, *, referee_term: int) -> RefereeCommit:
        """Resume paused gameplay."""

        return await self._set_status(GameStatus.ACTIVE, referee_term=referee_term)

    async def abort(self, *, referee_term: int) -> RefereeCommit:
        """Abort the game."""

        return await self._set_status(GameStatus.ABORTED, referee_term=referee_term)

    async def complete_game(self, *, referee_term: int) -> RefereeCommit:
        """Mark the game complete and publish a public-safe final summary."""

        row, state = await self._load_state()
        self._require_referee_term(state, referee_term)
        now = self.clock.now()
        completed = state.model_copy(
            update={
                "status": GameStatus.COMPLETE,
                "updated_at": now,
            }
        )
        summary = final_summary_json(completed)
        completed = completed.model_copy(update={"completed_summary_json": summary})
        return await self._commit_state_and_public_event(
            row,
            completed,
            CharadesEventKind.GAME_COMPLETED,
            {
                "application_id": APPLICATION_ID,
                "status": completed.status.value,
                "summary": summary,
                "referee_term": completed.referee_term,
            },
            idempotency_key=f"charades:{state.game_id}:complete:{row.state_version + 1}",
        )

    async def claim_referee_term(self) -> RefereeCommit:
        """Increment the persisted referee term for standby recovery."""

        row, state = await self._load_state()
        self._require_active_referee_lease(self.referee_lease)
        now = self.clock.now()
        next_state = state.model_copy(
            update={
                "referee_term": state.referee_term + 1,
                "updated_at": now,
            }
        )
        return await self._commit_state_and_public_event(
            row,
            next_state,
            CharadesEventKind.REFEREE_NOTICE,
            {
                "application_id": APPLICATION_ID,
                "notice": "referee_term_claimed",
                "referee_term": next_state.referee_term,
            },
            idempotency_key=f"charades:{state.game_id}:referee-term:{next_state.referee_term}",
        )

    async def process_pending_inbox(self, *, limit: int = 20, referee_term: int) -> list[Any]:
        """Claim, read, adjudicate, and complete visible private commands."""

        row, state = await self._load_state()
        self._require_referee_term(state, referee_term)
        completions: list[Any] = []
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
            try:
                body = await self.manager.read_private_command_payload(
                    self.arena_id,
                    item.inbox_item_id,
                    caller=self.caller,
                    claim_token=claim.claim_token,
                )
                completion = await self._complete_private_attempt(
                    item.inbox_item_id,
                    claim.claim_token,
                    body=body,
                    referee_term=referee_term,
                )
                completions.append(completion)
            except Exception as exc:
                await self.manager.fail_inbox_item(
                    self.arena_id,
                    item.inbox_item_id,
                    claimant=self.caller,
                    claim_token=claim.claim_token,
                    error_code="charades_referee_error",
                    sanitized_error=f"charades referee could not process inbox item: {type(exc).__name__}",
                    retryable=True,
                )
                if not isinstance(exc, (ArenaConflictError, ArenaPolicyError, CharadesTransitionError)):
                    raise
        return completions

    async def actor_prompt_envelopes(self, *, actor: ParticipantLease) -> list[dict[str, Any]]:
        """Return authorized private prompt delivery envelopes for one actor."""

        events = await self.store.list_event_records(self.arena_id)
        deliveries = await self.store.list_deliveries(self.arena_id, lease_id=actor.lease_id)
        delivered_event_ids = {delivery.event_id for delivery in deliveries}
        envelopes: list[dict[str, Any]] = []
        for event in events:
            if (
                event.kind == CharadesEventKind.ACTOR_PROMPT.value
                and event.event_id in delivered_event_ids
                and actor.lease_id in event.recipients
                and event.private_payload_ref is not None
            ):
                body = event.body if isinstance(event.body, dict) else {}
                envelopes.append(
                    {
                        "prompt_ref": event.private_payload_ref,
                        "recipient_lease_id": actor.lease_id,
                        "round_id": event.correlation_id,
                        "delivery_id": f"{event.event_id}:{actor.lease_id}",
                        "payload_schema": body.get("payload_schema", ACTOR_PROMPT_SCHEMA),
                    }
                )
        return envelopes

    async def inspect_state(self) -> dict[str, Any]:
        """Return a public-safe Charades state rendering."""

        row, state = await self._load_state()
        del row
        return render_public_state(state, now=self.clock.now())

    async def _complete_private_attempt(
        self,
        inbox_item_id: str,
        claim_token: str,
        *,
        body: object,
        referee_term: int,
    ) -> Any:
        row, state = await self._load_state()
        self._require_referee_term(state, referee_term)
        if not isinstance(body, dict):
            raise CharadesTransitionError("malformed_private_command", "private body must be an object")
        round_ = state.current_round()
        if round_ is None:
            raise CharadesTransitionError("no_current_round", "no current round")
        item = next(
            (
                candidate
                for candidate in await self.store.list_inbox_items(self.arena_id)
                if candidate.inbox_item_id == inbox_item_id
            ),
            None,
        )
        if item is None:
            raise CharadesTransitionError("unknown_inbox_item", "inbox item does not exist")
        private_command = await self.store.get_private_command(
            self.arena_id,
            item.private_command_id,
        )
        if private_command is None:
            raise CharadesTransitionError("unknown_private_command", "private command does not exist")
        attempt = PrivateAttemptRef(
            private_command_id=private_command.private_command_id,
            inbox_item_id=inbox_item_id,
            body_digest_hmac=private_command.body_digest_hmac,
        )
        if private_command.kind == CharadesCommandKind.GUESS_SUBMIT.value:
            command = await self._guess_command_from_body(
                state,
                row.state_version,
                private_command.sender_lease_id,
                attempt,
                body,
            )
        elif private_command.kind == CharadesCommandKind.ACTOR_ACTION.value:
            command = await self._actor_command_from_body(
                state,
                row.state_version,
                private_command.sender_lease_id,
                attempt,
                body,
            )
        else:
            raise CharadesTransitionError("unsupported_private_command", "unsupported private command kind")
        result = self._transition(state, row.state_version, command, referee_term=referee_term)
        event = ArenaEventDraft(
            arena_id=self.arena_id,
            event_id=f"evt:{command.command_id}",
            kind=result.event_kind.value,
            visibility=ArenaEventVisibility.PUBLIC,
            sender=self._sender(),
            body={**result.event_body, "referee_term": referee_term},
            idempotency_key=command.command_id,
            correlation_id=command.command_id,
        )
        completion = await self.manager.complete_inbox_item(
            self.arena_id,
            inbox_item_id,
            claimant=self.caller,
            claim_token=claim_token,
            application_state_cas=result.arena_state_cas,
            outcome_events=[event],
            result_json={
                "event_kind": result.event_kind.value,
                "outcome": result.event_body.get("outcome"),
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
        return completion

    async def _guess_command_from_body(
        self,
        state: CharadesGameState,
        state_version: int,
        lease_id: str,
        attempt: PrivateAttemptRef,
        body: dict[str, Any],
    ) -> GuessCommand:
        round_ = state.current_round()
        assert round_ is not None
        guess = str(body.get("guess", ""))
        prompt = await self._read_prompt_payload(round_.prompt_ref)
        secret = str(prompt["secret_phrase"])
        if normalize_prompt_text(guess) == normalize_prompt_text(secret):
            decision = GuessDecision.ACCEPT
            judge_decision = JudgeDecision(
                decision_id=f"judge:{attempt.private_command_id}",
                decision="accept_guess",
                confidence=1.0,
                reason_code="exact_match",
                matched_phrase=True,
            )
            reason_code = "exact_match"
        else:
            verdict = await judged_with_timeout(
                self.judge.judge_guess(
                    secret_phrase=secret,
                    guess=guess,
                    round_id=round_.round_id,
                    lease_id=lease_id,
                ),
                timeout_seconds=self.judge_timeout_seconds,
            )
            decision = (
                GuessDecision.ACCEPT
                if verdict.decision == "accept_guess" and verdict.matched_phrase
                else GuessDecision.JUDGE_UNAVAILABLE
                if verdict.decision == "judge_unavailable"
                else GuessDecision.REJECT
            )
            judge_decision = _judge_decision(attempt.private_command_id, verdict)
            reason_code = verdict.reason_code
        return GuessCommand(
            command_id=f"charades:{state.game_id}:{attempt.private_command_id}",
            lease_id=lease_id,
            expected_state_version=state_version,
            received_at=self.clock.now(),
            deadline_at=round_.ends_at,
            round_id=round_.round_id,
            guess_id=str(body.get("guess_id") or f"guess:{attempt.private_command_id}"),
            attempt=attempt,
            decision=decision,
            judge_decision=judge_decision,
            reason_code=reason_code,
        )

    async def _actor_command_from_body(
        self,
        state: CharadesGameState,
        state_version: int,
        lease_id: str,
        attempt: PrivateAttemptRef,
        body: dict[str, Any],
    ) -> ActorActionCommand:
        round_ = state.current_round()
        assert round_ is not None
        action = str(body.get("action", ""))
        prompt = await self._read_prompt_payload(round_.prompt_ref)
        verdict = await judged_with_timeout(
            self.judge.judge_actor_action(
                secret_phrase=str(prompt["secret_phrase"]),
                action=action,
                round_id=round_.round_id,
                lease_id=lease_id,
            ),
            timeout_seconds=self.judge_timeout_seconds,
        )
        decision = ActorActionDecision.ACCEPT
        if verdict.decision == "rule_warning":
            decision = ActorActionDecision.RULE_WARNING
        elif verdict.decision == "disqualify":
            decision = ActorActionDecision.DISQUALIFY
        return ActorActionCommand(
            command_id=f"charades:{state.game_id}:{attempt.private_command_id}",
            lease_id=lease_id,
            expected_state_version=state_version,
            received_at=self.clock.now(),
            deadline_at=round_.ends_at,
            round_id=round_.round_id,
            attempt=attempt,
            decision=decision,
            reason_code=verdict.reason_code,
        )

    async def _read_prompt_payload(self, prompt_ref: str) -> dict[str, Any]:
        payload = await self.manager.read_private_payload(
            prompt_ref,
            self.caller.model_copy(update={"break_glass": True}),
            reason="charades referee adjudication",
        )
        if not isinstance(payload, dict) or "secret_phrase" not in payload:
            raise CharadesTransitionError("malformed_prompt_payload", "prompt payload is malformed")
        return payload

    def _transition(
        self,
        state: CharadesGameState,
        state_version: int,
        command: Any,
        *,
        referee_term: int,
    ) -> TransitionResult:
        self._require_referee_term(state, referee_term)
        return apply_transition(
            state,
            command,
            TransitionContext(
                current_state_version=state_version,
                latest_sequence=state.event_cursor,
                now=self.clock.now(),
            ),
        )

    async def _commit_transition(
        self,
        result: TransitionResult,
        *,
        extra_events: list[ArenaEventDraft] | None = None,
    ) -> RefereeCommit:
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
                body={
                    **_public_event_body(result.event_kind, result.event_body),
                    "referee_term": result.state.referee_term,
                    "render": render_public_state(result.state, now=now),
                },
                idempotency_key=f"charades:{result.event_kind.value}:{uuid.uuid4().hex}",
                now=now,
            )
            await enqueue_event_deliveries(tx, public, active_leases=active_leases, now=now)
            events.append(public)
        return RefereeCommit(
            state=result.state,
            state_version=result.arena_state.state_version,
            events=events,
        )

    async def _commit_state_and_public_event(
        self,
        previous_row,
        next_state: CharadesGameState,
        kind: CharadesEventKind,
        body: dict[str, Any],
        *,
        idempotency_key: str,
    ) -> RefereeCommit:
        now = self.clock.now()
        row = to_arena_application_state(
            next_state,
            state_version=previous_row.state_version + 1,
            updated_at=now,
        )
        async with self.store.write_transaction(self.arena_id) as tx:
            await tx.put_application_state(row, expected_version=previous_row.state_version)
            event = await self._append_public_event(
                tx,
                kind=kind,
                body={**body, "render": render_public_state(next_state, now=now)},
                idempotency_key=idempotency_key,
                now=now,
            )
            await enqueue_event_deliveries(
                tx,
                event,
                active_leases=await tx.list_active_participant_leases(self.arena_id),
                now=now,
            )
        return RefereeCommit(state=next_state, state_version=row.state_version, events=[event])

    async def _set_status(self, status: GameStatus, *, referee_term: int) -> RefereeCommit:
        row, state = await self._load_state()
        self._require_referee_term(state, referee_term)
        now = self.clock.now()
        next_state = state.model_copy(update={"status": status, "updated_at": now})
        kind = CharadesEventKind.LOBBY_UPDATED
        if status is GameStatus.ABORTED:
            kind = CharadesEventKind.REFEREE_NOTICE
        return await self._commit_state_and_public_event(
            row,
            next_state,
            kind,
            {
                "application_id": APPLICATION_ID,
                "status": status.value,
                "referee_term": state.referee_term,
            },
            idempotency_key=f"charades:{state.game_id}:status:{status.value}:{row.state_version + 1}",
        )

    async def _load_state(self):
        stored_lease = await self.store.get_participant_lease(
            self.arena_id,
            self.referee_lease.lease_id,
        )
        if stored_lease is not None:
            self.referee_lease = stored_lease
        row = await self.store.get_application_state(self.arena_id, APPLICATION_ID)
        if row is None:
            raise ArenaConflictError("charades state is not initialized")
        return row, from_arena_application_state(row)

    def _require_referee_term(self, state: CharadesGameState, referee_term: int) -> None:
        self._require_active_referee_lease(self.referee_lease)
        if referee_term != state.referee_term:
            raise ArenaConflictError(
                f"stale referee term: expected {state.referee_term}, found {referee_term}"
            )

    def _require_active_referee_lease(self, lease: ParticipantLease) -> None:
        now = self.clock.now()
        if lease.status is not ParticipantLeaseStatus.ACTIVE:
            raise ArenaPolicyError("referee lease is not active")
        if ArenaRole.REFEREE.value not in lease.roles:
            raise ArenaPolicyError("lease does not have referee role")
        if lease.expires_at is not None and lease.expires_at <= now:
            raise ArenaPolicyError("referee lease is expired")

    def _sender(self) -> dict[str, Any]:
        return {
            "lease_id": self.referee_lease.lease_id,
            "principal": self.referee_lease.principal.model_dump(mode="json"),
            "application_id": APPLICATION_ID,
            "application_version": APPLICATION_VERSION,
        }

    async def _append_public_event(
        self,
        tx,
        *,
        kind: CharadesEventKind,
        body: dict[str, Any],
        idempotency_key: str,
        now: datetime,
    ) -> ArenaEvent:
        return await tx.append_event(
            ArenaEvent(
                arena_id=self.arena_id,
                event_id=f"evt:charades:{uuid.uuid4().hex}",
                sequence=await tx.next_event_sequence(self.arena_id),
                kind=kind.value,
                visibility=ArenaEventVisibility.PUBLIC,
                sender=self._sender(),
                body=body,
                idempotency_key=idempotency_key,
                created_at=now,
            )
        )

    async def _append_draft(self, tx, draft: ArenaEventDraft, *, now: datetime) -> ArenaEvent:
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

    @staticmethod
    def _next_team_for_runtime(state: CharadesGameState) -> Team:
        if not state.rounds:
            return sorted(state.teams, key=lambda item: item.team_id)[0]
        last_team_id = state.rounds[-1].team_id
        ordered = sorted(state.teams, key=lambda item: item.team_id)
        index = [team.team_id for team in ordered].index(last_team_id)
        return ordered[(index + 1) % len(ordered)]


def _judge_decision(private_command_id: str, verdict: JudgeVerdict) -> JudgeDecision:
    return JudgeDecision(
        decision_id=f"judge:{private_command_id}",
        decision=verdict.decision,
        confidence=verdict.confidence,
        reason_code=verdict.reason_code,
        matched_phrase=verdict.matched_phrase,
        rule_violations=list(verdict.rule_violations),
    )


def _draft_private_payload_ref(draft: ArenaEventDraft) -> str | None:
    if draft.kind != CharadesEventKind.ACTOR_PROMPT.value:
        return None
    if isinstance(draft.body, dict) and isinstance(draft.body.get("prompt_ref"), str):
        return draft.body["prompt_ref"]
    return f"arena-private-payload:charades:{draft.correlation_id}"


def _public_event_body(kind: CharadesEventKind, body: dict[str, Any]) -> dict[str, Any]:
    public = dict(body)
    if kind is CharadesEventKind.TURN_STARTED:
        public.pop("prompt_ref", None)
    return public


def render_public_state(state: CharadesGameState, *, now: datetime) -> dict[str, Any]:
    """Render public-safe score/turn/timer facts."""

    current = state.current_round()
    remaining_seconds = None
    if current is not None and current.ends_at is not None:
        remaining_seconds = max(0, int((current.ends_at - now).total_seconds()))
    return {
        "application_id": APPLICATION_ID,
        "game_id": state.game_id,
        "status": state.status.value,
        "scores": dict(sorted(state.scores.items())),
        "current_round": None
        if current is None
        else {
            "round_id": current.round_id,
            "team_id": current.team_id,
            "actor_lease_id": current.actor_lease_id,
            "judge_lease_id": current.judge_lease_id,
            "status": current.status.value,
            "started_at": None
            if current.started_at is None
            else current.started_at.isoformat(),
            "ends_at": None if current.ends_at is None else current.ends_at.isoformat(),
            "remaining_seconds": remaining_seconds,
        },
        "referee_term": state.referee_term,
    }
