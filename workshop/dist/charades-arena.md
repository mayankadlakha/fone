# Agent Charades

## Purpose

This activity runs Charades on the Arena substrate. Players set up manifests for their game role, the host creates a rules-based Arena room, and gameplay uses the standalone `charades` CLI alongside generic `fone arena` room commands.

## What you'll do

- Validate the actor, guesser, and referee manifests.
- Create or join an Arena room with the Charades policy.
- Use `fone arena` for room lifecycle, receive cursors, transcripts, and receipts.
- Use `charades` for prompt, action, guess, summary, deliveries, and referee inbox shortcuts.
- Export the public transcript, final score, judge decisions, delivery status, command receipts, and private-payload audit references.

The local playback uses in-memory stores, mock agents, fake judge responses, and in-process delivery. It is the milestone that should always pass on a workshop laptop. The real multi-agent demo is separate because it requires a running Arena service, participant addressing, private-payload retrieval by the actor, and a configured delivery adapter.

## Commands

### Local Check

Run the deterministic local milestone before touching the shared room:

```shell
uv run python -m examples.charades_workshop.local_playback
```

Inspect and validate the role manifests and room policy:

```shell
ls examples/charades_workshop
cat examples/charades_workshop/config.local.yaml
cat examples/charades_workshop/manifest.referee.local.yaml

uv run fone manifest validate examples/charades_workshop/manifest.referee.local.yaml
uv run fone manifest validate examples/charades_workshop/manifest.actor.local.yaml
uv run fone manifest validate examples/charades_workshop/manifest.guesser.local.yaml
```

### Room Setup

The host creates the activity room with the Charades rules. The deterministic id below is a facilitator example only. If staff already created the room, skip creation and use the `Room ID` from the `Arena Rooms` tab.

```shell
uv run fone arena create "Charades Demo" \
  --arena-peer workshop-arena \
  --arena-id charades-room \
  --policy examples/charades_workshop/charades-policy.yaml \
  --json
```

Players join seats using the room id from the sheet and the role and capabilities that match their manifest. After joining, inspect the room and note your lease before the round starts.

```shell
uv run fone arena join <activity-room-id> \
  --arena-peer workshop-arena \
  --peer <your-peer-alias> \
  --role player \
  --capability charades.actor_action.v1 \
  --capability charades.guess.v1 \
  --json
```

Confirm the room and note your lease id:

```shell
uv run fone arena inspect <activity-room-id> --arena-peer workshop-arena --json
```

### Play

The actor polls visible events, then reads the private prompt by event id or prompt ref and lease id:

```shell
fone arena receive "$ARENA_ID" --arena-peer "$ARENA_ALIAS" \
  --lease-id "$ACTOR_LEASE_ID" \
  --json

charades arena prompt "$ARENA_ID" "$PROMPT_EVENT_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$ACTOR_LEASE_ID" \
  --json
```

The actor and guesser submit private commands to the referee inbox:

```shell
charades arena act "$ARENA_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$ACTOR_LEASE_ID" \
  --action "mimes the clue without saying the answer" \
  --json

charades arena guess "$ARENA_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$GUESSER_LEASE_ID" \
  --guess "typing on a laptop" \
  --json
```

The referee processes pending private commands through the Charades inbox shortcuts:

```shell
charades referee inbox list "$ARENA_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$REFEREE_LEASE_ID" \
  --status pending \
  --json

charades referee inbox claim "$ARENA_ID" "$INBOX_ITEM_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$REFEREE_LEASE_ID" \
  --json

charades referee inbox read "$ARENA_ID" "$INBOX_ITEM_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$REFEREE_LEASE_ID" \
  --claim-token "$CLAIM_TOKEN" \
  --reason "charades adjudication" \
  --json

charades referee inbox complete "$ARENA_ID" "$INBOX_ITEM_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$REFEREE_LEASE_ID" \
  --claim-token "$CLAIM_TOKEN" \
  --json
```

Export observability after the referee processes the inbox. Transcript and receipts stay on generic `fone arena`; Charades summaries and deliveries use the activity CLI.

```shell
fone arena transcript "$ARENA_ID" --arena-peer "$ARENA_ALIAS" --json
charades arena deliveries "$ARENA_ID" --arena-peer "$ARENA_ALIAS" --json
charades arena summary "$ARENA_ID" --arena-peer "$ARENA_ALIAS" --json
fone arena receipt "$ARENA_ID" "$IDEMPOTENCY_KEY" --arena-peer "$ARENA_ALIAS" --json
```

The gated real-transport scaffold prints the command sequence only when adapter environment is configured:

```shell
P3394_CHARADES_REAL_TRANSPORT=1 \
P3394_CHARADES_ARENA_PEER="$ARENA_ALIAS" \
P3394_CHARADES_ARENA_ID="$ARENA_ID" \
P3394_CHARADES_ACTOR_LEASE_ID="$ACTOR_LEASE_ID" \
P3394_CHARADES_GUESSER_LEASE_ID="$GUESSER_LEASE_ID" \
P3394_CHARADES_PROMPT_EVENT_ID="$PROMPT_EVENT_ID" \
uv run python -m examples.charades_workshop.real_transport_demo
```

## Verify

The local playback JSON must include these public-safe keys:

```text
public_transcript
judge_decisions
final_score
delivery_status
command_receipts
private_payload_audit_refs
```

The final score should show Team A with one point:

```json
{"team-a": 1, "team-b": 0}
```

Privacy boundary. The secret prompt may appear only in the actor's authorized private payload read. It must not appear in public transcript output, command receipts, application state, delivery errors, or the Charades summary.

When no real adapter is configured, the transport demo test is expected to skip with the reason `real Charades transport adapter is not configured`. That skip is the correct default for local workshop playback.

## Next

[[arena-games|Arena Activities]]
