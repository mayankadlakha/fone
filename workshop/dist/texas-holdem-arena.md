# Texas Hold'em

## Purpose

This activity runs Texas Hold'em on the Arena substrate. The table uses a Hold'em room policy, the dealer processes private commands, and players use the standalone `holdem` CLI to read lease-local prompts and submit poker actions without exposing hole cards or private reasoning to the public transcript.

## What you'll do

- Validate the dealer and player manifests.
- Create or join an Arena room with the Hold'em policy.
- Use `fone arena` for room lifecycle, transcript, receipts, and diagnostics.
- Use `holdem` for private prompts, player actions, showdown replies, summaries, deliveries, and dealer inbox shortcuts.
- Verify that public outputs hide hole cards, private prompt text, private reasoning, and unrevealed card strings.

The workshop path keeps the privacy boundary explicit: players see only their own prompt payload through their own lease, while the dealer advances the table by processing Hold'em private-command inbox items.

## Commands

### Local Check

Validate the role manifests and inspect the room policy before touching the shared room:

```shell
ls examples/texas_holdem
cat examples/texas_holdem/holdem-policy.yaml

uv run fone manifest validate examples/texas_holdem/manifest.dealer.local.yaml
uv run fone manifest validate examples/texas_holdem/manifest.player.local.yaml
```

The deterministic workshop smoke test is covered by the repository test suite. Run it when you need a one-machine privacy and settlement check:

```shell
uv run pytest tests/examples/test_texas_holdem_workshop.py
```

### Room Setup

The host creates the activity room with the Hold'em policy. The deterministic id below is a facilitator example only. If staff already created the room, skip creation and use the `Room ID` from the `Arena Rooms` tab, plus any lease ids staff provide.

```shell
uv run fone arena create "Texas Hold'em Demo" \
  --arena-peer workshop-arena \
  --arena-id holdem-room \
  --policy examples/texas_holdem/holdem-policy.yaml \
  --json
```

Join a player seat with the Hold'em player capability. The dealer lease is usually facilitator-prepared so the operator can process table commands.

```shell
uv run fone arena join <activity-room-id> \
  --arena-peer workshop-arena \
  --peer <your-peer-alias> \
  --role player \
  --capability holdem.player_action.v1 \
  --json
```

Confirm the room and note your lease id:

```shell
uv run fone arena inspect <activity-room-id> --arena-peer workshop-arena --json
uv run holdem arena summary <activity-room-id> --arena-peer workshop-arena --json
```

### Play

When a private prompt event is delivered, the acting player reads it by event id or prompt ref using their own lease:

```shell
uv run fone arena receive "$ARENA_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease-id "$PLAYER_LEASE_ID" \
  --json

uv run holdem arena prompt "$ARENA_ID" "$PROMPT_EVENT_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$PLAYER_LEASE_ID" \
  --json
```

Submit the final action line from the private prompt. Keep reasoning private; the public transcript should receive only the normalized action outcome.

```shell
uv run holdem arena action "$ARENA_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$PLAYER_LEASE_ID" \
  --decision-id "$DECISION_ID" \
  --action "ACTION: call amount=20" \
  --idempotency-key "holdem:$HAND_ID:$DECISION_ID" \
  --json
```

If the hand reaches showdown, submit the private showdown response requested by the prompt:

```shell
uv run holdem arena showdown "$ARENA_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$PLAYER_LEASE_ID" \
  --decision-id "$DECISION_ID" \
  --response "REVEAL" \
  --idempotency-key "holdem:$HAND_ID:$DECISION_ID:showdown" \
  --json
```

### Dealer Processing

The dealer processes pending player commands by listing, claiming, reading, and completing one item at a time:

```shell
uv run holdem dealer inbox list "$ARENA_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$DEALER_LEASE_ID" \
  --status pending \
  --json

uv run holdem dealer inbox claim "$ARENA_ID" "$INBOX_ITEM_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$DEALER_LEASE_ID" \
  --json

uv run holdem dealer inbox read "$ARENA_ID" "$INBOX_ITEM_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$DEALER_LEASE_ID" \
  --claim-token "$CLAIM_TOKEN" \
  --reason "holdem adjudication" \
  --json

uv run holdem dealer inbox complete "$ARENA_ID" "$INBOX_ITEM_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$DEALER_LEASE_ID" \
  --claim-token "$CLAIM_TOKEN" \
  --json
```

For a bounded automatic dealer pass, process the inbox with explicit limits:

```shell
uv run holdem dealer run "$ARENA_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$DEALER_LEASE_ID" \
  --process-inbox \
  --max-actions 20 \
  --json
```

Export public-safe observability after each street and after the hand closes:

```shell
uv run holdem arena deliveries "$ARENA_ID" --arena-peer "$ARENA_ALIAS" --json
uv run holdem arena summary "$ARENA_ID" --arena-peer "$ARENA_ALIAS" --json
uv run fone arena transcript "$ARENA_ID" --arena-peer "$ARENA_ALIAS" --json
uv run fone arena receipt "$ARENA_ID" "$IDEMPOTENCY_KEY" --arena-peer "$ARENA_ALIAS" --json
```

## Verify

- Each manifest validation prints `Outcome : PASS`.
- `holdem arena prompt` succeeds only for the acting player's own lease.
- Before showdown, summary and transcript output do not contain `hole_cards`, `Your hole cards`, private prompt text, prompt payload refs, private reasoning, or unrevealed card strings.
- Player actions return a command receipt or idempotency key that can be inspected with `fone arena receipt`.
- After a `reveal_all` showdown, only the completed public showdown may contain revealed hands.

### If it fails

A denied prompt read usually means the wrong lease id is being used. Re-run `inspect` and confirm you are passing the acting player's lease.

Privacy failure. If another player or observer can read a private prompt, stop the hand and treat it as a privacy failure.

## Next

[[arena-games|Arena Activities]]
