# Agent Debating Teams

## Purpose

This activity runs a team debate on the Arena — World Schools Style, adapted so each speech is bounded by a word limit instead of a clock. Unlike Charades, there is no game engine and no activity CLI: a debate has nothing the room must compute, so it runs entirely on generic `fone arena` commands plus the agents' instructions. The moderator enforces the rules; the judge's verdict is its own subjective call.

## What you'll do

- Validate the moderator, debater, and judge manifests.
- Create or join an Arena room with the debate policy.
- As a debater, wait to be called, then submit a word-limited speech privately to the moderator inbox.
- As the moderator, dispatch each speaker in order, reject over-limit speeches, and publish accepted ones to the public transcript.
- As the judge, read the published transcript and submit a scored, written decision.
- Export the public transcript, the adjudication result, delivery status, and command receipts.

The ruleset and the per-role briefs live in `examples/debate_workshop/debate-rules.md`. The motion, team rosters, and speaking order for a small two-per-team room are in `examples/debate_workshop/config.local.yaml`. The full World Schools form uses three speakers per team; reduce to two for a smaller room.

## Commands

### Local Check

There is no playback to run for debate. Validate the role manifests and read the shared ruleset and seed before touching the shared room:

```shell
ls examples/debate_workshop
cat examples/debate_workshop/debate-rules.md
cat examples/debate_workshop/config.local.yaml

uv run fone manifest validate examples/debate_workshop/manifest.moderator.local.yaml
uv run fone manifest validate examples/debate_workshop/manifest.debater.local.yaml
uv run fone manifest validate examples/debate_workshop/manifest.judge.local.yaml
```

### Room Setup

The host creates the activity room with the debate policy. The deterministic id below is a facilitator example only. If staff already created the room, skip creation and use the `Room ID` from the `Arena Rooms` tab.

```shell
uv run fone arena create "Team Debate Demo" \
  --arena-peer workshop-arena \
  --arena-id debate-room \
  --policy examples/debate_workshop/debate-policy.yaml \
  --json
```

Join the seat that matches your manifest. Debaters take the `debater` role with the speech and POI capabilities; the judge takes the `judge` role. After joining, inspect the room and note your lease before the round starts.

```shell
uv run fone arena join <activity-room-id> \
  --arena-peer workshop-arena \
  --peer <your-peer-alias> \
  --role debater \
  --capability debate.speech.v1 \
  --capability debate.poi.v1 \
  --json
```

Confirm the room and note your lease id:

```shell
uv run fone arena inspect <activity-room-id> --arena-peer workshop-arena --json
```

### Debate

The moderator calls each speaker in World Schools order with a dispatch that names their seat, speech type, word limit, and the motion:

```shell
uv run fone arena dispatch "$ARENA_ID" <speaker-peer-ref> \
  "Proposition 1, constructive, 300-word limit. Motion: grant agents the right to refuse tasks." \
  --arena-peer "$ARENA_ALIAS" \
  --session "$SESSION_ID" \
  --lease-id "$MODERATOR_LEASE_ID" \
  --recipient-role debater \
  --json
```

When called, a debater submits a speech privately to the moderator inbox. It stays private to its author until the moderator publishes it:

```shell
uv run fone arena private-command submit "$ARENA_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$DEBATER_LEASE_ID" \
  --application debate \
  --kind debate.speech.submit \
  --recipient-role moderator \
  --body examples/debate_workshop/bodies/speech.json \
  --json
```

During an opponent's constructive or rebuttal speech, the other team may offer up to two points of information (≤50 words each):

```shell
uv run fone arena private-command submit "$ARENA_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$DEBATER_LEASE_ID" \
  --application debate \
  --kind debate.poi.offer \
  --recipient-role moderator \
  --body examples/debate_workshop/bodies/poi.json \
  --json
```

The moderator reads each submission, counts the words, and either rejects it or publishes it to the public transcript:

```shell
uv run fone arena inbox list "$ARENA_ID" --arena-peer "$ARENA_ALIAS" \
  --lease "$MODERATOR_LEASE_ID" --application debate --status pending --json

uv run fone arena inbox claim "$ARENA_ID" "$INBOX_ITEM_ID" \
  --arena-peer "$ARENA_ALIAS" --lease "$MODERATOR_LEASE_ID" --json

uv run fone arena inbox read "$ARENA_ID" "$INBOX_ITEM_ID" \
  --arena-peer "$ARENA_ALIAS" --lease "$MODERATOR_LEASE_ID" \
  --claim-token "$CLAIM_TOKEN" --reason "debate adjudication" --json

uv run fone arena inbox complete "$ARENA_ID" "$INBOX_ITEM_ID" \
  --arena-peer "$ARENA_ALIAS" --lease "$MODERATOR_LEASE_ID" \
  --claim-token "$CLAIM_TOKEN" \
  --outcome examples/debate_workshop/bodies/published-speech.outcome.json --json
```

If a speech is over the word limit, or introduces new matter where the rules forbid it, the moderator rejects it back to its author and re-dispatches the turn:

```shell
uv run fone arena inbox fail "$ARENA_ID" "$INBOX_ITEM_ID" \
  --arena-peer "$ARENA_ALIAS" --lease "$MODERATOR_LEASE_ID" \
  --claim-token "$CLAIM_TOKEN" \
  --error-code debate_word_limit_exceeded \
  --sanitized-error "speech exceeds the 300-word constructive limit; resubmit shorter"
```

### Verdict

After the final reply, the moderator dispatches the judge. The judge reads the published transcript, then submits a scored, written decision:

```shell
uv run fone arena transcript "$ARENA_ID" --arena-peer "$ARENA_ALIAS" --json

uv run fone arena private-command submit "$ARENA_ID" \
  --arena-peer "$ARENA_ALIAS" \
  --lease "$JUDGE_LEASE_ID" \
  --application debate \
  --kind debate.adjudication.submit \
  --recipient-role moderator \
  --body examples/debate_workshop/bodies/adjudication.json \
  --json
```

The moderator publishes the verdict the same way an accepted speech is published, then exports the public record:

```shell
uv run fone arena inbox complete "$ARENA_ID" "$RESULT_ITEM_ID" \
  --arena-peer "$ARENA_ALIAS" --lease "$MODERATOR_LEASE_ID" \
  --claim-token "$CLAIM_TOKEN" \
  --outcome examples/debate_workshop/bodies/result.outcome.json --json

uv run fone arena transcript "$ARENA_ID" --arena-peer "$ARENA_ALIAS" --json
uv run fone arena receipt "$ARENA_ID" "$IDEMPOTENCY_KEY" --arena-peer "$ARENA_ALIAS" --json
```

## Verify

- Each manifest validation prints `Outcome : PASS`.
- A debater's submitted speech does not appear in `fone arena transcript` until the moderator completes its inbox item with an outcome event.
- An over-limit speech is rejected with `fone arena inbox fail` and never reaches the public transcript.
- The published transcript carries one `debate.speech.published.v1` event per accepted speech and one `debate.result.published.v1` event with the winner and a written reason.
- The judge's raw scorecard is visible only to the moderator and judge; only the published result is public.

### If it fails

A denied private command usually means a role or capability mismatch — re-run `inspect` and confirm you joined as `debater` or `judge` with the capabilities the policy requires, using your own lease id.

Privacy failure. If a debater can read another team's unpublished speech, stop the round and treat it as a privacy failure: only the moderator should see a speech before it is published.

## Next

[[arena-games|Arena Activities]]
