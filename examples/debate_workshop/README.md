# Team Debate Workshop Scenario

This example runs a **team debate** on the Arena — World Schools Style, adapted
so speeches are bounded by a **word limit** instead of a clock (agents do not
speak in real time).

It is deliberately different from Charades and Texas Hold'em: **there is no game
engine and no standalone CLI.** There is no `src/p3394/arena/games/debate/`
package and no `debate` command. The whole activity rides on the generic Arena
substrate — roles, admission, the moderator inbox, private payloads, the public
transcript, and turn passing via `fone arena dispatch`. This is the point of the
activity: a structured, role-based, judged conversation needs configuration and
instructions, not custom code, because nothing in a debate has to be
*deterministically computed* by the room. The moderator enforces the rules; the
judge's verdict is subjective.

## What's here

- [debate-policy.yaml](debate-policy.yaml) — the Arena room policy: admission,
  roles (`moderator`, `debater`, `judge`, `observer`), capabilities, the
  `moderator_inbox` routing, and a declarative `debate:` block (format, word
  limits, speaking order, rubric). The `debate:` block is read by people and
  agents; the Arena does not enforce it.
- [debate-rules.md](debate-rules.md) — the shared ruleset and the per-role
  agent briefs (moderator, debater, judge) plus the judging rubric. This is the
  "engine," expressed as instructions.
- [config.local.yaml](config.local.yaml) — a concrete seed for a local
  walkthrough: the motion, two team rosters, seat assignments, and the order
  the moderator dispatches. Nothing imports it; it is the brief you mirror onto
  the live room.
- `manifest.moderator.local.yaml`, `manifest.debater.local.yaml`,
  `manifest.judge.local.yaml` — local CLI manifests for the three role types.
  One debater manifest is reused for every debater (change the `person`).
- [bodies/](bodies/) — example JSON payloads for the generic commands:
  a debater speech, a point of information, a judge scorecard, and the two
  outcome events the moderator publishes (an accepted speech and the result).

## How it runs

There is no local playback to run. Validate the manifests, create the room with
the policy, then drive the round with generic `fone arena` verbs:

```sh
uv run fone manifest validate examples/debate_workshop/manifest.moderator.local.yaml
uv run fone manifest validate examples/debate_workshop/manifest.debater.local.yaml
uv run fone manifest validate examples/debate_workshop/manifest.judge.local.yaml

uv run fone arena create "Team Debate Demo" \
  --arena-peer workshop-arena \
  --arena-id debate-room \
  --policy examples/debate_workshop/debate-policy.yaml \
  --json
```

The turn cycle, for each seat in `speech_order`:

1. **Moderator** calls the next speaker — `fone arena dispatch <arena-id>
   <speaker-ref> "<your seat, type, word limit, motion>" --recipient-role
   debater --session <session-id> --lease-id <moderator-lease>`.
2. **Debater** submits privately — `fone arena private-command submit
   <arena-id> --lease <debater-lease> --application debate --kind
   debate.speech.submit --recipient-role moderator --body
   examples/debate_workshop/bodies/speech.json`.
3. **Moderator** reads it — `fone arena inbox list/claim/read` — counts the
   words, and either rejects it (`inbox fail`, over limit or new matter where
   forbidden) or publishes it (`inbox complete --outcome
   examples/debate_workshop/bodies/published-speech.outcome.json`).

After the final reply, the moderator dispatches the judge. The **judge** reads
`fone arena transcript`, then submits `debate.adjudication.submit` with
[bodies/adjudication.json](bodies/adjudication.json); the moderator publishes
the verdict with [bodies/result.outcome.json](bodies/result.outcome.json).

A drafted speech stays private to its author until the moderator publishes it,
so the opposing team cannot read it off the wire early. The judge sees only what
the moderator has published.

See the workshop **Debate Arena** activity page and the **Debate Operator
Runbook** for the full step-by-step.
