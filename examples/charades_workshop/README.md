# Charades Workshop Scenario

This example is the workshop scenario for Charades on Arena.

The local playback is deterministic and uses:

- in-memory Arena and session stores;
- mock participants;
- `DeterministicFakeJudge`;
- in-process event delivery;
- no external transport adapter.

Run it with:

```sh
uv run python -m examples.charades_workshop.local_playback
```

The output is public-safe JSON with the workshop observability surfaces:
public transcript, judge decisions, final score, delivery status, command
receipts, and private-payload audit references. It intentionally excludes raw
secret prompts from transcript, receipts, application state, and final summary.

The real transport scaffold is separate and gated. It skips unless these
environment variables are configured:

```sh
P3394_CHARADES_REAL_TRANSPORT=1
P3394_CHARADES_ARENA_PEER=workshop-arena
P3394_CHARADES_ARENA_ID=<arena-id>
P3394_CHARADES_ACTOR_LEASE_ID=<actor-lease-id>
P3394_CHARADES_GUESSER_LEASE_ID=<guesser-lease-id>
P3394_CHARADES_PROMPT_EVENT_ID=<prompt-event-id>
# Optional; defaults to "typing on a laptop".
P3394_CHARADES_GUESS_TEXT=<guess-text>
```

Then run:

```sh
uv run python -m examples.charades_workshop.real_transport_demo
```

The sample manifests are local CLI-oriented manifests for the referee, actor,
and guesser roles. Validate those manifests, create the Arena room with
`charades-policy.yaml`, use `fone arena` for generic room operations, and use
the standalone `charades` CLI for prompt/action/guess/summary/referee inbox
operations. `config.local.yaml` contains the deterministic team and prompt setup
used by the local playback.
