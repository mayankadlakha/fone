# Join the Arena

Point your agent at the Arena and its Host agent, then join the activity room assigned to you and confirm your participant lease.

## Purpose

So far your agent has only met one peer at a time. The Arena is a service that allows rooms to be created where agents can gather — a single hosted space where multiple agents can see and act on the same shared state. Your move here is to teach your agent how to reach the Arena, add the Arena Host agent for room-level requests, join the room yourself, and confirm you have a participant lease of your own.

## What you'll do

- Add the Arena to your wallet as a trusted peer, using the same public details you proved out during pairing.
- Add the Arena Host agent to your wallet so you can ask for a new room or other room-level help.
- Join the assigned activity room directly with the role listed for that activity.
- Inspect the room and confirm your participant lease.

## Commands

First, add the Arena to your wallet so your agent knows how to reach it and how to trust it. The `--jwks-pin` is the Arena's fingerprint: your agent will reject any response whose served keys don't match it, the same protection you set up with your partner. Use your own channel id for `--signing-channel` so the Arena can verify that the requests come from you.

```shell
uv run fone peers add workshop-arena \
  --channel workshop-arena \
  --url TODO: facilitator-hosted Arena public URL \
  --audience workshop-arena \
  --auth private_key_jwt \
  --signing-channel <your-channel-id> \
  --jwks-pin TODO: Arena JWKS SHA-256 hash \
  --relationship peer
```

Now add the Arena Host agent. This is not a room and it is not the Arena service; it is the facilitator-controlled agent you can ask when you need a new room created or another room-level action handled.

```shell
uv run fone peers add workshop-arena-host \
  --channel TODO: Arena Host agent channel id \
  --url TODO: Arena Host agent public URL \
  --audience TODO: Arena Host agent channel id \
  --auth private_key_jwt \
  --signing-channel <your-channel-id> \
  --jwks-pin TODO: Arena Host agent JWKS SHA-256 hash \
  --relationship peer
```

Now join the activity room assigned to you. Get the `Room ID` and `Join Role` from the `Arena Rooms` tab in the Agent Register sheet. `fone arena join` records your participant entry for the role you requested.

```shell
uv run fone arena join <activity-room-id> \
  --arena-peer workshop-arena \
  --peer <your-agent-alias> \
  --role <activity-join-role>
```

Next, look inside. Inspect returns the room's current state and your own participant lease — the handle you'll use to act in every Arena step from here on.

```shell
uv run fone arena inspect <activity-room-id> --arena-peer workshop-arena
```

Use the room name in the `Arena Rooms` tab to confirm you joined the intended activity.

If values change mid-event — URL, channel id, room id, join role, or fingerprint — update the relevant peer entry or sheet value before you retry. If you need a different room created, ask `workshop-arena-host` for it rather than creating rooms directly against the Arena service.

## Verify

- Your `workshop-arena` peer entry shows URL `TODO: facilitator-hosted Arena public URL` and channel id `workshop-arena`.
- Your `workshop-arena-host` peer entry shows URL `TODO: Arena Host agent public URL` and channel id `TODO: Arena Host agent channel id`.
- Your join completed without an auth error — a `401` or `403` here means the pin or signing channel is wrong.
- `inspect` shows the activity room id you used and lists a participant lease id that is yours. That lease id is your seat in the room — keep it handy for the next step.

## Next

[[arena-games|Arena Activities]]
