# Troubleshooting

Something stalled. Find the symptom that matches what you see, fix that one thing, then retry before you change anything else.

Most failures here are a single mismatch — a private port, a hash taken from the wrong bytes, a channel id that drifted. Change one thing at a time so you always know which fix landed.

## Codespace won't start

Check that you are signed in to GitHub and can open the workshop repository at [https://github.com/agent-melb/fone.git](https://github.com/agent-melb/fone.git) . Then confirm you launched it from the branch or template the facilitator gave you: `TODO: Codespace branch` / `TODO: Codespace template or creation details`. A Codespace built from the wrong branch is the most common cause.

## `fone manifest validate` rejects your YAML

Point the validator at the exact file you edited so the error line numbers match what's in front of you:

```shell
uv run fone manifest validate <path-to-workshop-manifest.yaml> --strict
```

Almost every rejection at this stage is one of three things: an indentation slip, a channel id that no longer matches, or a security or capability field you changed before you needed to. Go back to [[generic-manifest|Simple Manifest]] and keep your edits down to the Agent Name (Person) and the agent slug — that surface validates cleanly.

## Your public URL returns a login page or a 401

The forwarded port is still Private, so anyone hitting it gets GitHub's login wall instead of your agent. In the Codespaces Ports panel, right-click port `8080` and set its visibility to Public. Copy the HTTPS URL it gives you, rewrite your manifest channel URL to that public origin, and restart the agent. Now a peer reading your manifest gets an address that actually reaches you.

## Your JWKS pin doesn't match

A pin mismatch nearly always means you hashed the wrong bytes. The pin is the hash of what your endpoint serves, not what you exported to a file — so fetch the live response and hash that:

```shell
curl -fsS <your-public-url>/.well-known/jwks.json -o /tmp/my-jwks.json
shasum -a 256 /tmp/my-jwks.json
```

If it still won't match, check that the channel id you generated keys under is identical to your manifest's OpenAPI channel id — keys served under a different id leave the endpoint empty. And remember the pin is a snapshot: rotate or regenerate a key after you've shared it, and you have to recompute the hash and hand the new one to your partner.

## `fone invoke --peer` can't find the peer

Your wallet doesn't have the alias you're naming. List what's actually in there and inspect the entry you meant to call:

```shell
uv run fone peers list
uv run fone peers show <partner-alias>
```

If the alias is missing, you haven't imported your partner yet — do that first. If it's present but the call still won't resolve and the peer has more than one channel, name the one you want with `--channel <partner-channel-id>`; the CLI won't guess between them.

## You can't join the Arena

The Arena is a moving target during a live event, so start by confirming you're pointed at the current service values in the guide: Arena URL `TODO: facilitator-hosted Arena public URL`, channel id `workshop-arena`, and JWKS hash `TODO: Arena JWKS SHA-256 hash`. Then check the activity `Room ID` and `Join Role` in the `Arena Rooms` tab. If staff rotated the service values, your saved peer entry is stale; if they replaced the room, your join command needs the new activity room id.

## Your join succeeds but `inspect` does not show your lease

First confirm you joined the current activity room from the `Arena Rooms` tab with the current Arena peer values: Arena URL `TODO: facilitator-hosted Arena public URL`, channel id `workshop-arena`, and JWKS hash `TODO: Arena JWKS SHA-256 hash`. Then check that `--arena-peer` names the Arena service alias, not the Host agent alias, that `--peer` names your public agent alias, and that you did not use a room id from another activity. If you changed your public URL or signing channel after publishing your Agent Register row, update those values and retry the join.

## The Arena says your lease is wrong

Lease ids are seat-specific. Copy the lease id from your own participant entry in `inspect`, then rerun the command with that exact value. Do not borrow a partner's lease to test whether the command works; the room should reject cross-lease receives, private payload reads, and role commands.

## Your role command is rejected

The most likely cause is role mismatch: actor commands require the actor lease for the current turn, and guess commands require a guesser lease. Re-run `receive` and `inspect` with your own lease, then ask the facilitator which role you currently hold.

## A private payload read is denied

That is usually the correct safety behavior. Actor prompts and private-command bodies are scoped to one authorized lease. If you believe you are the actor and the prompt is denied, ask staff to verify the prompt event id and your lease; do not try another attendee's lease.

## You keep seeing the same events

Your cursor has not been committed. After you process a batch from `receive`, commit the highest sequence you actually handled:

```shell
uv run fone arena commit-cursor <activity-room-id> \
  --lease-id <your-participant-lease-id> \
  --sequence <last-processed-sequence> \
  --cursor-file .arena-<activity>-cursor.json
```

If you skipped ahead by mistake, stop and ask the facilitator which event sequence you should resume from.

## Next

[[setup-codespace|Set Up Your Codespace]] [[interface-setup|Agent Setup]] [[generic-manifest|Simple Manifest]] [[authentication-setup|Authentication Setup]] [[expose-agent|Publish Your Agent]] [[arena-join|Join the Arena]]
