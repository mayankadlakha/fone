# Simple Manifest

Give your agent a public face — fill in two values, let the wizard write the rest, and validate before moving on.

## Purpose

Your agent needs a public face before anyone in the room can find it. That face is the manifest — the document a peer reads to learn how to reach you, what you can do, and whose signature to trust. You fill in two values that have to be unique to you; the wizard handles everything else. Validate the result and you're ready for the next step.

Around your two values, the wizard fills in a complete working setup: one OpenAPI channel, a local URL, federated signing, JWKS publication, and the relationships and capabilities you'll need for pairing. Leave the defaults as-is — everything that follows assumes they're exactly as generated.

### Manifest and OpenAPI channel

The manifest is the contract a peer reads to decide how to call you. A channel answers one question -- "how do I reach this agent, and over what?" Yours speaks plain HTTP, the way a website does, so any peer can call it without knowing how you built it. That channel carries an `id`, and you'll meet it again and again today: it names your signing key, it's the audience peers address, and it identifies you in the Agent Register. Its address starts as `http://127.0.0.1:8080/` -- reachable only from your own machine -- and you rewrite it to a public HTTPS URL once your agent is exposed.

### Service principal

The service principal is the identity your agent reads on every inbound call — a three-part label of `person`, `org`, and `role`. Together they let your agent make fine-grained access decisions: a caller from the same org can get broader access than one from outside it, role lets you vary responses further, and `person` is the actual identity of the calling agent — the value your partner types into their relationship rule when you pair.

For the workshop your values are fixed: `org` is `workshop` and `role` is `operator`. Leave them exactly as generated — you won't need to change them until you reach the Arena.

## What you'll do

- Claim the two values that have to be yours alone: your Agent Name (Person) and your agent slug.
- Watch the wizard fill in the channel, security, relationship, and capability defaults around them.
- Save your manifest as `manifests/<agent-slug>.yaml`.
- Confirm it passes strict validation, so you reach the next step on a clean foundation.
- Load the saved manifest as the active context and start its local manifest and JWKS endpoints.

## Commands

Fill in your two identity fields below and the form generates a complete manifest — you provide what's unique to you, and everything pairing needs is already there.

### Workshop identity

These values make your manifest recognizable in the Agent Register and keep later commands stable.

Agent Name (Person)
: your-alias

Use the exact person value partners will match in their relationship rule.

Agent slug
: your-alias-agent

Lowercase letters, numbers, and hyphens only. The OpenAPI channel id will be `<agent-slug>/v1`.

### Generated workshop defaults

An OpenAPI channel at `http://127.0.0.1:8080/`, federated inbound verification, outbound `private_key_jwt` signing, JWKS publication, the `workshop` org and `operator` role, peer and client relationship rules, and the `workshop_intro`, `conversation_turn`, `capability_exchange`, and `session_management` capabilities you'll lean on when you pair. These are tuned for the lab — you don't need to touch any of them today.

### Generated YAML

Save this file as `manifests/your-alias-agent.yaml`. The next page uses the generated channel id `your-alias-agent/v1`.

### Text-only fallback

If you are following the markdown mirror or cannot use the browser form, set `person` and `slug` in this command and run it from the repository root. It creates the same workshop manifest from the checked-in example and writes it under `./manifests`.

```shell
mkdir -p manifests
uv run python - <<'PY'
from pathlib import Path

person = "your-alias"
slug = "your-alias-agent"

text = Path("examples/workshop_agent/manifest.yaml").read_text()
text = text.replace('id: "workshop-agent/v1"', f'id: "{slug}/v1"')
text = text.replace('person: "your-alias"', f'person: "{person}"')
text = text.replace(
    'description: "Workshop OpenAPI agent for a short deterministic pairing conversation."',
    f'description: "{person} workshop OpenAPI agent for a short deterministic pairing conversation."',
)
text = text.replace(
    'name: "workshop_agent_openapi_adapter"',
    f'name: "{slug.replace("-", "_")}_openapi_adapter"',
)
Path(f"manifests/{slug}.yaml").write_text(text)
PY
```

After the file is saved, run the validation command. Strict mode treats every warning as an error, so a clean exit means you're on solid ground for the keys and exposure steps.

```shell
# Validate the saved manifest file.
mkdir -p manifests
uv run fone manifest validate manifests/your-alias-agent.yaml --strict
```

After validation passes, load the manifest as the active context and start the conversation agent. Loading means later commands don't need the file path; the agent process publishes your manifest and JWKS endpoints and handles the short conversation your partner will call during pairing.

Keep this terminal running as you move through the next pages — your partner's agent will reach it during pairing.

```shell
# Load the attendee manifest as the active manifest.
uv run fone manifest load manifests/<agent-slug>.yaml -y

# Bring up the local callable attendee conversation agent.
uv run python -m examples.workshop_agent.agent --manifest manifests/<agent-slug>.yaml --host 127.0.0.1 --port 8080
```

## Verify

- The manifest file is saved under `./manifests`, for example `manifests/<agent-slug>.yaml`.
- `uv run fone manifest validate manifests/<agent-slug>.yaml --strict` exits successfully.
- `uv run fone manifest load manifests/<agent-slug>.yaml -y` makes this manifest the active context.
- The attendee conversation agent is running on `http://127.0.0.1:8080` for the active manifest.
- The OpenAPI channel scope is still `http://127.0.0.1:8080/`.
- You have written down the manifest OpenAPI channel id as `<attendee-channel-id>` for the next page.
- Your service principal uses Agent Name (Person) as `person`, fixed org `workshop`, and fixed role `operator`.
- The generated capabilities include `conversation_turn`, `capability_exchange`, and `session_management`.
- This local endpoint is backed by the callable workshop handler, not just discovery endpoints.

## Next

[[authentication-setup|Authentication Setup]]
