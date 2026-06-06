# Workshop Attendee Agent

Deterministic, non-LLM P3394 peer for attendee pairing.

It exposes:

- `GET /.well-known/p3394-manifest`
- `GET /.well-known/jwks.json`
- `POST /m` and `POST /p`
- `workshop_intro`
- `conversation_turn`
- `capability_exchange`

Successful conversation calls include:

```text
P3394_WORKSHOP_CONVERSATION_OK
```

## Local Run

Generate a signing key for your own attendee channel, then serve your manifest
on port `8080`:

```sh
uv run fone keys generate <attendee-channel-id>
uv run python -m examples.workshop_agent.agent --manifest manifests/<agent-slug>.yaml --host 127.0.0.1 --port 8080
```

Pairing requires real federated principal entries and relationship rules for
the partner before their signed call can land.
