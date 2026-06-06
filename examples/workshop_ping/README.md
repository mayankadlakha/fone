# Workshop Ping Agent

Deterministic, non-LLM P3394 peer for the workshop client track.

It exposes:

- `GET /.well-known/p3394-manifest`
- `GET /.well-known/jwks.json`
- `POST /m` and `POST /p`

Successful calls return the exact substring:

```text
P3394_WORKSHOP_PING_OK
```

## Local Run

Generate a signing key for the ping channel before serving:

```sh
uv run fone keys generate workshop-ping/v1
uv run python -m examples.workshop_ping.agent --host 127.0.0.1 --port 8089
```

Then verify public discovery:

```sh
curl -fsS http://127.0.0.1:8089/.well-known/p3394-manifest
curl -fsS http://127.0.0.1:8089/.well-known/jwks.json
```

The hosted workshop deployment must use real federated principal entries for
participants. Do not commit private keys to this repository.

## Facilitator Hosted Run

Use this service as the known-good peer attendees call before pairing. It only
proves attendee outbound signing unless you add a separate callback check.

```sh
uv run fone keys list --channel workshop-ping/v1
uv run fone keys generate workshop-ping/v1  # only if no active key is listed
uv run fone manifest load examples/workshop_ping/manifest.yaml -y
uv run fone manifest public-url <ping-agent-public-url> --channel workshop-ping/v1 --issuer same
uv run python -m examples.workshop_ping.agent --manifest .p3394/active.yaml --host 127.0.0.1 --port 8089
curl -fsS <ping-agent-public-url>/.well-known/p3394-manifest
curl -fsS <ping-agent-public-url>/.well-known/jwks.json -o /tmp/workshop-ping-jwks.json
sha256sum /tmp/workshop-ping-jwks.json
```

Publish the public URL, channel id `workshop-ping/v1`, peer alias
`workshop-ping`, served JWKS SHA-256 hash, and marker
`P3394_WORKSHOP_PING_OK` through the workshop event values.
