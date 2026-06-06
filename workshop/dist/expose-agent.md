# Publish Your Agent

Give your agent a public HTTPS address the room can reach, then prove your own signing works by calling the facilitator's ping agent.

## Purpose

Right now your agent answers on `http://127.0.0.1:8080` — but only to you. Before anyone can pair with it or the Arena can reach it, the rest of the room needs an address that actually leads back to you. You'll forward your port, rewrite your manifest to advertise the public URL, and then run two proofs: fetch your own public endpoints to show your server is reachable, and call the facilitator's ping agent to show your outbound signing and trust setup hold up against a real target.

### Well-known manifest and JWKS URLs

Once your agent is public, it answers two questions for anyone who asks. A peer reads `<public-url>/.well-known/p3394-manifest` to learn how to call you and what you can do. They read `<public-url>/.well-known/jwks.json` to get the public keys that prove a signed message really came from you. Both are served live by your running agent -- nothing to create on disk; they exist because the server is up.

## What you'll do

- Use the local agent already answering on port `8080`.
- Forward that port in Codespaces and flip it to Public, so the outside world can reach it.
- Rewrite your manifest's channel URL from local HTTP to your public HTTPS address.
- Restart the server on the rewritten manifest, then fingerprint the JWKS it actually serves.
- Make a signed call to the facilitator's ping agent and watch it land.

On a local terminal instead of Codespaces? A `cloudflared` fallback at the bottom of this page does the same job.

## Commands

Start from the local server you brought up on the simple manifest page. In the Codespaces Ports panel, find port `8080`, set Port Visibility to Public, and copy the HTTPS URL. Forwarded ports start out Private, and a Private port turns peers and the Arena away with a redirect or a 401 — so this flip is what actually opens the door.

Your public address looks like `https://<codespace-name>-8080.app.github.dev`: HTTPS, with the port folded into the host. Right now your manifest still advertises the local address, so rewrite the channel URL to this public one. After the rewrite, restarting the server is what makes the public manifest hand peers directions that actually lead back to you.

```shell
# Rewrite the active manifest to the public URL.
uv run fone manifest public-url <your-public-url> --channel <attendee-channel-id> --issuer same

# If the operator-loop daemon is running instead of the one-off serve command, use:
uv run fone manifest public-url <your-public-url> --channel <attendee-channel-id> --issuer same --restart
```

Watch its output for these two lines — they hand you the exact public URLs you'll check in a moment:

```text
Verify manifest:
Verify JWKS:
```

Stop the serving terminal with `Ctrl-C` and start it again, this time on the active manifest, so it picks up the public URL you just wrote.

```shell
uv run python -m examples.workshop_agent.agent --manifest .p3394/active.yaml --host 127.0.0.1 --port 8080
```

Now prove the door is open. Fetch both public endpoints from your terminal and fingerprint the JWKS — that hash is what a peer pins to be sure your keys haven't been swapped out. In Codespaces use `sha256sum`; reach for the macOS line only on a local Mac terminal.

```shell
curl -fsS <your-public-url>/.well-known/p3394-manifest
curl -fsS <your-public-url>/.well-known/jwks.json -o /tmp/my-jwks.json
sha256sum /tmp/my-jwks.json

# macOS local fallback:
shasum -a 256 /tmp/my-jwks.json
```

The `curl` checks proved peers can reach you. This last call proves the other direction: that you can sign a message and have a stranger's agent accept it. The facilitator ping agent is the deterministic `examples/workshop_ping` service. It only accepts attendee calls in this smoke test; it does not call your agent back here, so you do not add an inbound `principals add --federated` entry for it on this page.

```shell
# Confirm the hosted ping agent is the one the facilitator published.
uv run fone discover "TODO: facilitator-hosted workshop ping agent public URL"
curl -fsS "TODO: facilitator-hosted workshop ping agent public URL/.well-known/jwks.json" -o /tmp/workshop-ping-jwks.json
sha256sum /tmp/workshop-ping-jwks.json
shasum -a 256 /tmp/workshop-ping-jwks.json   # macOS, if sha256sum is unavailable

# Add the hosted ping agent to your outbound peer wallet.
uv run fone peers add workshop-ping \
  --channel workshop-ping/v1 \
  --url "TODO: facilitator-hosted workshop ping agent public URL" \
  --audience workshop-ping/v1 \
  --auth private_key_jwt \
  --signing-channel <attendee-channel-id> \
  --jwks-pin "TODO: workshop ping agent JWKS SHA-256 hash" \
  --relationship peer

# Make the smoke call. The ping example manifest selects the ping capability;
# your own signing key still comes from --signing-channel in the peer entry.
uv run fone invoke examples/workshop_ping/manifest.yaml \
  -p "workshop ping from <your-alias>" \
  --peer workshop-ping \
  --channel workshop-ping/v1
```

The JWKS hash you compute from the served endpoint must equal `TODO: workshop ping agent JWKS SHA-256 hash`. A successful response includes `P3394_WORKSHOP_PING_OK`.

### Fallback: cloudflared for local-terminal attendees

If the facilitator directs you to a local terminal instead of Codespaces, keep the agent on `http://127.0.0.1:8080` and expose it with a tunnel:

```shell
cloudflared tunnel --url http://127.0.0.1:8080
```

Use the generated HTTPS tunnel URL everywhere a public URL is requested. Run `uv run fone manifest public-url <tunnel-url> --channel <attendee-channel-id> --issuer same`, restart the served agent, then fetch and hash the served JWKS endpoint.

## Verify

- The public base URL uses HTTPS and is not `http://127.0.0.1:8080`.
- `<your-public-url>/.well-known/p3394-manifest` is reachable without GitHub login.
- The fetched public manifest contains `<your-public-url>/`.
- `<your-public-url>/.well-known/jwks.json` is reachable and has a SHA-256 hash from the served response bytes.
- The facilitator ping peer entry uses alias `workshop-ping`, channel `workshop-ping/v1`, URL `TODO: facilitator-hosted workshop ping agent public URL`, and the served JWKS hash `TODO: workshop ping agent JWKS SHA-256 hash`.
- The facilitator ping response includes the expected marker, `P3394_WORKSHOP_PING_OK`.
- You have not regenerated or rotated keys since computing that hash — if you had, the fingerprint a peer pins would no longer match.

### If it fails

- 401 or redirect on the manifest URL: the forwarded port is still Private — flip it to Public in the Ports panel and try the fetch again.
- Fetched manifest still shows `127.0.0.1`: the rewrite didn't take or the server wasn't restarted on the active manifest; rerun `fone manifest public-url` and restart the attendee agent on `.p3394/active.yaml`.
- Ping call returns `401`: your outbound signing isn't being accepted — confirm the peer entry uses `workshop-ping`, `workshop-ping/v1`, and the current ping JWKS hash.
- `PIN-MISMATCH` or `JWKS-PIN-MISMATCH`: refetch `TODO: facilitator-hosted workshop ping agent public URL/.well-known/jwks.json` and compare it with the event value before changing code.

## Next

[[agent-register|Agent Register]]
