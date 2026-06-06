# Authentication Setup

Create the signing key your agent uses to prove who it is, reusing the OpenAPI channel id from your manifest.

## Purpose

On this page you create the signing key your agent uses to prove its identity to other agents. The private key never leaves your machine; once your agent is running, it publishes the matching public key at its JWKS endpoint so peers and the Arena can verify what you sign.

Where the commands ask for `<attendee-channel-id>`, use the OpenAPI channel id from your manifest — don't invent a new name. It's the same id, reused to label the local key store. If your manifest's OpenAPI channel id is `workshop-agent/v1`, generate and list keys under `workshop-agent/v1`.

Channel id must match the manifest. The server publishes keys under the channel id in the manifest, not the one you typed. Generate keys under a different id and your agent may still start — but its JWKS endpoint will serve no key, and peers will have nothing to verify you with.

Private keys, tokens, wallet files, and local credentials are never shared. Only public URL, public manifest URL, public JWKS URL, channel id, and served JWKS SHA-256 hash are shared later.

### Federated trust, JWT assertions, and the JWKS pin

In a familiar OAuth2 setup, a central authorization server issues and vouches for tokens. Every agent trusts that one server, and verifying a caller means asking it "is this token still valid?" That makes the server both a single point of trust and a single point of failure: if it is down or compromised, no one can authenticate.

This workshop uses federated trust instead -- there is no central login server. Each agent is its own issuer: it holds a private signing key and uses it to sign short-lived JWT assertions (a JWT is a compact, signed token carrying claims such as who you are and when the token expires). A peer verifies your assertion directly with your public key, with no third party in the loop.

So how does a peer get your public key? Your running agent serves it as a JWKS (JSON Web Key Set) -- a small JSON document at `/.well-known/jwks.json` listing your active public keys, each tagged with a key id. A peer fetches that once and uses it to check the signature on every assertion you send.

But anyone can serve a JWKS, so peers also pin its SHA-256 hash -- a fixed-length fingerprint computed from the exact bytes your endpoint returned. On later requests they recompute the hash and compare. If your published keys change unexpectedly, or someone swaps in their own, the fingerprint no longer matches and the peer rejects the connection. This is why the pin must come from the served HTTP response and not the exported file: only the served bytes are what peers actually fetch and fingerprint.

## What you'll do

- Generate or confirm an active key for `<attendee-channel-id>`.
- Export the public JWKS file for inspection only.
- Confirm the Agent Name (Person) you will publish later. Relationship rules use that value with fixed workshop org `workshop` and role `operator`.
- Leave the published JWKS pin for the exposure step, where the public endpoint exists.

## Commands

```shell
# Use the exact OpenAPI channel id from your manifest.
uv run fone keys generate <attendee-channel-id>
uv run fone keys list --channel <attendee-channel-id>

# Inspection only. Do not hash this file for the published pin.
mkdir -p .p3394
uv run fone keys export-jwks --channel <attendee-channel-id> --output .p3394/public-jwks.json
```

Hash the served response, not the exported file. Do not derive the published JWKS pin from `.p3394/public-jwks.json`. The pin comes from the served HTTP response bytes on the next step, and that response is not guaranteed to be byte-identical to the exported file.

The starter manifest uses federated inbound authentication — the pairing page walks through the full trust exchange after your public endpoint is confirmed.

## Verify

- `uv run fone keys list --channel <attendee-channel-id>` shows an active key.
- `.p3394/public-jwks.json` exists for inspection.
- The Agent Name (Person) value you will put in the Agent Register is ready for pair-up.

## Next

[[expose-agent|Publish Your Agent]]
