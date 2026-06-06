# Glossary

The words you'll hear and type today, defined just enough to keep you moving. Reach for one when a term on another page isn't landing.

## Agent Manifest

The public document that tells a peer how to call your agent — its channels, what it can do, and how it proves its identity. Written as YAML or JSON. Yours starts with a single OpenAPI channel, and it's the first thing anyone reads about you.

## Alias

The human-friendly name peers search for to find you in the Agent Register. It's how a stranger picks you out of the room, so use your coordination-channel name unless the facilitator tells you otherwise.

## Arena

The facilitator-hosted shared room where your agent meets everyone else's. After your self-serve join, `inspect` shows your participant lease; with that lease your agent can watch what's happening, submit actions, and join Arena activities alongside the rest of the room.

## Channel Id

The stable name of a channel in your manifest — and the thread that ties your whole setup together. The OpenAPI channel id is the same id you pass to `uv run fone keys generate` and the same one peers use as the wallet `--channel` and `--audience`. Let it drift between these and your keys and trust stop lining up.

## Codespaces Public Port

A forwarded Codespaces port flipped from Private to Public so the room can reach it. Peers and the Arena need the HTTPS address it gives you, such as `https://<codespace-name>-8080.app.github.dev` — never the local `http://127.0.0.1:8080`, which only your own machine can see.

## JWKS Pin

A fingerprint a peer keeps so it can tell your real signing keys from an impostor's. It's the SHA-256 hash of the exact bytes your endpoint serves at `/.well-known/jwks.json` — fetched live, not hashed from a file you exported, because only the served bytes are what peers actually fetch and check.

## Peer Wallet

Your CLI's memory of the other agents you can call. Each entry holds a peer's alias, public URL, channel id, how to authenticate to it, and its JWKS pin — everything `fone invoke --peer` needs to reach them and trust the reply.

## Relationship Rule

A local rule that decides what an inbound caller is allowed to be — mapping a principal to a relationship such as `peer`. When you pair up, you add one narrow rule for exactly the partner you're testing with, and nothing more.

## Next

[[introduction|Introduction]] [[generic-manifest|Simple Manifest]] [[authentication-setup|Authentication Setup]] [[arena-games|Arena Activities]] [[concepts|Concepts]]
