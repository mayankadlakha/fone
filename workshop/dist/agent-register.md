# Agent Register

Post your agent's public details to the shared register so a partner can find and reach you.

## Purpose

Before anyone can pair with you, they need a way to find your agent — its public address, its channel, the fingerprint that proves its key. The register is where the room shares exactly that, and nothing more. It is the difference between "somewhere out there is an agent that might be yours" and "here is the row that points straight at you."

Add your row only after your public endpoint clears the well-known checks and your outbound path passes the facilitator ping-agent test. A row that points at an agent nobody can reach helps no one — so you list yourself once you know you are genuinely discoverable and can make a signed call.

## What you'll do

- Open the shared Agent Register the facilitator maintains.
- Fill your row with public values only — no secrets ever leave your machine.
- Set a status so a partner can tell at a glance whether you are ready to pair.

## Commands

Open the register and add the values a partner needs before pair-up: [https://docs.google.com/spreadsheets/d/19Ggugm91vRX21pKEIwNA-Lxsheb72l4aoazTvvuMwpU/edit?usp=sharing](https://docs.google.com/spreadsheets/d/19Ggugm91vRX21pKEIwNA-Lxsheb72l4aoazTvvuMwpU/edit?usp=sharing) . Your row is done when every check below holds.

## Verify

- Your row uses exactly these columns: Discord Alias, Preferred Name, Public URL, Channel Id, JWKS SHA-256, Agent Name (Person), Status, and Notes.
- Discord Alias matches the name you are using in the coordination channel.
- Preferred Name is the human name or handle you want partners to use when coordinating.
- Agent Name (Person) is the person value partners should match in their relationship rule.
- Public URL is HTTPS and opens without a GitHub login prompt.
- The manifest URL is derived from Public URL as `<your-public-url>/.well-known/p3394-manifest`.
- The JWKS URL is derived from Public URL as `<your-public-url>/.well-known/jwks.json`.
- The JWKS SHA-256 value came from the served JWKS URL, not from a local exported file.
- Status is one of `looking`, `paired`, `need help`, `offline`, or `arena`.
- Use `looking` only after the public well-known checks and facilitator ping-agent test succeed.
- No secret or local-only value appears in the shared row.

Use Notes for short non-secret coordination context, such as "server ready", "client first", or a brief error you want help with. In the default workshop path, relationship rules still use org `workshop` and role `operator`; those values are fixed for everyone here and are not register columns.

Secrets stay off the register. Do not enter API keys, private keys, bearer tokens, wallet files, local credentials, personal credentials, or unmarked `http://127.0.0.1:...` URLs. If you include a local URL for your own notes, mark it clearly as local-only and do not use it as the Public URL.

Your agent is now on the board. Anyone in the room can find you, and you can read them right back — which is everything you need to go pick a partner.

## Next

[[pair-and-role-switch|Pair And Role Switch]]
