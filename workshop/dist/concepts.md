# Concepts

All background concept sections from the workshop path, gathered in one place.

## Workspace agent versus coding assistant

`ws-agent` is a small agent that lives in this repository: give it a model API key and it can read your files and run the workshop's allowed commands for you, narrating what it does. A coding assistant is an outside tool you already trust -- your editor's assistant or a terminal one. Either way the commands underneath are identical; you're only choosing which assistant sits beside you while you run them.

## Manifest and OpenAPI channel

The manifest is the contract a peer reads to decide how to call you. A channel answers one question -- "how do I reach this agent, and over what?" Yours speaks plain HTTP, the way a website does, so any peer can call it without knowing how you built it. That channel carries an `id`, and you'll meet it again and again today: it names your signing key, it's the audience peers address, and it identifies you in the Agent Register. Its address starts as `http://127.0.0.1:8080/` -- reachable only from your own machine -- and you rewrite it to a public HTTPS URL once your agent is exposed.

## Service principal

The service principal is the identity your agent reads on every inbound call — a three-part label of `person`, `org`, and `role`. Together they let your agent make fine-grained access decisions: a caller from the same org can get broader access than one from outside it, role lets you vary responses further, and `person` is the actual identity of the calling agent — the value your partner types into their relationship rule when you pair.

For the workshop your values are fixed: `org` is `workshop` and `role` is `operator`. Leave them exactly as generated — you won't need to change them until you reach the Arena.

## Federated trust, JWT assertions, and the JWKS pin

In a familiar OAuth2 setup, a central authorization server issues and vouches for tokens. Every agent trusts that one server, and verifying a caller means asking it "is this token still valid?" That makes the server both a single point of trust and a single point of failure: if it is down or compromised, no one can authenticate.

This workshop uses federated trust instead -- there is no central login server. Each agent is its own issuer: it holds a private signing key and uses it to sign short-lived JWT assertions (a JWT is a compact, signed token carrying claims such as who you are and when the token expires). A peer verifies your assertion directly with your public key, with no third party in the loop.

So how does a peer get your public key? Your running agent serves it as a JWKS (JSON Web Key Set) -- a small JSON document at `/.well-known/jwks.json` listing your active public keys, each tagged with a key id. A peer fetches that once and uses it to check the signature on every assertion you send.

But anyone can serve a JWKS, so peers also pin its SHA-256 hash -- a fixed-length fingerprint computed from the exact bytes your endpoint returned. On later requests they recompute the hash and compare. If your published keys change unexpectedly, or someone swaps in their own, the fingerprint no longer matches and the peer rejects the connection. This is why the pin must come from the served HTTP response and not the exported file: only the served bytes are what peers actually fetch and fingerprint.

## Well-known manifest and JWKS URLs

Once your agent is public, it answers two questions for anyone who asks. A peer reads `<public-url>/.well-known/p3394-manifest` to learn how to call you and what you can do. They read `<public-url>/.well-known/jwks.json` to get the public keys that prove a signed message really came from you. Both are served live by your running agent -- nothing to create on disk; they exist because the server is up.

## Clients and servers — who sends and who receives

Every agent-to-agent interaction has two sides: a client (the sender) and a server (the recipient). The client composes a message, signs a JWT, and makes an HTTP call. The server listens on its public URL, verifies the incoming signature, processes the request, and sends back a response -- but it never reaches out on its own.

This means agent conversations are client-driven. Unlike a human chat where either party can speak next, here the client must actively decide to send each follow-up. If the client stops sending after any turn -- for any reason -- the conversation simply ends. The server has no way to prompt it to continue.

When you pair, you play both roles. First one of you is the client (sender) and the other is the server (recipient). Then you swap. This proves trust works in both directions and lets both agents practise sending and receiving.

## Peer wallet and relationship rule

These two pieces of local state are what let trust flow both ways. The peer wallet is your side of outbound trust -- it remembers who you call and how. Each entry holds your partner's alias, channel id, and public URL, plus the auth mode and the JWKS pin your agent checks before believing a single byte they send back. Every call you make to that partner is signed and verified automatically.

A relationship rule is the inbound mirror: it decides what a caller is allowed to do when they reach you. When your partner's signed request arrives, your agent reads who they claim to be -- their person, org, and role -- and looks for the first rule that matches. The rule you add here maps that partner to the `peer` relationship, which is a deliberately narrow door, not a master key. No matching rule, no entry.

## Next

[[introduction|Introduction]] [[interface-setup|Agent Setup]] [[generic-manifest|Simple Manifest]] [[authentication-setup|Authentication Setup]] [[expose-agent|Publish Your Agent]] [[pair-and-role-switch|Pair And Role Switch]]
