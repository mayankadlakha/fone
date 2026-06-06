# Advanced Authentication Reference

Reach for this once the signing and JWKS flow already works and you want to understand or debug what's underneath it.

Nothing here is required to finish the workshop. The signing-and-pairing path stands on its own. Come back when a call fails in a way you want to explain, or when you're curious how the trust actually holds together.

## Federated identity

Your agent authenticates without ever handing out a bearer token. It signs short-lived assertions with a local key, and a peer verifies them against your published public key. There's no shared secret to leak and no central login server to trust. The peer entry records this as the `private_key_jwt` auth kind, and once a call lands, your peer's relationship rules decide what your principal claims are allowed to do.

## Why the pin comes from the served bytes

The JWKS pin is a SHA-256 hash of the exact bytes your `/.well-known/jwks.json` endpoint returns.

Pin from the served bytes, not the exported file. The file you export locally carries the same keys but can differ in whitespace or key order, so its hash won't match what a peer computes from the live response.

## How a signed call actually works

You set this up once, on the peer entry — `fone peers add <alias> --auth private_key_jwt --signing-channel <your-channel-id> --jwks-pin <hash>`. From then on, `fone invoke <manifest> --peer <alias>` signs each assertion with your active key for that signing channel. The peer checks the signature against your served JWKS and confirms the document still matches the pin it recorded. If both hold, the call is authenticated; whether it's authorised is a separate question its relationship rules answer.

## What the failure codes are telling you

- `JWKS-PIN-MISMATCH`: the hash of the served JWKS no longer matches the pin your peer recorded. Either the keys changed, or the pin was taken from an exported file instead of the served bytes.
- `KEYS-MISSING`: the served JWKS route has no active key for the manifest's OpenAPI channel id. Usually the key was generated under a different channel id than the manifest advertises.
- `FEDERATED-UNKNOWN-ISS`: the issuer, audience, channel id, or peer record doesn't line up with what the receiver expects.
- `NO-RULE-MATCH`: the signature checked out, but no relationship rule maps the caller's principal to anything it's allowed to do. This is an authorisation gap, not an authentication one.

## Diagnostics

Work outward from your own key. Confirm the key exists, then confirm the live endpoint serves it and compute the hash a peer would actually pin, then check that your principal resolves to a relationship.

```shell
uv run fone keys list --channel <attendee-channel-id>
curl -fsS <public-url>/.well-known/jwks.json -o /tmp/served-jwks.json
shasum -a 256 /tmp/served-jwks.json
uv run fone relationships test "<person>" "workshop" "operator"
```

## Next

[[authentication-setup|Authentication Setup]]
