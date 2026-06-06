# Advanced Manifest Reference

Reach for this once your single-channel agent validates, serves, pairs, and joins — then you're ready to grow the manifest deliberately.

None of this is needed to finish the workshop. The single-channel manifest carries you all the way through. Come here when the base path works and you want to extend it without breaking the alignment that made it work.

## Why one channel first

The required path keeps everything to a single OpenAPI channel for a reason: the channel id, URL, key id, peer audience, and JWKS route all have to agree, and one channel means one set of values to keep aligned. Get that round trip working end to end before you add anything that multiplies it.

## Capabilities: what your agent offers

A capability declares an operation your agent can perform and the schema each call expects. One simple capability is enough to prove interop — keep it that way until you can validate, serve, expose, and invoke it cleanly. Adding operations before the round trip works just gives you more places for a mismatch to hide.

## Conformance levels: how far to grow

Level 1 keeps the agent surface small enough to land a first interop pass quickly. Once that base is stable, moving toward Level 2 lets you add richer capability metadata, stricter semantic blocks, more channels, or deeper relationship policy. Treat it as a direction to grow in, not a box to tick on day one.

## Adding channels later

Multiple channels are perfectly valid P3394 design, but each one is another set of values peers must pin and address correctly. The practical cost shows up at the command line: once a manifest carries more than one peer channel, many `fone` commands need an explicit `--channel` to know which one you mean.

## Writing relationship rules that scale

Rules are evaluated in order, so the narrow ones have to come first. Match a specific partner's person before any broad catch-all, or the catch-all will swallow the match you wanted. Leave a comment on each rule so that tearing them down after the workshop is a matter of reading, not guessing.

## Revalidate before you reshare

Any time you change the manifest, validate it strictly before you hand the URL back out. Strict mode promotes warnings to failures, so a clean run here means a peer reading your manifest won't trip over something you'd have shrugged off.

```shell
uv run fone manifest validate <path-to-workshop-manifest.yaml> --strict
```

## Next

[[generic-manifest|Simple Manifest]]
