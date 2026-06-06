# Wrap-Up & Cleanup

Shut the front door before you turn off the lights: close public access first, then stop the local process, then decide what's worth keeping.

## Purpose

For the last few hours your agent has been reachable from anywhere — a public URL, a signing key, peers who trust your fingerprint. That openness was the point during the workshop, and a liability once you walk away. The risk isn't dramatic: it's a forgotten public URL that keeps answering for someone else's machine later, or a stale fingerprint a peer still trusts. Closing down on purpose is the difference between ending the day cleanly and leaving a loose end live on the internet.

Work in that order — public access first, local process second, stored state last — so there's never a moment where your agent is reachable but you've stopped watching it.

## What you'll do

- Take your agent off the public internet by making the forwarded port private or stopping the Codespace.
- Stop the local agent process that was answering on `http://127.0.0.1:8080`.
- Confirm your public URL no longer serves your manifest or keys.
- Look over your keys, peers, logs, and transcripts before deleting anything you might still want.
- Set your Agent Register row to a clear final status so the room knows you've signed off.

## Commands

Close the public door first. In Codespaces, open the Ports panel and switch the forwarded port `8080` back to Private, or stop the Codespace entirely from GitHub. That alone takes you off the public internet. Then stop the agent itself with `Ctrl-C` in the terminal it's running in.

Confirm the local process is actually down — a stopped terminal should mean a refused connection.

```shell
# A refused connection here means your agent has stopped.
curl -fsS http://127.0.0.1:8080/.well-known/p3394-manifest || echo "local agent stopped"
```

If you used the cloudflared fallback to get a public URL, stop that terminal with `Ctrl-C` as well — otherwise the tunnel stays open even after your agent is gone.

If you joined the Arena, leave it on your own only when the facilitator asks attendees to do so; usually the host closes the room for everyone at once.

```shell
# Only when the facilitator asks attendees to leave themselves.
uv run fone arena leave <activity-room-id> --arena-peer workshop-arena --peer <your-agent-alias>
```

Hold off on deleting private keys or peer wallet files while the event is still live and you might pair again.

Key regeneration breaks existing trust. If you regenerate keys after publishing a fingerprint, every peer and the Arena will have to re-pin your new served keys before they'll trust you again.

## Verify

- Your Codespaces port `8080` reads Private, or the Codespace is stopped.
- Your public manifest URL and keys URL no longer answer — unless you've chosen on purpose to keep the agent running.
- Your Agent Register row shows `offline`, unless the facilitator asked you to leave it as `arena` or another live status.
- The only logs or transcripts you've kept are ones you're comfortable holding onto, redacted where they need to be.

That's the loop closed. You stood up an agent, gave it a public identity, proved that identity to a stranger, joined a room full of them, and then took it all down cleanly — the full life of an interoperable agent, start to finish, in an afternoon. The pieces you used today are the same ones that run between organisations in earnest; you've now done by hand what most people only read about. Nicely done.

## Next

[[feedback-survey|Feedback Survey]] [[troubleshooting|Troubleshooting]] [[glossary|Glossary]] [[concepts|Concepts]]
