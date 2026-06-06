# Agent Setup

Choose the assistant that will sit beside you for the rest of the workshop, get it authenticated, and prove it can reach the workspace.

## Purpose

Every page from here on asks you to run `fone` commands, edit files, and check output. You want a steady interface for all of that — not a different tool on every step.

There are two paths, and they are fully interchangeable. Both touch the same repository, the same manifest, the same local URL, and the same signing keys. The only difference is which assistant talks you through it:

- Coding assistant — Cursor, Claude Code, or Codex. All three are pre-installed in your Codespace.
- `ws-agent` — a small agent that lives in this repository. Give it a model API key and it can read your files and run workshop commands for you.

For many attendees this choice is already made. If you have a coding agent subscription (Cursor Pro, Claude Max/Team, or ChatGPT Pro/Team), use the Coding Assistant path — your subscription covers the model calls. If you have a model API key but no coding agent subscription, use the `ws-agent` path — it calls the model directly through the API.

### Workspace agent versus coding assistant

`ws-agent` is a small agent that lives in this repository: give it a model API key and it can read your files and run the workshop's allowed commands for you, narrating what it does. A coding assistant is an outside tool you already trust -- your editor's assistant or a terminal one. Either way the commands underneath are identical; you're only choosing which assistant sits beside you while you run them.

## What you'll do

- Pick the agent interface you'll carry through the rest of the workshop.
- Authenticate it — sign in through the vendor flow for a coding assistant, or supply a model API key for `ws-agent`.
- Run a verification command to prove it can reach the workspace before you rely on it for real work.

## Commands

### Coding Assistant

Cursor, Claude Code, and Codex are pre-installed in the Codespace. Pick the assistant that matches your subscription, verify it answers on the CLI, and sign in through its authentication flow.

If you use a different coding agent (Windsurf, Aider, etc.) you'll need to install it yourself. The workshop doesn't assume any agent-specific features — any tool that can read files in the workspace and run shell commands will work.
Cursor

Cursor runs as the Codespace editor itself. Confirm the CLI is available and then sign in:

```shell
cursor-agent --version
```

Open the Cursor command palette (Ctrl+Shift+P / ⌘+Shift+P) and run Cursor: Log In. Follow the browser flow to authenticate with your Cursor account. When you return to the editor, the status bar confirms the sign-in.
Claude Code

Verify the CLI is installed and then launch the authentication flow:

```shell
claude --version
claude
```

The first launch opens a browser window to sign in with your Anthropic account. Follow the prompts and return to the terminal — Claude Code prints a confirmation when it is ready.
Codex

Verify the CLI is installed and then sign in:

```shell
codex --version
codex
```

The first launch opens a browser window to sign in with your OpenAI account. Follow the prompts and return to the terminal — Codex prints a confirmation when it is ready.
Working with your assistant

Whichever assistant you chose, confirm the `fone` CLI it will be calling actually answers:

```shell
uv run fone version
```

From here on, use the workshop pages as a checklist. For each page, ask your assistant to:

- Inspect the current page and explain the next command in plain language.
- Make only the requested file edits — nothing extra.
- Stop after each verify step so you can compare the result with the page.

Keep credentials where they belong. Don't paste API keys, session tokens, or secrets into Discord, the Agent Register, prompts, or any file in the repo.

### Workspace agent: `ws-agent`

Take this path to let the repository's own agent run the workshop for you. It needs a model API key to wake up.

Which key depends on the model. An OpenAI model wants `OPENAI_API_KEY`; an Anthropic model wants `ANTHROPIC_API_KEY`. `ws-agent` reads it from the project `.env` file or your shell environment. Put your key in the secret location the facilitator names for this event — never in a committed file.

```shell
# Set the key for the model ws-agent uses (e.g. OPENAI_API_KEY),
# in the facilitator-designated secret location — not a committed file.

# Then let ws-agent check its own setup end to end.
uv run ws-agent doctor
```

`doctor` walks the whole chain — config, model, key, tools — and tells you in plain terms whether the agent is ready.

Once it passes, use `ws-agent` as a guided terminal partner: give it the current workshop page, ask it to run a section at a time, and have it show you the command output before you move on.
Switching to Anthropic

The default model is OpenAI. To use Anthropic Sonnet 4.6 instead, set `ws_agent.model` in `.p3394/config.yaml` and provide `ANTHROPIC_API_KEY` in the facilitator-designated secret location:

```yaml
ws_agent:
  model: claude-sonnet-4-6
```

Then rerun `doctor` and confirm it reports the Anthropic provider:

```shell
uv run ws-agent doctor
```

## Verify

- You have picked an agent interface to carry through the rest of the workshop.
- If you chose a coding assistant: its CLI responds to `--version`, you have completed the sign-in flow, and `uv run fone version` prints a version string.
- If you chose `ws-agent`: `uv run ws-agent doctor` ends with `status: ok`, and the secret line reads `present`, not `missing`.

## Next

[[generic-manifest|Simple Manifest]]
