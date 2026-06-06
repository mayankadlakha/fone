# Agent Interoperability Workshop

## Start Here

Open the workshop guide in your browser:

[Open the workshop guide](https://agent-melb.github.io/fone/workshop/dist/)

If the link does not open from your editor, open this file directly:

```text
workshop/dist/index.html
```

The guide is the source of truth for the workshop. Follow it from the first
page, and use this repository only when the guide asks you to run a command or
edit a file.

## What Is In This Repository

This attendee copy contains the workshop guide, starter examples, and the
prototype CLI used by the exercises. Most setup, command-by-command steps, and
troubleshooting notes are in the guide rather than in this README.

Useful entry points:

- `workshop/dist/index.html` - the attendee guide.
- `examples/workshop_agent/` - starter agent files.
- `examples/workshop_ping/` - simple connectivity example.
- `examples/charades_workshop/` and `examples/debate_workshop/` - arena
  workshop examples.

## Background

**Unofficial P3394 interoperability prototype** - this repository contains an
individual, experimental Python package and CLI for exploring agent-to-agent
interoperability patterns in the context of the IEEE P3394
standards-development effort.

This project is not an IEEE, IEEE SA, Artificial Intelligence Standards
Committee, or Working Group product. It is not a canonical or reference
implementation, does not provide an official interpretation of any IEEE draft
or standard, and should not be used as evidence of conformance.

The implementation reflects the maintainers' current, non-authoritative
understanding of selected concepts under discussion in draft work, which may
change through the IEEE consensus process. This repository does not reproduce
or distribute IEEE draft-standard text or other controlled IEEE materials.
Terms, APIs, examples, and tests are provided solely for experimentation,
interoperability exploration, and implementation feedback.

The package includes Python APIs, a CLI, transport-adapter experiments,
example agents, and a project-local test harness. Two illustrative agents
(`finance-analyst` and `supplier-researcher`) are included to exercise sample
workflows. Test results describe only this prototype's behavior against its
own test cases; they do not establish IEEE conformance. Feedback from
workshops or demonstrations is welcome as implementation feedback and should
be submitted through the applicable IEEE standards-development process if it
is intended for consideration in the draft.
