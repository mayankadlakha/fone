"""Gated real-transport Charades workshop demo scaffold."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RealTransportConfig:
    arena_peer: str
    arena_id: str
    actor_lease_id: str
    guesser_lease_id: str
    prompt_event_id: str
    guess_text: str


REQUIRED_ENV = {
    "P3394_CHARADES_ARENA_PEER": "arena_peer",
    "P3394_CHARADES_ARENA_ID": "arena_id",
    "P3394_CHARADES_ACTOR_LEASE_ID": "actor_lease_id",
    "P3394_CHARADES_GUESSER_LEASE_ID": "guesser_lease_id",
    "P3394_CHARADES_PROMPT_EVENT_ID": "prompt_event_id",
}


def load_real_transport_config() -> RealTransportConfig | None:
    """Return adapter config only when the real demo is explicitly enabled."""

    if os.environ.get("P3394_CHARADES_REAL_TRANSPORT") != "1":
        return None
    values = {
        field: os.environ.get(env_name, "").strip() for env_name, field in REQUIRED_ENV.items()
    }
    values["guess_text"] = os.environ.get("P3394_CHARADES_GUESS_TEXT", "typing on a laptop")
    if any(not value for value in values.values()):
        return None
    return RealTransportConfig(**values)


def build_real_transport_commands(config: RealTransportConfig) -> list[list[str]]:
    """Return the CLI commands the gated demo will run against a real adapter."""

    return [
        [
            "fone",
            "arena",
            "receive",
            config.arena_id,
            "--arena-peer",
            config.arena_peer,
            "--lease-id",
            config.actor_lease_id,
            "--json",
        ],
        [
            "charades",
            "arena",
            "prompt",
            config.arena_id,
            config.prompt_event_id,
            "--arena-peer",
            config.arena_peer,
            "--lease",
            config.actor_lease_id,
            "--json",
        ],
        [
            "charades",
            "arena",
            "guess",
            config.arena_id,
            "--arena-peer",
            config.arena_peer,
            "--lease",
            config.guesser_lease_id,
            "--guess",
            config.guess_text,
            "--json",
        ],
        [
            "charades",
            "arena",
            "deliveries",
            config.arena_id,
            "--arena-peer",
            config.arena_peer,
            "--json",
        ],
        [
            "charades",
            "arena",
            "summary",
            config.arena_id,
            "--arena-peer",
            config.arena_peer,
            "--json",
        ],
    ]


def run_real_transport_demo(config: RealTransportConfig) -> dict[str, Any]:
    """Run the configured real CLI transport sequence."""

    results = []
    for command in build_real_transport_commands(config):
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        results.append(
            {
                "command": command,
                "returncode": completed.returncode,
                "stdout": completed.stdout,
                "stderr": completed.stderr,
            }
        )
        if completed.returncode != 0:
            break
    return {"results": results}


def main() -> int:
    config = load_real_transport_config()
    if config is None:
        print(
            "SKIP: set P3394_CHARADES_REAL_TRANSPORT=1 and the P3394_CHARADES_* "
            "adapter variables to run the real Charades transport demo."
        )
        return 0
    print(json.dumps(run_real_transport_demo(config), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
