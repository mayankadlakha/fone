"""``fone`` operator-loop verbs (Phase 11 §6).

Each module under this package registers one or more subcommands onto the
top-level ``fone`` argparse dispatcher (wired in ``p3394.cli.main``).

Plan: plan/phase-11-operator-loop.md §4 / §6.
"""

from __future__ import annotations

from p3394.cli.operator.available_cmd import register as register_available
from p3394.cli.operator.discover_cmd import register as register_discover
from p3394.cli.operator.lifecycle_cmd import register as register_lifecycle
from p3394.cli.operator.manifest_cmd import register as register_operator_manifest
from p3394.cli.operator.reply_cmd import register as register_reply

__all__ = [
    "register_available",
    "register_discover",
    "register_lifecycle",
    "register_operator_manifest",
    "register_reply",
]
