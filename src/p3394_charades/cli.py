"""Standalone ``charades`` CLI backed by Arena operations."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import sys
from pathlib import Path
from typing import Any, Literal, TextIO

from p3394.arena.client import (
    build_arena_operation_body,
    build_arena_operation_envelope,
    extract_arena_operation_body,
    operation_for_arena_command,
)
from p3394.cli.invoke_cmd import InvocationReport, _invoke_outbound_peer
from p3394.umf import UmfEnvelope

__all__ = [
    "build_charades_action_body",
    "build_charades_envelope",
    "build_charades_guess_body",
    "build_charades_prompt_body",
    "build_charades_referee_inbox_claim_body",
    "build_charades_referee_inbox_complete_body",
    "build_charades_referee_inbox_list_body",
    "build_charades_referee_inbox_read_body",
    "build_charades_summary_body",
    "main",
    "register",
    "render_charades_operation_output",
    "run",
    "send_charades_operation",
]

_FORM: Literal["m"] = "m"
_PROMPT_REF_PREFIX = "arena-private-payload:"


def main() -> None:  # pragma: no cover - console glue
    """Console-script entry point."""
    sys.exit(run(sys.argv[1:]))


def run(argv: list[str]) -> int:
    """Parse argv and dispatch the standalone Charades CLI."""
    parser = argparse.ArgumentParser(
        prog="charades",
        description="Charades Arena convenience CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")
    register(subparsers)

    args = parser.parse_args(argv)
    if getattr(args, "func", None) is None:
        parser.print_help()
        return 0
    return args.func(args)


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    """Register ``charades`` command groups."""
    arena = subparsers.add_parser("arena", help="Send Charades operations through an Arena peer.")
    arena_sub = arena.add_subparsers(dest="charades_arena_command", metavar="<subcommand>")
    arena.set_defaults(func=_arena_no_subcommand)

    prompt = arena_sub.add_parser("prompt", help="Read an authorized private actor prompt.")
    prompt.add_argument("arena_id", metavar="<arena-id>")
    prompt.add_argument("prompt_ref", metavar="<prompt-event-id-or-prompt-ref>")
    _add_arena_peer(prompt)
    prompt.add_argument("--lease", "--lease-id", required=True, dest="lease_id", metavar="LEASE")
    prompt.add_argument("--reason", default="charades actor prompt retrieval", metavar="TEXT")
    _add_output_flags(prompt)
    prompt.set_defaults(charades_command="charades_prompt", func=_dispatch)

    action = arena_sub.add_parser("act", help="Submit a private Charades actor action.")
    action.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(action)
    action.add_argument("--lease", "--lease-id", required=True, dest="lease_id", metavar="LEASE")
    action.add_argument("--action", required=True, metavar="TEXT")
    action.add_argument("--expected-state-version", type=int, default=None, metavar="N")
    action.add_argument("--observed-sequence", type=int, default=None, metavar="N")
    action.add_argument("--idempotency-key", default=None, metavar="KEY")
    action.add_argument("--command-id", default=None, metavar="ID")
    _add_output_flags(action)
    action.set_defaults(charades_command="charades_act", func=_dispatch)

    guess = arena_sub.add_parser("guess", help="Submit a private Charades guess.")
    guess.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(guess)
    guess.add_argument("--lease", "--lease-id", required=True, dest="lease_id", metavar="LEASE")
    guess.add_argument("--guess", required=True, metavar="TEXT")
    guess.add_argument("--guess-id", default=None, metavar="ID")
    guess.add_argument("--expected-state-version", type=int, default=None, metavar="N")
    guess.add_argument("--observed-sequence", type=int, default=None, metavar="N")
    guess.add_argument("--idempotency-key", default=None, metavar="KEY")
    guess.add_argument("--command-id", default=None, metavar="ID")
    _add_output_flags(guess)
    guess.set_defaults(charades_command="charades_guess", func=_dispatch)

    summary = arena_sub.add_parser("summary", help="Read the public-safe Charades summary.")
    summary.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(summary)
    _add_output_flags(summary)
    summary.set_defaults(charades_command="charades_summary", func=_dispatch)

    deliveries = arena_sub.add_parser("deliveries", help="Inspect Charades Arena deliveries.")
    deliveries.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(deliveries)
    deliveries.add_argument("--event-id", default=None, metavar="EVENT")
    deliveries.add_argument("--lease", "--lease-id", default=None, dest="lease_id", metavar="LEASE")
    deliveries.add_argument(
        "--status",
        choices=["pending", "delivered", "failed", "skipped"],
        default=None,
    )
    _add_output_flags(deliveries)
    deliveries.set_defaults(charades_command="charades_deliveries", func=_dispatch)

    referee = subparsers.add_parser("referee", help="Operate a Charades referee.")
    referee_sub = referee.add_subparsers(dest="charades_referee_command", metavar="<subcommand>")
    referee.set_defaults(func=_referee_no_subcommand)

    inbox = referee_sub.add_parser("inbox", help="Manage Charades referee inbox items.")
    inbox_sub = inbox.add_subparsers(dest="charades_referee_inbox_command", metavar="<action>")
    inbox.set_defaults(func=_referee_no_subcommand)

    inbox_list = inbox_sub.add_parser("list", help="List visible Charades referee inbox items.")
    inbox_list.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(inbox_list)
    inbox_list.add_argument(
        "--lease",
        "--lease-id",
        required=True,
        dest="lease_id",
        metavar="LEASE",
    )
    inbox_list.add_argument(
        "--status",
        choices=["pending", "claimed", "consumed", "skipped", "failed", "expired", "purged"],
        default=None,
    )
    inbox_list.add_argument("--limit", type=int, default=100, metavar="N")
    _add_output_flags(inbox_list)
    inbox_list.set_defaults(charades_command="list_inbox", func=_dispatch)

    inbox_claim = inbox_sub.add_parser("claim", help="Claim one Charades referee inbox item.")
    inbox_claim.add_argument("arena_id", metavar="<arena-id>")
    inbox_claim.add_argument("inbox_item_id", metavar="<inbox-item-id>")
    _add_arena_peer(inbox_claim)
    inbox_claim.add_argument(
        "--lease",
        "--lease-id",
        required=True,
        dest="lease_id",
        metavar="LEASE",
    )
    _add_output_flags(inbox_claim)
    inbox_claim.set_defaults(charades_command="claim_inbox", func=_dispatch)

    inbox_read = inbox_sub.add_parser("read", help="Read a claimed Charades inbox payload.")
    inbox_read.add_argument("arena_id", metavar="<arena-id>")
    inbox_read.add_argument("inbox_item_id", metavar="<inbox-item-id>")
    _add_arena_peer(inbox_read)
    inbox_read.add_argument(
        "--lease",
        "--lease-id",
        required=True,
        dest="lease_id",
        metavar="LEASE",
    )
    inbox_read.add_argument("--claim-token", required=True, metavar="TOKEN")
    inbox_read.add_argument("--reason", default=None, metavar="TEXT")
    _add_output_flags(inbox_read)
    inbox_read.set_defaults(charades_command="read_private_command", func=_dispatch)

    inbox_complete = inbox_sub.add_parser(
        "complete",
        help="Complete a claimed Charades inbox item.",
    )
    inbox_complete.add_argument("arena_id", metavar="<arena-id>")
    inbox_complete.add_argument("inbox_item_id", metavar="<inbox-item-id>")
    _add_arena_peer(inbox_complete)
    inbox_complete.add_argument(
        "--lease",
        "--lease-id",
        required=True,
        dest="lease_id",
        metavar="LEASE",
    )
    inbox_complete.add_argument("--claim-token", required=True, metavar="TOKEN")
    _add_output_flags(inbox_complete)
    inbox_complete.set_defaults(charades_command="complete_inbox", func=_dispatch)


def build_charades_prompt_body(
    *,
    arena_id: str,
    prompt_ref: str,
    lease_id: str,
    reason: str | None = None,
) -> dict[str, Any]:
    """Build the Arena read-private-payload body for a Charades actor prompt."""
    if prompt_ref.startswith(_PROMPT_REF_PREFIX):
        body: dict[str, Any] = {
            "arena_operation": "read_private_payload",
            "arena_id": arena_id,
            "payload_ref": prompt_ref,
            "lease_id": lease_id,
        }
        if reason is not None:
            body["reason"] = reason
        return body
    return build_arena_operation_body(
        arena_command="charades_prompt",
        arena_id=arena_id,
        event_id=prompt_ref,
        lease_id=lease_id,
        reason=reason,
        break_glass=False,
    )


def build_charades_action_body(
    *,
    arena_id: str,
    lease_id: str,
    action: str,
    expected_state_version: int | None = None,
    observed_sequence: int | None = None,
    idempotency_key: str | None = None,
    command_id: str | None = None,
) -> dict[str, Any]:
    """Build the Arena submit-private-command body for an actor action."""
    return build_arena_operation_body(
        arena_command="charades_act",
        arena_id=arena_id,
        lease_id=lease_id,
        action=action,
        expected_state_version=expected_state_version,
        observed_sequence=observed_sequence,
        idempotency_key=idempotency_key,
        command_id=command_id,
    )


def build_charades_guess_body(
    *,
    arena_id: str,
    lease_id: str,
    guess: str,
    guess_id: str | None = None,
    expected_state_version: int | None = None,
    observed_sequence: int | None = None,
    idempotency_key: str | None = None,
    command_id: str | None = None,
) -> dict[str, Any]:
    """Build the Arena submit-private-command body for a guess."""
    return build_arena_operation_body(
        arena_command="charades_guess",
        arena_id=arena_id,
        lease_id=lease_id,
        guess=guess,
        guess_id=guess_id,
        expected_state_version=expected_state_version,
        observed_sequence=observed_sequence,
        idempotency_key=idempotency_key,
        command_id=command_id,
    )


def build_charades_summary_body(*, arena_id: str) -> dict[str, Any]:
    """Build the Arena route body for a public-safe Charades summary."""
    return build_arena_operation_body(arena_command="charades_summary", arena_id=arena_id)


def build_charades_deliveries_body(
    *,
    arena_id: str,
    event_id: str | None = None,
    lease_id: str | None = None,
    status: str | None = None,
) -> dict[str, Any]:
    """Build the Arena deliveries body for Charades delivery inspection."""
    return build_arena_operation_body(
        arena_command="charades_deliveries",
        arena_id=arena_id,
        event_id=event_id,
        lease_id=lease_id,
        status=status,
    )


def build_charades_referee_inbox_list_body(
    *,
    arena_id: str,
    lease_id: str,
    status: str | None = None,
    limit: int | None = 100,
) -> dict[str, Any]:
    """Build the Arena list-inbox body for Charades referee processing."""
    return build_arena_operation_body(
        arena_command="list_inbox",
        arena_id=arena_id,
        lease_id=lease_id,
        application_id="charades",
        status=status,
        limit=limit,
    )


def build_charades_referee_inbox_claim_body(
    *,
    arena_id: str,
    lease_id: str,
    inbox_item_id: str,
) -> dict[str, Any]:
    """Build the Arena claim-inbox body for Charades referee processing."""
    return build_arena_operation_body(
        arena_command="claim_inbox",
        arena_id=arena_id,
        lease_id=lease_id,
        inbox_item_id=inbox_item_id,
    )


def build_charades_referee_inbox_read_body(
    *,
    arena_id: str,
    lease_id: str,
    inbox_item_id: str,
    claim_token: str,
    reason: str | None = None,
) -> dict[str, Any]:
    """Build the Arena read-private-command body for Charades referee processing."""
    return build_arena_operation_body(
        arena_command="read_private_command",
        arena_id=arena_id,
        lease_id=lease_id,
        inbox_item_id=inbox_item_id,
        claim_token=claim_token,
        reason=reason,
    )


def build_charades_referee_inbox_complete_body(
    *,
    arena_id: str,
    lease_id: str,
    inbox_item_id: str,
    claim_token: str,
) -> dict[str, Any]:
    """Build the Arena complete-inbox body for Charades referee processing."""
    return build_arena_operation_body(
        arena_command="complete_inbox",
        arena_id=arena_id,
        lease_id=lease_id,
        inbox_item_id=inbox_item_id,
        claim_token=claim_token,
        result_json={"outcome": "completed", "processor": "charades referee cli"},
    )


def build_charades_envelope(args: argparse.Namespace) -> UmfEnvelope:
    """Return the UMF request envelope for one standalone Charades CLI operation."""
    operation = operation_for_arena_command(args.charades_command)
    body = _body_from_args(args)
    return build_arena_operation_envelope(
        arena_peer=args.arena_peer,
        operation=operation,
        body=body,
        sender=getpass.getuser(),
    )


async def send_charades_operation(args: argparse.Namespace) -> int:
    """Build and send one Charades Arena operation envelope."""
    envelope = build_charades_envelope(args)
    report, exit_code = await _invoke_outbound_peer(
        envelope,
        peer_alias=args.arena_peer,
        channel_id=getattr(args, "channel", None),
        manifest_path=Path("<charades-cli>"),
        form=_FORM,
    )
    output = render_charades_operation_output(report, json=bool(getattr(args, "json", False)))
    stream = sys.stderr if report.error_envelope is not None else sys.stdout
    print(output, end="", file=stream)
    return exit_code


def render_charades_operation_output(report: InvocationReport, *, json: bool = False) -> str:
    """Render a Charades Arena operation response."""
    body = extract_arena_operation_body(report)
    if json:
        return _json_dump(body)
    return _human_output(body)


def _body_from_args(args: argparse.Namespace) -> dict[str, Any]:
    command = args.charades_command
    if command == "charades_prompt":
        return build_charades_prompt_body(
            arena_id=args.arena_id,
            prompt_ref=args.prompt_ref,
            lease_id=args.lease_id,
            reason=getattr(args, "reason", None),
        )
    if command == "charades_act":
        return build_charades_action_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            action=args.action,
            expected_state_version=getattr(args, "expected_state_version", None),
            observed_sequence=getattr(args, "observed_sequence", None),
            idempotency_key=getattr(args, "idempotency_key", None),
            command_id=getattr(args, "command_id", None),
        )
    if command == "charades_guess":
        return build_charades_guess_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            guess=args.guess,
            guess_id=getattr(args, "guess_id", None),
            expected_state_version=getattr(args, "expected_state_version", None),
            observed_sequence=getattr(args, "observed_sequence", None),
            idempotency_key=getattr(args, "idempotency_key", None),
            command_id=getattr(args, "command_id", None),
        )
    if command == "charades_summary":
        return build_charades_summary_body(arena_id=args.arena_id)
    if command == "charades_deliveries":
        return build_charades_deliveries_body(
            arena_id=args.arena_id,
            event_id=getattr(args, "event_id", None),
            lease_id=getattr(args, "lease_id", None),
            status=getattr(args, "status", None),
        )
    if command == "list_inbox":
        return build_charades_referee_inbox_list_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            status=getattr(args, "status", None),
            limit=getattr(args, "limit", None),
        )
    if command == "claim_inbox":
        return build_charades_referee_inbox_claim_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            inbox_item_id=args.inbox_item_id,
        )
    if command == "read_private_command":
        return build_charades_referee_inbox_read_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            inbox_item_id=args.inbox_item_id,
            claim_token=args.claim_token,
            reason=getattr(args, "reason", None),
        )
    if command == "complete_inbox":
        return build_charades_referee_inbox_complete_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            inbox_item_id=args.inbox_item_id,
            claim_token=args.claim_token,
        )
    raise SystemExit(f"charades arena: unsupported command {command!r}")


def _dispatch(args: argparse.Namespace) -> int:
    return asyncio.run(send_charades_operation(args))


def _arena_no_subcommand(args: argparse.Namespace) -> int:
    del args
    print("charades arena: a subcommand is required. Run 'charades arena --help'.", file=sys.stderr)
    return 2


def _referee_no_subcommand(args: argparse.Namespace) -> int:
    del args
    print(
        "charades referee: a subcommand is required. Run 'charades referee --help'.",
        file=sys.stderr,
    )
    return 2


def _add_arena_peer(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--arena-peer",
        required=True,
        metavar="ALIAS",
        help="Peer alias for the Arena service.",
    )
    parser.add_argument(
        "--channel",
        default=None,
        metavar="ID",
        help="Optional channel id for the Arena peer.",
    )


def _add_output_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Print stable JSON output.",
    )


def _human_output(body: object) -> str:
    if isinstance(body, dict):
        private_payload = body.get("private_payload")
        if isinstance(private_payload, dict) and isinstance(private_payload.get("prompt"), str):
            return f"{private_payload['prompt']}\n"
        receipt = body.get("receipt")
        if isinstance(receipt, dict) and isinstance(receipt.get("status"), str):
            detail = receipt.get("idempotency_key") or receipt.get("command_id")
            suffix = f" {detail}" if isinstance(detail, str) else ""
            return f"charades action: {receipt['status']}{suffix}\n"
    if isinstance(body, str):
        return f"{body}\n"
    return _json_dump(body)


def _json_dump(body: object) -> str:
    return json.dumps(body, indent=2, sort_keys=True) + "\n"


def _print_json(body: object, *, stream: TextIO = sys.stdout) -> None:
    print(_json_dump(body), end="", file=stream)
