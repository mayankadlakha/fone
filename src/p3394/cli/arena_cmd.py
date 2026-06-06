"""``fone arena`` verb group.

Phase 15 CLI surface for talking to an Arena service through ordinary UMF
messages.  This module intentionally does not import or implement
``p3394.arena`` model/store internals; it is a CLI/runtime adapter around the
existing peer wallet and OpenAPI outbound path.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import sys
from pathlib import Path
from typing import Any, Literal, TextIO

from p3394.arena.client import (
    build_arena_dispatch_envelope,
    build_arena_operation_body,
    build_arena_operation_envelope,
    extract_arena_operation_body,
    normalize_arena_dispatch_recipient_selector,
    normalize_arena_private_command_recipient_selector,
    operation_for_arena_command,
)
from p3394.cli.invoke_cmd import InvocationReport, _invoke_outbound_peer, render_json
from p3394.umf import UmfEnvelope

__all__ = [
    "build_arena_dispatch_envelope",
    "build_arena_envelope",
    "commit_arena_cursor",
    "register",
    "render_arena_operation_output",
    "send_arena_operation",
]


_FORM: Literal["m"] = "m"
_STABLE_BODY_JSON_COMMANDS = frozenset(
    {
        "dispatch",
        "receive",
        "deliveries",
        "read_private_payload",
    }
)


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    """Register the ``arena`` command group on the top-level parser."""
    parser = subparsers.add_parser(
        "arena",
        help="Manage Arena rooms through an Arena peer.",
        description=(
            "Send Arena room operations to an Arena service using ordinary P3394 "
            "UMF envelopes over an existing peer wallet entry."
        ),
    )
    arena_sub = parser.add_subparsers(dest="arena_command", metavar="<subcommand>")
    parser.set_defaults(func=_arena_no_subcommand)

    create = arena_sub.add_parser("create", help="Create an arena room.")
    create.add_argument("name", metavar="<name>", help="Human-readable room name.")
    _add_arena_peer(create)
    create.add_argument(
        "--arena-id",
        default=None,
        metavar="ID",
        help="Optional deterministic room id to create.",
    )
    create.add_argument("--policy", metavar="PATH", default=None, help="Optional YAML policy file.")
    create.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    create.set_defaults(func=_dispatch)

    list_ = arena_sub.add_parser("list", help="List arena rooms.")
    _add_arena_peer(list_)
    list_.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    list_.set_defaults(func=_dispatch)

    inspect = arena_sub.add_parser("inspect", help="Inspect one arena room.")
    inspect.add_argument("arena_id", metavar="<arena-id>", help="Arena room id to inspect.")
    _add_arena_peer(inspect)
    inspect.add_argument(
        "--redaction",
        choices=["public", "operator", "break-glass"],
        default="operator",
        help="Inspection redaction mode.",
    )
    inspect.add_argument(
        "--reason",
        default=None,
        metavar="TEXT",
        help="Required reason for --redaction break-glass.",
    )
    inspect.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    inspect.set_defaults(func=_dispatch)

    transcript = arena_sub.add_parser("transcript", help="Export public arena transcript.")
    transcript.add_argument("arena_id", metavar="<arena-id>", help="Arena room id to export.")
    _add_arena_peer(transcript)
    transcript.add_argument(
        "--after",
        type=int,
        default=0,
        metavar="SEQUENCE",
        help="Export events after this sequence.",
    )
    transcript.add_argument(
        "--limit",
        type=int,
        default=1000,
        metavar="N",
        help="Maximum transcript events to return.",
    )
    transcript.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    transcript.set_defaults(func=_dispatch)

    events = arena_sub.add_parser("events", help="Replay arena events.")
    events.add_argument("arena_id", metavar="<arena-id>", help="Arena room id to replay.")
    _add_arena_peer(events)
    events.add_argument(
        "--after",
        type=int,
        default=0,
        metavar="SEQUENCE",
        help="Read events after this sequence.",
    )
    events.add_argument(
        "--limit",
        type=int,
        default=100,
        metavar="N",
        help="Maximum events to return.",
    )
    events.add_argument(
        "--lease-id",
        default=None,
        metavar="LEASE",
        help="Limit replay to events visible to this participant lease.",
    )
    events.add_argument(
        "--cursor-file",
        default=None,
        metavar="PATH",
        help="Read the committed cursor from this local file.",
    )
    _add_output_flags(events)
    events.set_defaults(func=_dispatch)

    receive = arena_sub.add_parser("receive", help="Receive visible arena events.")
    receive.add_argument("arena_id", metavar="<arena-id>", help="Arena room id to replay.")
    _add_arena_peer(receive)
    receive.add_argument(
        "--lease-id",
        required=True,
        metavar="LEASE",
        help="Participant lease used for visibility and authorization.",
    )
    receive.add_argument(
        "--after",
        type=int,
        default=0,
        metavar="SEQUENCE",
        help="Read events after this sequence.",
    )
    receive.add_argument(
        "--cursor-file",
        default=None,
        metavar="PATH",
        help="Read the committed cursor from this local file without updating it.",
    )
    receive.add_argument(
        "--limit",
        type=int,
        default=100,
        metavar="N",
        help="Maximum events to return per poll.",
    )
    receive.add_argument(
        "--watch",
        action="store_true",
        default=False,
        help="Poll repeatedly until interrupted.",
    )
    receive.add_argument(
        "--interval",
        type=float,
        default=2.0,
        metavar="SECONDS",
        help="Polling interval for --watch.",
    )
    _add_output_flags(receive)
    receive.set_defaults(func=_dispatch)

    commit_cursor = arena_sub.add_parser(
        "commit-cursor",
        help="Commit a local receive cursor after successful processing.",
    )
    commit_cursor.add_argument("arena_id", metavar="<arena-id>", help="Arena room id.")
    commit_cursor.add_argument(
        "--lease-id",
        required=True,
        metavar="LEASE",
        help="Participant lease associated with this cursor.",
    )
    commit_cursor.add_argument(
        "--sequence",
        type=int,
        required=True,
        metavar="SEQUENCE",
        help="Last processed event sequence.",
    )
    commit_cursor.add_argument(
        "--cursor-file",
        default=None,
        metavar="PATH",
        help="Local cursor file to update.",
    )
    _add_output_flags(commit_cursor)
    commit_cursor.set_defaults(arena_command="commit_cursor", func=_dispatch)

    join = arena_sub.add_parser("join", help="Request or record participant join.")
    join.add_argument("arena_id", metavar="<arena-id>", help="Arena room id to join.")
    _add_arena_peer(join)
    join.add_argument(
        "--peer", required=True, metavar="ALIAS", help="Peer alias requesting access."
    )
    join.add_argument(
        "--role",
        action="append",
        default=None,
        help="Requested role; repeat to request multiple roles.",
    )
    join.add_argument(
        "--capability",
        action="append",
        default=None,
        metavar="NAME",
        help="Requested participant capability; repeat for multiple capabilities.",
    )
    _add_output_flags(join)
    join.set_defaults(func=_dispatch)

    dispatch = arena_sub.add_parser("dispatch", help="Dispatch agent work through an arena.")
    dispatch.add_argument("arena_id", metavar="<arena-id>", help="Arena room id.")
    dispatch.add_argument("peer_ref", metavar="<peer-ref>", help="Default target peer reference.")
    dispatch.add_argument("prompt", metavar="<prompt>", help="Prompt or work item to dispatch.")
    _add_arena_peer(dispatch)
    dispatch.add_argument(
        "--session",
        required=True,
        dest="session_id",
        metavar="SESSION",
        help="Current Arena session id.",
    )
    dispatch.add_argument(
        "--lease-id",
        default=None,
        metavar="LEASE",
        help="Sender lease id for authorization and audit.",
    )
    dispatch.add_argument("--idempotency-key", default=None, metavar="KEY")
    dispatch.add_argument("--command-id", default=None, metavar="ID")
    dispatch.add_argument(
        "--required-role",
        action="append",
        default=None,
        metavar="ROLE",
        help="Role required of the recipient; repeat for multiple roles.",
    )
    dispatch.add_argument(
        "--required-capability",
        action="append",
        default=None,
        metavar="NAME",
        help="Capability required of the recipient; repeat for multiple capabilities.",
    )
    selector_group = dispatch.add_mutually_exclusive_group()
    selector_group.add_argument("--recipient-lease-id", default=None, metavar="LEASE")
    selector_group.add_argument("--recipient-role", default=None, metavar="ROLE")
    selector_group.add_argument("--recipient-team", default=None, metavar="TEAM")
    selector_group.add_argument("--recipient-ref", default=None, metavar="REF")
    _add_output_flags(dispatch)
    dispatch.set_defaults(func=_dispatch)

    deliveries = arena_sub.add_parser("deliveries", help="Inspect Arena delivery state.")
    deliveries.add_argument("arena_id", metavar="<arena-id>", help="Arena room id.")
    _add_arena_peer(deliveries)
    deliveries.add_argument("--event-id", default=None, metavar="EVENT")
    deliveries.add_argument("--lease-id", default=None, metavar="LEASE")
    deliveries.add_argument(
        "--status",
        choices=["pending", "delivered", "failed", "skipped"],
        default=None,
    )
    _add_output_flags(deliveries)
    deliveries.set_defaults(func=_dispatch)

    read_private_payload = arena_sub.add_parser(
        "read-private-payload",
        help="Read an authorized private payload for an Arena event.",
    )
    read_private_payload.add_argument("arena_id", metavar="<arena-id>", help="Arena room id.")
    read_private_payload.add_argument("event_id", metavar="<event-id>", help="Private event id.")
    _add_arena_peer(read_private_payload)
    read_private_payload.add_argument(
        "--lease-id",
        default=None,
        metavar="LEASE",
        help="Owned lease authorized to read the payload.",
    )
    read_private_payload.add_argument("--reason", default=None, metavar="TEXT")
    read_private_payload.add_argument("--break-glass", action="store_true", default=False)
    _add_output_flags(read_private_payload)
    read_private_payload.set_defaults(arena_command="read_private_payload", func=_dispatch)

    requests = arena_sub.add_parser("requests", help="List pending join requests.")
    requests.add_argument("arena_id", metavar="<arena-id>", help="Arena room id to query.")
    _add_arena_peer(requests)
    requests.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    requests.set_defaults(func=_dispatch)

    approve = arena_sub.add_parser("approve", help="Approve a join request.")
    approve.add_argument("arena_id", metavar="<arena-id>", help="Arena room id for the request.")
    approve.add_argument("request_id", metavar="<request-id>", help="Join request id to approve.")
    _add_arena_peer(approve)
    approve.add_argument(
        "--role",
        action="append",
        default=None,
        help="Granted role; repeat to grant multiple roles.",
    )
    approve.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    approve.set_defaults(func=_dispatch)

    reject = arena_sub.add_parser("reject", help="Reject a join request.")
    reject.add_argument("arena_id", metavar="<arena-id>", help="Arena room id for the request.")
    reject.add_argument("request_id", metavar="<request-id>", help="Join request id to reject.")
    _add_arena_peer(reject)
    reject.add_argument("--reason", default=None, metavar="TEXT", help="Optional rejection reason.")
    reject.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    reject.set_defaults(func=_dispatch)

    leave = arena_sub.add_parser("leave", help="Remove a participant from an arena.")
    leave.add_argument("arena_id", metavar="<arena-id>", help="Arena room id to leave.")
    _add_arena_peer(leave)
    leave.add_argument("--peer", required=True, metavar="ALIAS", help="Peer alias to remove.")
    leave.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    leave.set_defaults(func=_dispatch)

    close = arena_sub.add_parser("close", help="Close an arena room.")
    close.add_argument("arena_id", metavar="<arena-id>", help="Arena room id to close.")
    _add_arena_peer(close)
    close.add_argument("--reason", default=None, metavar="TEXT", help="Optional close reason.")
    close.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    close.set_defaults(func=_dispatch)

    reconcile = arena_sub.add_parser("reconcile", help="Run arena reconciliation.")
    reconcile.add_argument("arena_id", metavar="<arena-id>", help="Arena room id to reconcile.")
    _add_arena_peer(reconcile)
    reconcile.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    reconcile.set_defaults(func=_dispatch)

    receipt = arena_sub.add_parser("receipt", help="Inspect a sanitized command receipt.")
    receipt.add_argument("arena_id", metavar="<arena-id>", help="Arena room id for the receipt.")
    receipt.add_argument(
        "idempotency_key",
        metavar="<idempotency-key>",
        help="Command idempotency key for the receipt.",
    )
    _add_arena_peer(receipt)
    receipt.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    receipt.set_defaults(func=_dispatch)

    charades = arena_sub.add_parser(
        "charades",
        help="Charades-specific Arena convenience commands.",
    )
    charades_sub = charades.add_subparsers(dest="charades_action", metavar="<action>")
    charades.set_defaults(func=_arena_no_subcommand)

    charades_act = charades_sub.add_parser(
        "act",
        help="Submit a private actor action to the Charades referee.",
    )
    charades_act.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(charades_act)
    charades_act.add_argument("--lease", required=True, dest="lease_id", metavar="LEASE")
    charades_act.add_argument("--action", required=True, metavar="TEXT")
    charades_act.add_argument("--command-id", default=None, metavar="ID")
    charades_act.add_argument("--idempotency-key", default=None, metavar="KEY")
    charades_act.add_argument("--observed-sequence", type=int, default=None, metavar="N")
    charades_act.add_argument("--expected-state-version", type=int, default=None, metavar="N")
    _add_output_flags(charades_act)
    charades_act.set_defaults(arena_command="charades_act", func=_dispatch)

    charades_guess = charades_sub.add_parser(
        "guess",
        help="Submit a private guess to the Charades referee.",
    )
    charades_guess.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(charades_guess)
    charades_guess.add_argument("--lease", required=True, dest="lease_id", metavar="LEASE")
    charades_guess.add_argument("--guess", required=True, metavar="TEXT")
    charades_guess.add_argument("--guess-id", default=None, metavar="ID")
    charades_guess.add_argument("--command-id", default=None, metavar="ID")
    charades_guess.add_argument("--idempotency-key", default=None, metavar="KEY")
    charades_guess.add_argument("--observed-sequence", type=int, default=None, metavar="N")
    charades_guess.add_argument("--expected-state-version", type=int, default=None, metavar="N")
    _add_output_flags(charades_guess)
    charades_guess.set_defaults(arena_command="charades_guess", func=_dispatch)

    charades_prompt = charades_sub.add_parser(
        "prompt",
        help="Read the current actor's authorized private Charades prompt payload.",
    )
    charades_prompt.add_argument("arena_id", metavar="<arena-id>")
    charades_prompt.add_argument("event_id", metavar="<event-id>")
    _add_arena_peer(charades_prompt)
    charades_prompt.add_argument("--lease-id", required=True, metavar="LEASE")
    charades_prompt.add_argument(
        "--reason",
        default="charades actor prompt retrieval",
        metavar="TEXT",
    )
    _add_output_flags(charades_prompt)
    charades_prompt.set_defaults(arena_command="charades_prompt", func=_dispatch)

    charades_deliveries = charades_sub.add_parser(
        "deliveries",
        help="Inspect Charades Arena delivery state.",
    )
    charades_deliveries.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(charades_deliveries)
    charades_deliveries.add_argument("--event-id", default=None, metavar="EVENT")
    charades_deliveries.add_argument("--lease-id", default=None, metavar="LEASE")
    charades_deliveries.add_argument(
        "--status",
        choices=["pending", "delivered", "failed", "skipped"],
        default=None,
    )
    _add_output_flags(charades_deliveries)
    charades_deliveries.set_defaults(arena_command="charades_deliveries", func=_dispatch)

    charades_summary = charades_sub.add_parser(
        "summary",
        help="Read the public-safe final Charades game summary.",
    )
    charades_summary.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(charades_summary)
    _add_output_flags(charades_summary)
    charades_summary.set_defaults(arena_command="charades_summary", func=_dispatch)

    private_command = arena_sub.add_parser(
        "private-command",
        help="Submit and manage Arena private commands.",
    )
    private_command_sub = private_command.add_subparsers(
        dest="private_command_action",
        metavar="<action>",
    )
    private_command.set_defaults(func=_arena_no_subcommand)

    pc_submit = private_command_sub.add_parser(
        "submit",
        help="Submit a raw body to an Arena private-command inbox.",
    )
    pc_submit.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(pc_submit)
    pc_submit.add_argument("--lease", required=True, dest="lease_id", metavar="LEASE")
    pc_submit.add_argument("--kind", required=True, metavar="KIND")
    pc_submit.add_argument("--body", required=True, metavar="PATH")
    pc_submit.add_argument("--application", default="arena", metavar="ID")
    pc_submit.add_argument("--body-schema", default=None, metavar="SCHEMA")
    pc_submit.add_argument("--recipient-role", default=None, metavar="ROLE")
    pc_submit.add_argument("--recipient-lease", default=None, metavar="LEASE")
    pc_submit.add_argument("--recipient-peer", default=None, metavar="PEER")
    pc_submit.add_argument("--recipient-ref", default=None, metavar="REF")
    pc_submit.add_argument("--command-id", default=None, metavar="ID")
    pc_submit.add_argument("--idempotency-key", default=None, metavar="KEY")
    pc_submit.add_argument("--observed-sequence", type=int, default=None, metavar="N")
    pc_submit.add_argument("--expected-state-version", type=int, default=None, metavar="N")
    pc_submit.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    pc_submit.set_defaults(arena_command="submit_private_command", func=_dispatch)

    pc_purge = private_command_sub.add_parser(
        "purge",
        help="Purge due private-command payloads and keep tombstones.",
    )
    pc_purge.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(pc_purge)
    pc_purge.add_argument("--reason", default="retention_expired", metavar="TEXT")
    pc_purge.add_argument("--limit", type=int, default=100, metavar="N")
    pc_purge.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    pc_purge.set_defaults(arena_command="purge_private_commands", func=_dispatch)

    inbox = arena_sub.add_parser("inbox", help="Manage private-command inbox items.")
    inbox_sub = inbox.add_subparsers(dest="inbox_action", metavar="<action>")
    inbox.set_defaults(func=_arena_no_subcommand)

    inbox_list = inbox_sub.add_parser("list", help="List visible private-command inbox items.")
    inbox_list.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(inbox_list)
    inbox_list.add_argument("--lease", required=True, dest="lease_id", metavar="LEASE")
    inbox_list.add_argument("--application", default=None, metavar="ID")
    inbox_list.add_argument(
        "--status",
        choices=["pending", "claimed", "consumed", "skipped", "failed", "expired", "purged"],
        default=None,
    )
    inbox_list.add_argument("--limit", type=int, default=100, metavar="N")
    inbox_list.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    inbox_list.set_defaults(arena_command="list_inbox", func=_dispatch)

    inbox_claim = inbox_sub.add_parser("claim", help="Claim one visible inbox item.")
    inbox_claim.add_argument("arena_id", metavar="<arena-id>")
    inbox_claim.add_argument("inbox_item_id", metavar="<inbox-item-id>")
    _add_arena_peer(inbox_claim)
    inbox_claim.add_argument("--lease", required=True, dest="lease_id", metavar="LEASE")
    inbox_claim.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    inbox_claim.set_defaults(arena_command="claim_inbox", func=_dispatch)

    inbox_read = inbox_sub.add_parser("read", help="Read a claimed private-command payload.")
    inbox_read.add_argument("arena_id", metavar="<arena-id>")
    inbox_read.add_argument("inbox_item_id", metavar="<inbox-item-id>")
    _add_arena_peer(inbox_read)
    inbox_read.add_argument("--lease", required=True, dest="lease_id", metavar="LEASE")
    inbox_read.add_argument("--claim-token", required=True, metavar="TOKEN")
    inbox_read.add_argument("--reason", default=None, metavar="TEXT")
    inbox_read.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    inbox_read.set_defaults(arena_command="read_private_command", func=_dispatch)

    inbox_complete = inbox_sub.add_parser("complete", help="Complete one claimed inbox item.")
    inbox_complete.add_argument("arena_id", metavar="<arena-id>")
    inbox_complete.add_argument("inbox_item_id", metavar="<inbox-item-id>")
    _add_arena_peer(inbox_complete)
    inbox_complete.add_argument("--lease", required=True, dest="lease_id", metavar="LEASE")
    inbox_complete.add_argument("--claim-token", required=True, metavar="TOKEN")
    inbox_complete.add_argument("--result", default=None, metavar="PATH")
    inbox_complete.add_argument("--outcome", action="append", default=None, metavar="PATH")
    inbox_complete.add_argument("--state-cas", default=None, metavar="PATH")
    inbox_complete.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    inbox_complete.set_defaults(arena_command="complete_inbox", func=_dispatch)

    inbox_fail = inbox_sub.add_parser("fail", help="Fail one claimed inbox item.")
    inbox_fail.add_argument("arena_id", metavar="<arena-id>")
    inbox_fail.add_argument("inbox_item_id", metavar="<inbox-item-id>")
    _add_arena_peer(inbox_fail)
    inbox_fail.add_argument("--lease", required=True, dest="lease_id", metavar="LEASE")
    inbox_fail.add_argument("--claim-token", required=True, metavar="TOKEN")
    inbox_fail.add_argument("--error-code", required=True, metavar="CODE")
    inbox_fail.add_argument("--sanitized-error", default="", metavar="TEXT")
    inbox_fail.add_argument("--retryable", action="store_true", default=False)
    inbox_fail.add_argument(
        "--json", action="store_true", default=False, help="Print the raw UMF report."
    )
    inbox_fail.set_defaults(arena_command="fail_inbox", func=_dispatch)


def _add_arena_peer(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--arena-peer", required=True, metavar="ALIAS", help="Peer alias for the Arena service."
    )
    parser.add_argument(
        "--channel", default=None, metavar="ID", help="Optional channel id for the Arena peer."
    )


def _add_output_flags(parser: argparse.ArgumentParser) -> None:
    output = parser.add_mutually_exclusive_group()
    output.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Print the stable Arena operation body as JSON.",
    )
    output.add_argument(
        "--report-json",
        action="store_true",
        default=False,
        help="Print full invocation diagnostics as JSON.",
    )


def _arena_no_subcommand(args: argparse.Namespace) -> int:
    del args
    print("fone arena: a subcommand is required. Run 'fone arena --help'.", file=sys.stderr)
    return 2


def _dispatch(args: argparse.Namespace) -> int:
    return asyncio.run(send_arena_operation(args))


async def send_arena_operation(args: argparse.Namespace) -> int:
    """Build and send one Arena operation envelope."""
    if args.arena_command == "commit_cursor":
        body = commit_arena_cursor(args)
        _print_body(body)
        return 0

    if args.arena_command == "receive" and getattr(args, "watch", False):
        try:
            while True:
                exit_code = await _send_arena_operation_once(args)
                if exit_code != 0:
                    return exit_code
                await asyncio.sleep(max(0.0, float(getattr(args, "interval", 2.0))))
        except KeyboardInterrupt:
            return 0

    return await _send_arena_operation_once(args)


async def _send_arena_operation_once(args: argparse.Namespace) -> int:
    envelope = build_arena_envelope(args)
    report, exit_code = await _invoke_outbound_peer(
        envelope,
        peer_alias=args.arena_peer,
        channel_id=getattr(args, "channel", None),
        manifest_path=Path("<arena-cli>"),
        form=_FORM,
    )
    if getattr(args, "report_json", False):
        print(render_arena_operation_output(report, report_json=True), end="")
        return exit_code
    if getattr(args, "json", False):
        if getattr(args, "arena_command", None) in _STABLE_BODY_JSON_COMMANDS:
            print(render_arena_operation_output(report, json=True), end="")
        else:
            print(render_json(report), end="")
        return exit_code

    body = _body_from_report(report)
    if body is not None:
        _print_body(body, stream=sys.stderr if report.error_envelope is not None else sys.stdout)
    return exit_code


def build_arena_envelope(args: argparse.Namespace) -> UmfEnvelope:
    """Return the ordinary UMF request envelope for an arena CLI operation."""
    operation = operation_for_arena_command(args.arena_command)
    if operation == "dispatch":
        return build_arena_dispatch_envelope(
            arena_id=args.arena_id,
            arena_peer=args.arena_peer,
            peer_ref=args.peer_ref,
            prompt=args.prompt,
            session_id=args.session_id,
            sender=getpass.getuser(),
            lease_id=getattr(args, "lease_id", None),
            recipient=_dispatch_recipient_selector_from_args(args),
            required_roles=_list_arg(args, "required_role", "required_roles"),
            required_capabilities=_list_arg(
                args,
                "required_capability",
                "required_capabilities",
            ),
            command_id=getattr(args, "command_id", None),
            idempotency_key=getattr(args, "idempotency_key", None),
        )

    try:
        body = build_arena_operation_body(
            arena_command=args.arena_command,
            arena_id=getattr(args, "arena_id", None),
            name=getattr(args, "name", None),
            request_id=getattr(args, "request_id", None),
            after_sequence=getattr(args, "after", None),
            limit=getattr(args, "limit", None),
            redaction=getattr(args, "redaction", None),
            peer_alias=getattr(args, "peer", None),
            roles=getattr(args, "role", None),
            capabilities=getattr(args, "capability", None),
            reason=getattr(args, "reason", None),
            policy=_load_policy(Path(args.policy))
            if getattr(args, "policy", None) is not None
            else None,
            idempotency_key=getattr(args, "idempotency_key", None),
            command_id=getattr(args, "command_id", None),
            lease_id=getattr(args, "lease_id", None),
            inbox_item_id=getattr(args, "inbox_item_id", None),
            application_id=getattr(args, "application", None),
            kind=getattr(args, "kind", None),
            body_schema=getattr(args, "body_schema", None),
            body_payload=_load_json_or_yaml(Path(args.body))
            if getattr(args, "body", None) is not None
            else None,
            observed_sequence=getattr(args, "observed_sequence", None),
            expected_state_version=getattr(args, "expected_state_version", None),
            claim_token=getattr(args, "claim_token", None),
            status=getattr(args, "status", None),
            error_code=getattr(args, "error_code", None),
            sanitized_error=getattr(args, "sanitized_error", None),
            retryable=bool(args.retryable) if hasattr(args, "retryable") else None,
            event_id=getattr(args, "event_id", None),
            break_glass=bool(args.break_glass) if hasattr(args, "break_glass") else None,
            cursor=_read_cursor_file(getattr(args, "cursor_file", None))
            if args.arena_command in {"events", "receive"}
            else None,
            result_json=_load_json_or_yaml(Path(args.result))
            if getattr(args, "result", None) is not None
            else None,
            outcome_events=[_load_json_or_yaml(Path(path)) for path in args.outcome]
            if getattr(args, "outcome", None)
            else None,
            application_state_cas=_load_json_or_yaml(Path(args.state_cas))
            if getattr(args, "state_cas", None) is not None
            else None,
            recipient_selector=_recipient_selector_from_args(args)
            if operation == "submit_private_command"
            and args.arena_command not in {"charades_act", "charades_guess"}
            else None,
            action=getattr(args, "action", None),
            guess=getattr(args, "guess", None),
            guess_id=getattr(args, "guess_id", None),
        )
    except ValueError as exc:
        raise SystemExit(_arena_value_error_message(args.arena_command, str(exc))) from exc

    return build_arena_operation_envelope(
        arena_peer=args.arena_peer,
        operation=operation,
        body=body,
        sender=getpass.getuser(),
    )


def commit_arena_cursor(args: argparse.Namespace) -> dict[str, Any]:
    """Commit a CLI-local Arena receive cursor after local event processing."""
    body = {
        "arena_operation": "commit_cursor",
        "arena_id": args.arena_id,
        "lease_id": args.lease_id,
        "sequence": args.sequence,
    }
    cursor_file = getattr(args, "cursor_file", None)
    if cursor_file is not None:
        path = Path(cursor_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{args.sequence}\n", encoding="utf-8")
        body["cursor_file"] = str(path)
    return body


def render_arena_operation_output(
    report: InvocationReport,
    *,
    json: bool = False,
    report_json: bool = False,
) -> str:
    """Render Arena command output as an operation body or full invocation report."""
    if json and report_json:
        raise ValueError("--json and --report-json are mutually exclusive")
    if report_json:
        return render_json(report)
    body = _body_from_report(report)
    if json:
        return _json_dump(body)
    if body is None:
        return ""
    if isinstance(body, str):
        return f"{body}\n"
    return _json_dump(body)


def _load_policy(path: Path) -> object:
    try:
        import yaml

        with path.open(encoding="utf-8") as fh:
            return yaml.safe_load(fh)
    except OSError as exc:
        raise SystemExit(f"fone arena: cannot read --policy {path}: {exc}") from exc


def _load_json_or_yaml(path: Path) -> object:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SystemExit(f"fone arena: cannot read {path}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    try:
        import yaml

        return yaml.safe_load(text)
    except Exception as exc:  # noqa: BLE001 - normalize parser failures for CLI users.
        raise SystemExit(f"fone arena: cannot parse JSON/YAML from {path}: {exc}") from exc


def _recipient_selector_from_args(args: argparse.Namespace) -> dict[str, Any]:
    try:
        return normalize_arena_private_command_recipient_selector(
            role=getattr(args, "recipient_role", None),
            lease_id=getattr(args, "recipient_lease", None),
            peer_ref=getattr(args, "recipient_peer", None),
            ref=getattr(args, "recipient_ref", None),
        )
    except ValueError as exc:
        raise SystemExit(f"fone arena private-command submit: {exc}") from exc


def _dispatch_recipient_selector_from_args(args: argparse.Namespace) -> dict[str, Any]:
    try:
        return normalize_arena_dispatch_recipient_selector(
            peer_ref=args.peer_ref,
            lease_id=getattr(args, "recipient_lease_id", None),
            role=getattr(args, "recipient_role", None),
            team=getattr(args, "recipient_team", None),
            ref=getattr(args, "recipient_ref", None),
        )
    except ValueError as exc:
        raise SystemExit(f"fone arena dispatch: {exc}") from exc


def _arena_value_error_message(arena_command: str, message: str) -> str:
    if arena_command == "read_private_payload":
        return f"fone arena read-private-payload: {message}"
    if arena_command == "submit_private_command":
        return f"fone arena private-command submit: {message}"
    return f"fone arena {arena_command.replace('_', '-')}: {message}"


def _list_arg(args: argparse.Namespace, *names: str) -> list[str]:
    values: list[str] = []
    for name in names:
        value = getattr(args, name, None)
        if value is None:
            continue
        if isinstance(value, list):
            values.extend(str(item) for item in value if str(item))
        else:
            values.append(str(value))
    return values


def _read_cursor_file(cursor_file: str | None) -> str | None:
    if cursor_file is None:
        return None
    path = Path(cursor_file)
    try:
        cursor = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SystemExit(f"fone arena receive: cannot read --cursor-file {path}: {exc}") from exc
    return cursor or None


def _body_from_report(report: InvocationReport) -> object | None:
    return extract_arena_operation_body(report)


def _json_dump(body: object) -> str:
    return json.dumps(body, indent=2, sort_keys=True) + "\n"


def _print_body(body: object, *, stream: TextIO = sys.stdout) -> None:
    if isinstance(body, str):
        print(body, file=stream)
    else:
        print(json.dumps(body, indent=2, sort_keys=True), file=stream)
