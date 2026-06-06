"""Standalone ``holdem`` CLI backed by Arena operations."""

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
from p3394.arena.games.holdem.autonomous import (
    AutonomousAction,
    HoldemAutonomousError,
    PlayerAutonomyMode,
    select_player_action,
)
from p3394.arena.games.holdem.commands import PlayerAction
from p3394.arena.games.holdem.ledger import ChipLedger, LedgerError
from p3394.cli.invoke_cmd import InvocationReport, _invoke_outbound_peer
from p3394.umf import UmfEnvelope

__all__ = [
    "build_holdem_action_body",
    "build_holdem_dealer_inbox_claim_body",
    "build_holdem_dealer_inbox_complete_body",
    "build_holdem_dealer_inbox_list_body",
    "build_holdem_dealer_inbox_read_body",
    "build_holdem_dealer_run_body",
    "build_holdem_envelope",
    "build_holdem_player_run_body",
    "build_holdem_prompt_body",
    "build_holdem_showdown_body",
    "build_holdem_summary_body",
    "load_chip_ledger",
    "main",
    "register",
    "render_holdem_operation_output",
    "run",
    "save_chip_ledger",
    "send_holdem_operation",
]

_FORM: Literal["m"] = "m"
_PROMPT_REF_PREFIX = "arena-private-payload:"


def main() -> None:  # pragma: no cover - console glue
    """Console-script entry point."""
    sys.exit(run(sys.argv[1:]))


def run(argv: list[str]) -> int:
    """Parse argv and dispatch the standalone Hold'em CLI."""
    parser = argparse.ArgumentParser(
        prog="holdem",
        description="Texas Hold'em Arena convenience CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")
    register(subparsers)

    args = parser.parse_args(argv)
    if getattr(args, "func", None) is None:
        parser.print_help()
        return 0
    return args.func(args)


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    """Register ``holdem`` command groups."""
    arena = subparsers.add_parser(
        "arena",
        help="Send Hold'em operations through an Arena peer.",
    )
    arena_sub = arena.add_subparsers(dest="holdem_arena_command", metavar="<subcommand>")
    arena.set_defaults(func=_arena_no_subcommand)

    prompt = arena_sub.add_parser("prompt", help="Read an authorized private player prompt.")
    prompt.add_argument("arena_id", metavar="<arena-id>")
    prompt.add_argument("prompt_ref", metavar="<prompt-event-id-or-prompt-ref>")
    _add_arena_peer(prompt)
    prompt.add_argument("--lease", "--lease-id", required=True, dest="lease_id", metavar="LEASE")
    prompt.add_argument(
        "--reason",
        default="holdem player prompt retrieval",
        metavar="TEXT",
    )
    _add_output_flags(prompt)
    prompt.set_defaults(holdem_command="holdem_prompt", func=_dispatch)

    action = arena_sub.add_parser("action", help="Submit a private Hold'em player action.")
    action.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(action)
    action.add_argument("--lease", "--lease-id", required=True, dest="lease_id", metavar="LEASE")
    action.add_argument("--action", required=True, metavar="TEXT")
    action.add_argument("--decision-id", required=True, metavar="ID")
    action.add_argument("--expected-state-version", type=int, default=None, metavar="N")
    action.add_argument("--observed-sequence", type=int, default=None, metavar="N")
    action.add_argument("--idempotency-key", default=None, metavar="KEY")
    action.add_argument("--command-id", default=None, metavar="ID")
    _add_output_flags(action)
    action.set_defaults(holdem_command="holdem_action", func=_dispatch)

    showdown = arena_sub.add_parser("showdown", help="Submit a private Hold'em showdown reply.")
    showdown.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(showdown)
    showdown.add_argument("--lease", "--lease-id", required=True, dest="lease_id", metavar="LEASE")
    showdown.add_argument("--decision-id", required=True, metavar="ID")
    showdown.add_argument("--response", required=True, metavar="TEXT")
    showdown.add_argument("--expected-state-version", type=int, default=None, metavar="N")
    showdown.add_argument("--observed-sequence", type=int, default=None, metavar="N")
    showdown.add_argument("--idempotency-key", default=None, metavar="KEY")
    showdown.add_argument("--command-id", default=None, metavar="ID")
    _add_output_flags(showdown)
    showdown.set_defaults(holdem_command="holdem_showdown", func=_dispatch)

    summary = arena_sub.add_parser("summary", help="Read the public-safe Hold'em summary.")
    summary.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(summary)
    _add_output_flags(summary)
    summary.set_defaults(holdem_command="holdem_summary", func=_dispatch)

    deliveries = arena_sub.add_parser("deliveries", help="Inspect Hold'em Arena deliveries.")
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
    deliveries.set_defaults(holdem_command="holdem_deliveries", func=_dispatch)

    player = subparsers.add_parser("player", help="Run a lease-local Hold'em player.")
    player_sub = player.add_subparsers(dest="holdem_player_command", metavar="<subcommand>")
    player.set_defaults(func=_player_no_subcommand)

    run_player = player_sub.add_parser("run", help="Run a lease-local player policy loop.")
    run_player.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(run_player)
    run_player.add_argument(
        "--lease",
        "--lease-id",
        required=True,
        dest="lease_id",
        metavar="LEASE",
    )
    run_player.add_argument(
        "--mode",
        choices=["assisted", "semi-auto", "auto"],
        required=True,
    )
    run_player.add_argument("--yes", action="store_true", default=False)
    run_player.add_argument("--non-interactive", action="store_true", default=False)
    run_player.add_argument("--call-threshold", type=int, default=0, metavar="N")
    run_player.add_argument("--interval", type=float, default=2.0, metavar="SECONDS")
    run_player.add_argument("--max-actions", type=int, default=1, metavar="N")
    run_player.add_argument("--max-iterations", type=int, default=1, metavar="N")
    _add_output_flags(run_player)
    run_player.set_defaults(holdem_command="holdem_player_run", func=_dispatch_player)

    dealer = subparsers.add_parser("dealer", help="Run or operate a Hold'em dealer.")
    dealer_sub = dealer.add_subparsers(dest="holdem_dealer_command", metavar="<subcommand>")
    dealer.set_defaults(func=_dealer_no_subcommand)

    inbox = dealer_sub.add_parser("inbox", help="Manage Hold'em dealer inbox items.")
    inbox_sub = inbox.add_subparsers(dest="holdem_dealer_inbox_command", metavar="<action>")
    inbox.set_defaults(func=_dealer_no_subcommand)

    inbox_list = inbox_sub.add_parser("list", help="List visible Hold'em dealer inbox items.")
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
    inbox_list.set_defaults(holdem_command="list_inbox", func=_dispatch)

    inbox_claim = inbox_sub.add_parser("claim", help="Claim one Hold'em dealer inbox item.")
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
    inbox_claim.set_defaults(holdem_command="claim_inbox", func=_dispatch)

    inbox_read = inbox_sub.add_parser("read", help="Read a claimed Hold'em dealer inbox payload.")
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
    inbox_read.set_defaults(holdem_command="read_private_command", func=_dispatch)

    inbox_complete = inbox_sub.add_parser("complete", help="Complete a claimed Hold'em inbox item.")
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
    inbox_complete.set_defaults(holdem_command="complete_inbox", func=_dispatch)

    run_dealer = dealer_sub.add_parser("run", help="Run one thin Hold'em dealer operation.")
    run_dealer.add_argument("arena_id", metavar="<arena-id>")
    _add_arena_peer(run_dealer)
    run_dealer.add_argument(
        "--lease",
        "--lease-id",
        required=True,
        dest="lease_id",
        metavar="LEASE",
    )
    run_dealer.add_argument("--process-inbox", action="store_true", default=False)
    run_dealer.add_argument("--limit", type=int, default=20, metavar="N")
    run_dealer.add_argument("--watch", action="store_true", default=False)
    run_dealer.add_argument("--interval", type=float, default=2.0, metavar="SECONDS")
    run_dealer.add_argument("--max-actions", type=int, default=None, metavar="N")
    run_dealer.add_argument("--max-iterations", type=int, default=100, metavar="N")
    _add_output_flags(run_dealer)
    run_dealer.set_defaults(holdem_command="holdem_dealer_run", func=_dispatch)

    chips = subparsers.add_parser("chips", help="Manage a local fictional chip ledger.")
    chips_sub = chips.add_subparsers(dest="holdem_chips_command", metavar="<subcommand>")
    chips.set_defaults(func=_chips_no_subcommand)

    buyin = chips_sub.add_parser("buyin", help="Record a player buy-in.")
    _add_chip_ledger_args(buyin)
    buyin.add_argument("--player", required=True, metavar="ID")
    buyin.add_argument("--amount", required=True, type=int, metavar="N")
    _add_output_flags(buyin)
    buyin.set_defaults(holdem_chips_command="buyin", func=_dispatch_chips)

    rebuy = chips_sub.add_parser("rebuy", help="Record a player rebuy.")
    _add_chip_ledger_args(rebuy)
    rebuy.add_argument("--player", required=True, metavar="ID")
    rebuy.add_argument("--amount", required=True, type=int, metavar="N")
    _add_output_flags(rebuy)
    rebuy.set_defaults(holdem_chips_command="rebuy", func=_dispatch_chips)

    cashout = chips_sub.add_parser("cashout", help="Cash chips out of a player stack.")
    _add_chip_ledger_args(cashout)
    cashout.add_argument("--player", required=True, metavar="ID")
    cashout.add_argument("--amount", required=True, type=int, metavar="N")
    _add_output_flags(cashout)
    cashout.set_defaults(holdem_chips_command="cashout", func=_dispatch_chips)

    balance = chips_sub.add_parser("balance", help="Show chip ledger balances.")
    _add_chip_ledger_args(balance)
    balance.add_argument("--player", default=None, metavar="ID")
    _add_output_flags(balance)
    balance.set_defaults(holdem_chips_command="balance", func=_dispatch_chips)

    reconcile = chips_sub.add_parser("reconcile", help="Replay and audit a chip ledger.")
    _add_chip_ledger_args(reconcile)
    _add_output_flags(reconcile)
    reconcile.set_defaults(holdem_chips_command="reconcile", func=_dispatch_chips)


def load_chip_ledger(*, game_id: str, ledger_file: Path | None = None) -> ChipLedger:
    """Load a local chip ledger, returning an empty ledger if no file exists."""

    path = ledger_file or _default_ledger_path(game_id)
    if not path.exists():
        return ChipLedger(ledger_id=game_id)
    return ChipLedger.model_validate_json(path.read_text(encoding="utf-8"))


def save_chip_ledger(ledger: ChipLedger, *, game_id: str, ledger_file: Path | None = None) -> Path:
    """Write a local chip ledger JSON file."""

    path = ledger_file or _default_ledger_path(game_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp")
    tmp_path.write_text(ledger.model_dump_json(indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(path)
    return path


def build_holdem_prompt_body(
    *,
    arena_id: str,
    prompt_ref: str,
    lease_id: str,
    reason: str | None = None,
) -> dict[str, Any]:
    """Build the Arena read-private-payload body for a Hold'em prompt."""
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
        arena_command="holdem_prompt",
        arena_id=arena_id,
        event_id=prompt_ref,
        lease_id=lease_id,
        reason=reason,
        break_glass=False,
    )


def build_holdem_action_body(
    *,
    arena_id: str,
    lease_id: str,
    action: str,
    decision_id: str,
    expected_state_version: int | None = None,
    observed_sequence: int | None = None,
    idempotency_key: str | None = None,
    command_id: str | None = None,
) -> dict[str, Any]:
    """Build the Arena submit-private-command body for a Hold'em player action."""
    return build_arena_operation_body(
        arena_command="holdem_action",
        arena_id=arena_id,
        lease_id=lease_id,
        action=action,
        decision_id=decision_id,
        expected_state_version=expected_state_version,
        observed_sequence=observed_sequence,
        idempotency_key=idempotency_key,
        command_id=command_id,
    )


def build_holdem_showdown_body(
    *,
    arena_id: str,
    lease_id: str,
    response: str,
    decision_id: str,
    expected_state_version: int | None = None,
    observed_sequence: int | None = None,
    idempotency_key: str | None = None,
    command_id: str | None = None,
) -> dict[str, Any]:
    """Build the Arena submit-private-command body for a showdown response."""
    return build_arena_operation_body(
        arena_command="holdem_showdown",
        arena_id=arena_id,
        lease_id=lease_id,
        action=response,
        decision_id=decision_id,
        expected_state_version=expected_state_version,
        observed_sequence=observed_sequence,
        idempotency_key=idempotency_key,
        command_id=command_id,
    )


def build_holdem_summary_body(*, arena_id: str) -> dict[str, Any]:
    """Build the Arena route body for a public-safe Hold'em summary."""
    return build_arena_operation_body(
        arena_command="holdem_summary",
        arena_id=arena_id,
    )


def build_holdem_deliveries_body(
    *,
    arena_id: str,
    event_id: str | None = None,
    lease_id: str | None = None,
    status: str | None = None,
) -> dict[str, Any]:
    """Build the Arena deliveries body for Hold'em delivery inspection."""
    return build_arena_operation_body(
        arena_command="holdem_deliveries",
        arena_id=arena_id,
        event_id=event_id,
        lease_id=lease_id,
        status=status,
    )


def build_holdem_dealer_inbox_list_body(
    *,
    arena_id: str,
    lease_id: str,
    status: str | None = None,
    limit: int | None = 100,
) -> dict[str, Any]:
    """Build the Arena list-inbox body for Hold'em dealer processing."""
    return build_arena_operation_body(
        arena_command="list_inbox",
        arena_id=arena_id,
        lease_id=lease_id,
        application_id="holdem",
        status=status,
        limit=limit,
    )


def build_holdem_dealer_inbox_claim_body(
    *,
    arena_id: str,
    lease_id: str,
    inbox_item_id: str,
) -> dict[str, Any]:
    """Build the Arena claim-inbox body for Hold'em dealer processing."""
    return build_arena_operation_body(
        arena_command="claim_inbox",
        arena_id=arena_id,
        lease_id=lease_id,
        inbox_item_id=inbox_item_id,
    )


def build_holdem_dealer_inbox_read_body(
    *,
    arena_id: str,
    lease_id: str,
    inbox_item_id: str,
    claim_token: str,
    reason: str | None = None,
) -> dict[str, Any]:
    """Build the Arena read-private-command body for Hold'em dealer processing."""
    return build_arena_operation_body(
        arena_command="read_private_command",
        arena_id=arena_id,
        lease_id=lease_id,
        inbox_item_id=inbox_item_id,
        claim_token=claim_token,
        reason=reason,
    )


def build_holdem_dealer_inbox_complete_body(
    *,
    arena_id: str,
    lease_id: str,
    inbox_item_id: str,
    claim_token: str,
) -> dict[str, Any]:
    """Build the Arena complete-inbox body for Hold'em dealer processing."""
    return build_arena_operation_body(
        arena_command="complete_inbox",
        arena_id=arena_id,
        lease_id=lease_id,
        inbox_item_id=inbox_item_id,
        claim_token=claim_token,
        result_json={"outcome": "completed", "processor": "holdem dealer cli"},
    )


def build_holdem_dealer_run_body(
    *,
    arena_id: str,
    lease_id: str,
    limit: int | None = 20,
) -> dict[str, Any]:
    """Build the single Arena operation body used by ``holdem dealer run``."""
    body: dict[str, Any] = {
        "arena_operation": "holdem_dealer_run",
        "arena_id": arena_id,
        "lease_id": lease_id,
    }
    if limit is not None:
        body["limit"] = limit
    return body


def build_holdem_player_run_body(
    *,
    arena_id: str,
    lease_id: str,
    mode: PlayerAutonomyMode,
    call_threshold: int = 0,
    max_actions: int = 1,
    max_iterations: int = 1,
) -> dict[str, Any]:
    """Build a sanitized local description for ``holdem player run``."""

    return {
        "arena_operation": "holdem_player_run",
        "arena_id": arena_id,
        "lease_id": lease_id,
        "mode": mode,
        "call_threshold": call_threshold,
        "max_actions": max_actions,
        "max_iterations": max_iterations,
    }


def build_holdem_envelope(args: argparse.Namespace) -> UmfEnvelope:
    """Return the UMF request envelope for one standalone Hold'em CLI operation."""
    operation = _operation_for_holdem_command(args.holdem_command)
    body = _body_from_args(args)
    return build_arena_operation_envelope(
        arena_peer=args.arena_peer,
        operation=operation,
        body=body,
        sender=getpass.getuser(),
    )


async def send_holdem_operation(args: argparse.Namespace) -> int:
    """Build and send one Hold'em Arena operation envelope."""
    if args.holdem_command == "holdem_player_run":
        return await _run_holdem_player(args)
    if args.holdem_command == "holdem_dealer_run" and getattr(args, "watch", False):
        return await _watch_holdem_dealer(args)

    exit_code, _body = await _send_holdem_operation_once(args)
    return exit_code


async def _send_holdem_operation_once(args: argparse.Namespace) -> tuple[int, object | None]:
    report, exit_code = await _invoke_holdem_operation(args)
    output = render_holdem_operation_output(report, json=bool(getattr(args, "json", False)))
    stream = sys.stderr if report.error_envelope is not None else sys.stdout
    print(output, end="", file=stream)
    return exit_code, extract_arena_operation_body(report)


async def _invoke_holdem_operation(args: argparse.Namespace) -> tuple[InvocationReport, int]:
    envelope = build_holdem_envelope(args)
    return await _invoke_outbound_peer(
        envelope,
        peer_alias=args.arena_peer,
        channel_id=getattr(args, "channel", None),
        manifest_path=Path("<holdem-cli>"),
        form=_FORM,
    )


async def _run_holdem_player(args: argparse.Namespace) -> int:
    max_actions = int(getattr(args, "max_actions", 1))
    max_iterations = int(getattr(args, "max_iterations", 1))
    interval = max(0.0, float(getattr(args, "interval", 2.0)))
    submitted = 0
    seen_decisions: set[str] = set()
    results: list[dict[str, Any]] = []

    try:
        for iteration in range(max_iterations):
            if submitted >= max_actions:
                break
            action_result = await _run_holdem_player_iteration(args, seen_decisions=seen_decisions)
            if action_result is not None:
                submitted += 1
                results.append(action_result)
                if submitted >= max_actions:
                    break
            elif iteration + 1 < max_iterations:
                await asyncio.sleep(interval)
    except HoldemAutonomousError as exc:
        print(f"holdem player run: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0

    output = {
        "ok": True,
        "submitted": submitted,
        "actions": results,
    }
    if getattr(args, "json", False):
        print(_json_dump(output), end="")
    else:
        if not results:
            print("holdem player run: no lease-local prompt ready")
        else:
            for item in results:
                print(
                    "holdem player run: submitted "
                    f"{item['action']} decision={item['decision_id']}"
                )
    return 0


async def _run_holdem_player_iteration(
    args: argparse.Namespace,
    *,
    seen_decisions: set[str],
) -> dict[str, Any] | None:
    deliveries = await _player_deliveries(args)
    for event_id in reversed(_delivery_event_ids(deliveries)):
        payload_body = await _player_prompt_body(args, event_id)
        payload = _private_prompt_payload(payload_body)
        if payload is None:
            continue
        decision_id = str(payload.get("decision_id") or "")
        if not decision_id or decision_id in seen_decisions:
            continue
        selected = select_player_action(
            payload,
            mode=args.mode,
            assume_yes=bool(getattr(args, "yes", False) or getattr(args, "non_interactive", False)),
            semi_auto_call_threshold=int(getattr(args, "call_threshold", 0)),
            confirm=_confirm_player_action,
        )
        seen_decisions.add(selected.decision_id)
        action_body = await _player_submit_action(args, selected.decision_id, selected.response)
        return {
            "decision_id": selected.decision_id,
            "action": _sanitized_action_text(selected.action),
            "fallback_used": selected.fallback_used,
            "receipt": _sanitized_receipt(action_body),
        }
    return None


async def _player_deliveries(args: argparse.Namespace) -> object | None:
    request = argparse.Namespace(
        holdem_command="holdem_deliveries",
        arena_id=args.arena_id,
        arena_peer=args.arena_peer,
        channel=getattr(args, "channel", None),
        event_id=None,
        lease_id=args.lease_id,
        status=None,
        json=True,
    )
    report, exit_code = await _invoke_holdem_operation(request)
    if exit_code != 0:
        raise HoldemAutonomousError("failed to read lease-local deliveries")
    return extract_arena_operation_body(report)


async def _player_prompt_body(args: argparse.Namespace, event_id: str) -> object | None:
    request = argparse.Namespace(
        holdem_command="holdem_prompt",
        arena_id=args.arena_id,
        arena_peer=args.arena_peer,
        channel=getattr(args, "channel", None),
        prompt_ref=event_id,
        lease_id=args.lease_id,
        reason="holdem player autonomous prompt retrieval",
        json=True,
    )
    report, exit_code = await _invoke_holdem_operation(request)
    if exit_code != 0:
        return None
    return extract_arena_operation_body(report)


async def _player_submit_action(
    args: argparse.Namespace,
    decision_id: str,
    response: str,
) -> object | None:
    request = argparse.Namespace(
        holdem_command="holdem_action",
        arena_id=args.arena_id,
        arena_peer=args.arena_peer,
        channel=getattr(args, "channel", None),
        lease_id=args.lease_id,
        action=response,
        decision_id=decision_id,
        expected_state_version=None,
        observed_sequence=None,
        idempotency_key=None,
        command_id=None,
        json=True,
    )
    report, exit_code = await _invoke_holdem_operation(request)
    if exit_code != 0:
        raise HoldemAutonomousError("failed to submit selected action")
    return extract_arena_operation_body(report)


async def _watch_holdem_dealer(args: argparse.Namespace) -> int:
    max_actions = getattr(args, "max_actions", None)
    max_iterations = getattr(args, "max_iterations", None)
    processed_total = 0
    iteration = 0

    try:
        while max_iterations is None or iteration < max_iterations:
            if max_actions is not None and processed_total >= max_actions:
                return 0

            exit_code, body = await _send_holdem_operation_once(args)
            iteration += 1
            if exit_code != 0:
                return exit_code

            processed_total += _processed_count(body)
            if _table_complete_visible(body):
                return 0
            if max_actions is not None and processed_total >= max_actions:
                return 0
            if max_iterations is not None and iteration >= max_iterations:
                return 0

            await asyncio.sleep(max(0.0, float(getattr(args, "interval", 2.0))))
    except KeyboardInterrupt:
        return 0

    return 0


def render_holdem_operation_output(report: InvocationReport, *, json: bool = False) -> str:
    """Render a Hold'em Arena operation response."""
    body = extract_arena_operation_body(report)
    if json:
        return _json_dump(body)
    return _human_output(body)


def _body_from_args(args: argparse.Namespace) -> dict[str, Any]:
    command = args.holdem_command
    if command == "holdem_player_run":
        return build_holdem_player_run_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            mode=args.mode,
            call_threshold=getattr(args, "call_threshold", 0),
            max_actions=getattr(args, "max_actions", 1),
            max_iterations=getattr(args, "max_iterations", 1),
        )
    if command == "holdem_prompt":
        return build_holdem_prompt_body(
            arena_id=args.arena_id,
            prompt_ref=args.prompt_ref,
            lease_id=args.lease_id,
            reason=getattr(args, "reason", None),
        )
    if command == "holdem_action":
        return build_holdem_action_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            action=args.action,
            decision_id=args.decision_id,
            expected_state_version=getattr(args, "expected_state_version", None),
            observed_sequence=getattr(args, "observed_sequence", None),
            idempotency_key=getattr(args, "idempotency_key", None),
            command_id=getattr(args, "command_id", None),
        )
    if command == "holdem_showdown":
        return build_holdem_showdown_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            response=args.response,
            decision_id=args.decision_id,
            expected_state_version=getattr(args, "expected_state_version", None),
            observed_sequence=getattr(args, "observed_sequence", None),
            idempotency_key=getattr(args, "idempotency_key", None),
            command_id=getattr(args, "command_id", None),
        )
    if command == "holdem_summary":
        return build_holdem_summary_body(arena_id=args.arena_id)
    if command == "holdem_deliveries":
        return build_holdem_deliveries_body(
            arena_id=args.arena_id,
            event_id=getattr(args, "event_id", None),
            lease_id=getattr(args, "lease_id", None),
            status=getattr(args, "status", None),
        )
    if command == "list_inbox":
        return build_holdem_dealer_inbox_list_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            status=getattr(args, "status", None),
            limit=getattr(args, "limit", None),
        )
    if command == "claim_inbox":
        return build_holdem_dealer_inbox_claim_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            inbox_item_id=args.inbox_item_id,
        )
    if command == "read_private_command":
        return build_holdem_dealer_inbox_read_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            inbox_item_id=args.inbox_item_id,
            claim_token=args.claim_token,
            reason=getattr(args, "reason", None),
        )
    if command == "complete_inbox":
        return build_holdem_dealer_inbox_complete_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            inbox_item_id=args.inbox_item_id,
            claim_token=args.claim_token,
        )
    if command == "holdem_dealer_run":
        return build_holdem_dealer_run_body(
            arena_id=args.arena_id,
            lease_id=args.lease_id,
            limit=getattr(args, "limit", None),
        )
    raise SystemExit(f"holdem arena: unsupported command {command!r}")


def _dispatch(args: argparse.Namespace) -> int:
    if args.holdem_command == "holdem_dealer_run":
        if not getattr(args, "process_inbox", False):
            print(
                "holdem dealer run: --process-inbox is required for this thin CLI wrapper.",
                file=sys.stderr,
            )
            return 2
        if getattr(args, "max_actions", None) is not None and args.max_actions < 0:
            print("holdem dealer run: --max-actions must be non-negative.", file=sys.stderr)
            return 2
        if getattr(args, "max_iterations", None) is not None and args.max_iterations < 0:
            print("holdem dealer run: --max-iterations must be non-negative.", file=sys.stderr)
            return 2
    return asyncio.run(send_holdem_operation(args))


def _dispatch_player(args: argparse.Namespace) -> int:
    if getattr(args, "call_threshold", 0) < 0:
        print("holdem player run: --call-threshold must be non-negative.", file=sys.stderr)
        return 2
    if getattr(args, "max_actions", 0) < 0:
        print("holdem player run: --max-actions must be non-negative.", file=sys.stderr)
        return 2
    if getattr(args, "max_iterations", 0) < 0:
        print("holdem player run: --max-iterations must be non-negative.", file=sys.stderr)
        return 2
    return asyncio.run(send_holdem_operation(args))


def _dispatch_chips(args: argparse.Namespace) -> int:
    try:
        ledger_file = getattr(args, "ledger_file", None)
        ledger = load_chip_ledger(game_id=args.game_id, ledger_file=ledger_file)
        command = args.holdem_chips_command
        wrote = False
        if command == "buyin":
            ledger = ledger.buy_in(args.player, args.amount)
            wrote = True
        elif command == "rebuy":
            ledger = ledger.rebuy(args.player, args.amount)
            wrote = True
        elif command == "cashout":
            ledger = ledger.cash_out(args.player, args.amount)
            wrote = True
        elif command not in {"balance", "reconcile"}:
            raise LedgerError(f"unsupported chips command {command!r}")
        if wrote:
            save_chip_ledger(ledger, game_id=args.game_id, ledger_file=ledger_file)
        result = _chips_result(command, ledger, player=getattr(args, "player", None))
    except (LedgerError, ValueError) as exc:
        print(f"holdem chips: {exc}", file=sys.stderr)
        return 2
    print(
        _json_dump(result) if getattr(args, "json", False) else _human_chips_output(result),
        end="",
    )
    return 0 if result.get("ok", True) else 1


def _arena_no_subcommand(args: argparse.Namespace) -> int:
    del args
    print("holdem arena: a subcommand is required. Run 'holdem arena --help'.", file=sys.stderr)
    return 2


def _dealer_no_subcommand(args: argparse.Namespace) -> int:
    del args
    print("holdem dealer: a subcommand is required. Run 'holdem dealer --help'.", file=sys.stderr)
    return 2


def _player_no_subcommand(args: argparse.Namespace) -> int:
    del args
    print("holdem player: a subcommand is required. Run 'holdem player --help'.", file=sys.stderr)
    return 2


def _chips_no_subcommand(args: argparse.Namespace) -> int:
    del args
    print("holdem chips: a subcommand is required. Run 'holdem chips --help'.", file=sys.stderr)
    return 2


def _operation_for_holdem_command(command: str) -> str:
    if command == "holdem_player_run":
        return "deliveries"
    if command == "holdem_dealer_run":
        return "holdem_dealer_run"
    return operation_for_arena_command(command)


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


def _add_chip_ledger_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--game-id", required=True, metavar="ID")
    parser.add_argument(
        "--ledger-file",
        type=Path,
        default=None,
        metavar="PATH",
        help="Override the local ledger JSON path.",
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
            return f"holdem action: {receipt['status']}{suffix}\n"
    if isinstance(body, str):
        return f"{body}\n"
    return _json_dump(body)


def _processed_count(body: object | None) -> int:
    if not isinstance(body, dict):
        return 0
    result = body.get("holdem_dealer_run")
    if not isinstance(result, dict):
        return 0
    processed = result.get("processed")
    return processed if isinstance(processed, int) and processed > 0 else 0


def _table_complete_visible(body: object | None) -> bool:
    if isinstance(body, dict):
        if body.get("completed_summary") is not None:
            return True
        for key in ("status", "phase"):
            if body.get(key) == "complete":
                return True
        kind = body.get("kind") or body.get("event_kind")
        if kind == "holdem.hand.completed":
            return True
        return any(_table_complete_visible(value) for value in body.values())
    if isinstance(body, list):
        return any(_table_complete_visible(item) for item in body)
    return False


def _delivery_event_ids(body: object | None) -> list[str]:
    if not isinstance(body, dict):
        return []
    deliveries = body.get("deliveries")
    if not isinstance(deliveries, list):
        return []
    event_ids: list[str] = []
    for delivery in deliveries:
        if not isinstance(delivery, dict):
            continue
        event_id = delivery.get("event_id")
        if isinstance(event_id, str) and event_id not in event_ids:
            event_ids.append(event_id)
    return event_ids


def _private_prompt_payload(body: object | None) -> dict[str, Any] | None:
    if not isinstance(body, dict):
        return None
    payload = body.get("private_payload")
    if not isinstance(payload, dict):
        return None
    if payload.get("payload_schema") != "holdem.private_prompt.v1":
        return None
    if not isinstance(payload.get("legal_actions"), list):
        return None
    return payload


def _confirm_player_action(action: AutonomousAction, reason: str) -> bool:
    prompt = (
        "holdem player run: confirm "
        f"{_sanitized_action_text(action.action)} "
        f"for decision {action.decision_id} ({reason})? [y/N] "
    )
    try:
        answer = input(prompt)
    except EOFError:
        return False
    return answer.strip().lower() in {"y", "yes"}


def _sanitized_action_text(action: PlayerAction) -> str:
    verb = action.verb.value
    amount = action.amount
    if amount is None:
        return str(verb)
    return f"{verb} amount={amount}"


def _sanitized_receipt(body: object | None) -> dict[str, Any]:
    if not isinstance(body, dict):
        return {}
    receipt = body.get("receipt")
    if not isinstance(receipt, dict):
        return {}
    sanitized: dict[str, Any] = {}
    for key in ("status", "idempotency_key", "command_id"):
        value = receipt.get(key)
        if isinstance(value, str):
            sanitized[key] = value
    return sanitized


def _chips_result(command: str, ledger: ChipLedger, *, player: str | None = None) -> dict[str, Any]:
    if command == "reconcile":
        return ledger.reconcile().model_dump(mode="json")
    balances = ledger.player_balances()
    result: dict[str, Any] = {
        "ok": True,
        "ledger_id": ledger.ledger_id,
        "balances": balances,
        "cashed_out": ledger.cashed_out,
    }
    if player is not None:
        result["player"] = player
        result["balance"] = ledger.balance(player)
    return result


def _human_chips_output(result: dict[str, Any]) -> str:
    if "expected_total" in result:
        if result.get("ok"):
            return "ledger reconciled\n"
        errors = result.get("errors", [])
        if isinstance(errors, list):
            return "ledger reconciliation failed\n" + "".join(f"- {error}\n" for error in errors)
        return "ledger reconciliation failed\n"
    if isinstance(result.get("player"), str):
        return f"{result['player']}: {result['balance']}\n"
    balances = result.get("balances")
    if isinstance(balances, dict):
        if not balances:
            return "no player balances\n"
        return "".join(
            f"{account_id}: {amount}\n"
            for account_id, amount in sorted(balances.items())
        )
    return _json_dump(result)


def _default_ledger_path(game_id: str) -> Path:
    return Path(".holdem") / "games" / game_id / "ledger.json"


def _json_dump(body: object) -> str:
    return json.dumps(body, indent=2, sort_keys=True) + "\n"


def _print_json(body: object, *, stream: TextIO = sys.stdout) -> None:
    print(_json_dump(body), end="", file=stream)
