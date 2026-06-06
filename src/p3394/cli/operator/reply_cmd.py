"""``fone reply <message-id>`` (Phase 11 §6.8).

Submits a reply for a specific inbound message-id. Exactly one of ``-p``,
``-m``, ``--error`` is required. The daemon stamps ``correlation_id`` and
``canonical_session_id`` automatically (A5).

Exit codes:
  0  Reply submitted.
  1  General error (no active manifest, no daemon, IPC failure, malformed input).
  2  Unknown message_id (already replied or timed out).

Plan: plan/phase-11-operator-loop.md §6.8 / A5 / A14.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from pydantic import ValidationError

from p3394.operator.ipc.client import (
    IpcAuthError,
    IpcClient,
    IpcConnectionError,
    IpcProtocolError,
)
from p3394.operator.ipc.protocol import ReplyOk, ReplyUnknown
from p3394.operator.pid import clean_stale
from p3394.operator.state_dir import ensure_state_dir
from p3394.umf import ReasonCode, UmfEnvelope
from p3394.umf.errors import AgentErrorBody, build_agent_error

__all__ = ["register"]


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    """Register ``reply`` onto the top-level subparsers."""
    parser = subparsers.add_parser(
        "reply",
        help="Submit a reply for an in-flight inbound message-id.",
        description=(
            "Resolve a slot in the operator-loop daemon by submitting a reply "
            "for the inbound identified by <message-id> (typically obtained "
            "from 'fone available'). The daemon stamps correlation_id and "
            "canonical_session_id on the outbound envelope automatically, so "
            "you only need to supply the body.\n\n"
            "Exactly one of -p / -m / --error must be supplied.\n\n"
            "Exit codes:\n"
            "  0  Reply submitted.\n"
            "  1  General error (no active manifest, no daemon, IPC failure, malformed input).\n"
            "  2  Unknown message_id (already replied or timed out)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "message_id",
        metavar="<message-id>",
        help="The slot identifier delivered by 'fone available'.",
    )
    form = parser.add_mutually_exclusive_group(required=True)
    form.add_argument(
        "-p",
        dest="prompt",
        metavar="PROMPT",
        help=("Wrap PROMPT as a response.handle_message envelope with content-type text/plain."),
    )
    form.add_argument(
        "-m",
        dest="m_path",
        metavar="PATH",
        help="Read a full UMF JSON envelope from PATH and submit it as the reply.",
    )
    form.add_argument(
        "--error",
        dest="error_code",
        metavar="CODE",
        help=(
            "Build an agent.error envelope with reason_code=CODE. CODE may "
            "be a standard vocab value (e.g. 'unknown_capability') or a "
            "namespaced extension (e.g. 'acme.bad_thing')."
        ),
    )
    parser.add_argument(
        "--error-message",
        dest="error_message",
        default=None,
        help="Optional human-readable detail string for the --error envelope.",
    )
    parser.set_defaults(func=cmd_reply)


def cmd_reply(args: argparse.Namespace) -> int:
    """Implementation for ``fone reply``."""
    layout = ensure_state_dir(Path.cwd())
    if not layout.active_yaml.exists():
        print(
            "No active manifest. Use 'fone manifest load <path>' to load one.",
            file=sys.stderr,
        )
        return 1
    pid = clean_stale(layout.server_pid)
    if pid is None:
        print(
            "No daemon running. Use 'fone start' or 'fone available' to start one.",
            file=sys.stderr,
        )
        return 1

    try:
        envelope = _build_envelope(args)
    except _ReplyInputError as exc:
        print(f"reply: {exc}", file=sys.stderr)
        return 1

    client = IpcClient(layout)
    try:
        result = asyncio.run(client.reply(args.message_id, envelope))
    except (IpcConnectionError, IpcAuthError, IpcProtocolError) as exc:
        print(f"reply: IPC failure: {exc}", file=sys.stderr)
        return 1

    if isinstance(result, ReplyUnknown):
        print(
            f"Unknown message_id '{args.message_id}' (already replied or timed out).",
            file=sys.stderr,
        )
        return 2
    assert isinstance(result, ReplyOk)
    print(f"Reply sent for {args.message_id}.")
    return 0


class _ReplyInputError(ValueError):
    """Raised when -p / -m / --error inputs cannot be turned into a UmfEnvelope."""


def _build_envelope(args: argparse.Namespace) -> UmfEnvelope:
    """Construct the reply envelope from the parsed args.

    The daemon overwrites ``correlation_id`` and ``canonical_session_id``
    server-side (A5), so the values we set here are placeholders and will
    be replaced before the reply leaves the daemon.
    """
    if args.prompt is not None:
        return UmfEnvelope(
            message_id=f"reply:{args.message_id}",
            sender="operator",
            recipient="caller",
            message_type="response.handle_message",
            content_type="text/plain",
            body=args.prompt,
            correlation_id=args.message_id,
        )
    if args.m_path is not None:
        path = Path(args.m_path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise _ReplyInputError(f"-m path '{path}' is unreadable: {exc}") from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise _ReplyInputError(f"-m path '{path}' is not valid JSON: {exc}") from exc
        try:
            envelope = UmfEnvelope.model_validate(data)
        except ValidationError as exc:
            raise _ReplyInputError(f"-m envelope failed UMF validation: {exc}") from exc
        if envelope.correlation_id is not None and envelope.correlation_id != args.message_id:
            raise _ReplyInputError(
                f"-m envelope's correlation_id={envelope.correlation_id!r} does "
                f"not match <message-id>={args.message_id!r}; the daemon would "
                "overwrite, but the mismatch is a user error worth surfacing."
            )
        return envelope
    if args.error_code is not None:
        try:
            body = AgentErrorBody(
                reason_code=args.error_code,
                detail=args.error_message or f"Operator-error: {args.error_code}",
            )
        except ValidationError as exc:
            raise _ReplyInputError(f"--error CODE rejected: {exc}") from exc
        return build_agent_error(
            message_id=f"reply-error:{args.message_id}",
            sender="operator",
            recipient="caller",
            body=body,
            correlation_id=args.message_id,
        )
    # argparse mutually-exclusive group enforces required=True, so this is
    # unreachable in practice — keep the explicit raise for type narrowing.
    raise _ReplyInputError("Exactly one of -p, -m, --error is required.")


# Re-emitted purely so static readers see the dependency.
_ = ReasonCode
