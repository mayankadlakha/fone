"""Reusable Arena client envelope helpers.

This module contains pure request-building helpers shared by CLI entry points
and lightweight agent runtimes.  It intentionally does not send envelopes or
render command output.
"""

from __future__ import annotations

import getpass
import uuid
from typing import Any, Protocol

from p3394.umf import EnvelopeMetadata, UmfEnvelope

CHARADES_APPLICATION_ID = "charades"
CHARADES_ACTOR_ACTION_KIND = "charades.actor.action"
CHARADES_GUESS_KIND = "charades.guess.submit"
CHARADES_ACTOR_ACTION_SCHEMA = "charades.actor_action.v1"
CHARADES_GUESS_SCHEMA = "charades.guess.v1"
HOLDEM_APPLICATION_ID = "holdem"
HOLDEM_PLAYER_ACTION_KIND = "holdem.player_action.v1"
HOLDEM_PLAYER_ACTION_SCHEMA = "holdem.player_action.v1"
HOLDEM_SHOWDOWN_RESPONSE_KIND = "holdem.showdown_response.v1"
HOLDEM_SHOWDOWN_RESPONSE_SCHEMA = "holdem.showdown_response.v1"

__all__ = [
    "build_arena_dispatch_envelope",
    "build_arena_operation_body",
    "build_arena_operation_envelope",
    "extract_arena_operation_body",
    "normalize_arena_dispatch_recipient_selector",
    "normalize_arena_private_command_recipient_selector",
    "operation_for_arena_command",
]


class _ModelDumpable(Protocol):
    def model_dump(self, *, mode: str) -> object: ...


class _ArenaInvocationReportLike(Protocol):
    delivered_envelope: UmfEnvelope | None
    error_envelope: UmfEnvelope | None
    violation: _ModelDumpable | None


def operation_for_arena_command(arena_command: str) -> str:
    """Return the Arena wire operation for a CLI or convenience command."""
    if arena_command == "receive":
        return "events"
    if arena_command in {"charades_act", "charades_guess", "holdem_action", "holdem_showdown"}:
        return "submit_private_command"
    if arena_command == "charades_prompt":
        return "read_private_payload"
    if arena_command == "holdem_prompt":
        return "read_private_payload"
    if arena_command in {"charades_deliveries", "holdem_deliveries"}:
        return "deliveries"
    return arena_command


def normalize_arena_private_command_recipient_selector(
    *,
    role: str | None = None,
    lease_id: str | None = None,
    peer_ref: str | None = None,
    ref: str | None = None,
) -> dict[str, Any]:
    """Normalize a private-command recipient selector.

    Private commands require at least one selector field.  The Arena manager
    owns deeper policy checks, including whether a selector resolves uniquely.
    """
    selector = {
        "role": role,
        "lease_id": lease_id,
        "peer_ref": peer_ref,
        "ref": ref,
    }
    compact = _compact(selector)
    if not compact:
        raise ValueError("one recipient selector is required")
    return compact


def normalize_arena_dispatch_recipient_selector(
    *,
    peer_ref: str,
    lease_id: str | None = None,
    role: str | None = None,
    team: str | None = None,
    ref: str | None = None,
) -> dict[str, Any]:
    """Normalize the Arena dispatch recipient selector.

    Dispatch accepts one explicit selector override.  Without one, it targets
    the positional peer reference.
    """
    compact = _compact(
        {
            "lease_id": lease_id,
            "role": role,
            "team": team,
            "ref": ref,
        }
    )
    if len(compact) > 1:
        raise ValueError("recipient selector flags are mutually exclusive")
    if compact:
        return compact
    return {"peer_ref": peer_ref}


def build_arena_operation_body(
    *,
    arena_command: str,
    arena_id: str | None = None,
    name: str | None = None,
    request_id: str | None = None,
    after_sequence: int | None = None,
    limit: int | None = None,
    redaction: str | None = None,
    peer_alias: str | None = None,
    roles: list[str] | None = None,
    capabilities: list[str] | None = None,
    reason: str | None = None,
    policy: object | None = None,
    idempotency_key: str | None = None,
    command_id: str | None = None,
    lease_id: str | None = None,
    inbox_item_id: str | None = None,
    application_id: str | None = None,
    kind: str | None = None,
    body_schema: str | None = None,
    body_payload: object | None = None,
    observed_sequence: int | None = None,
    expected_state_version: int | None = None,
    claim_token: str | None = None,
    status: str | None = None,
    error_code: str | None = None,
    sanitized_error: str | None = None,
    retryable: bool | None = None,
    event_id: str | None = None,
    break_glass: bool | None = None,
    cursor: str | None = None,
    result_json: object | None = None,
    outcome_events: list[object] | None = None,
    application_state_cas: object | None = None,
    recipient_selector: dict[str, Any] | None = None,
    action: str | None = None,
    decision_id: str | None = None,
    guess: str | None = None,
    guess_id: str | None = None,
) -> dict[str, Any]:
    """Build the reusable body for one Arena operation request."""
    operation = operation_for_arena_command(arena_command)
    body: dict[str, Any] = {"arena_operation": operation}
    _put(body, "name", name)
    _put(body, "arena_id", arena_id)
    _put(body, "request_id", request_id)
    _put(body, "after_sequence", after_sequence)
    _put(body, "limit", limit)
    _put(body, "redaction", redaction)
    _put(body, "peer_alias", peer_alias)
    if roles:
        body["roles"] = roles
    if capabilities:
        body["capabilities"] = capabilities
    _put(body, "reason", reason)
    _put(body, "policy", policy)
    _put(body, "idempotency_key", idempotency_key)
    _put(body, "command_id", command_id)
    _put(body, "lease_id", lease_id)
    _put(body, "inbox_item_id", inbox_item_id)
    _put(body, "application_id", application_id)
    _put(body, "kind", kind)
    _put(body, "body_schema", body_schema)
    _put(body, "body", body_payload)
    _put(body, "observed_sequence", observed_sequence)
    _put(body, "expected_state_version", expected_state_version)
    _put(body, "claim_token", claim_token)
    _put(body, "status", status)
    _put(body, "error_code", error_code)
    _put(body, "sanitized_error", sanitized_error)
    if retryable is not None:
        body["retryable"] = bool(retryable)
    _put(body, "event_id", event_id)
    if break_glass is not None:
        body["break_glass"] = bool(break_glass)
    if arena_command in {"events", "receive"} and cursor is not None:
        body.pop("after_sequence", None)
        body["cursor"] = cursor
    if operation == "read_private_payload":
        if not body.get("break_glass") and not body.get("lease_id"):
            raise ValueError("--lease-id is required")
        if body.get("break_glass") and not body.get("reason"):
            raise ValueError("--break-glass requires --reason")
    _put(body, "result_json", result_json)
    if outcome_events:
        body["outcome_events"] = outcome_events
    _put(body, "application_state_cas", application_state_cas)
    if operation == "submit_private_command" and arena_command not in {
        "charades_act",
        "charades_guess",
        "holdem_action",
        "holdem_showdown",
    }:
        if recipient_selector is None:
            raise ValueError("one recipient selector is required")
        body["recipient_selector"] = recipient_selector
    if arena_command in {"charades_act", "charades_guess"}:
        body["application_id"] = CHARADES_APPLICATION_ID
        body["recipient_selector"] = {"role": "referee"}
        if arena_command == "charades_act":
            body["kind"] = CHARADES_ACTOR_ACTION_KIND
            body["body_schema"] = CHARADES_ACTOR_ACTION_SCHEMA
            body["body"] = {"action": action}
        else:
            body["kind"] = CHARADES_GUESS_KIND
            body["body_schema"] = CHARADES_GUESS_SCHEMA
            body["body"] = {"guess": guess}
            if guess_id is not None:
                body["body"]["guess_id"] = guess_id
    if arena_command == "holdem_action":
        body["application_id"] = HOLDEM_APPLICATION_ID
        body["kind"] = HOLDEM_PLAYER_ACTION_KIND
        body["body_schema"] = HOLDEM_PLAYER_ACTION_SCHEMA
        body["body"] = {"decision_id": decision_id, "response": action}
    if arena_command == "holdem_showdown":
        body["application_id"] = HOLDEM_APPLICATION_ID
        body["kind"] = HOLDEM_SHOWDOWN_RESPONSE_KIND
        body["body_schema"] = HOLDEM_SHOWDOWN_RESPONSE_SCHEMA
        body["body"] = {"decision_id": decision_id, "response": action}
    return body


def build_arena_operation_envelope(
    *,
    arena_peer: str,
    operation: str,
    body: dict[str, Any],
    sender: str | None = None,
) -> UmfEnvelope:
    """Build an ordinary UMF request envelope for a non-dispatch Arena operation."""
    return UmfEnvelope(
        message_id=str(uuid.uuid4()),
        sender=sender or getpass.getuser(),
        recipient=f"{arena_peer}@arena",
        message_type="request.handle_message",
        content_type="application/json",
        body=body,
        metadata=EnvelopeMetadata(
            invoked_capability=f"arena.{operation}",
            extensions={"p3394_arena": {"operation": operation}},
        ),
    )


def build_arena_dispatch_envelope(
    *,
    arena_id: str,
    arena_peer: str,
    peer_ref: str,
    prompt: str,
    session_id: str,
    sender: str | None = None,
    lease_id: str | None = None,
    recipient: dict[str, Any] | None = None,
    required_roles: list[str] | None = None,
    required_capabilities: list[str] | None = None,
    command_id: str | None = None,
    idempotency_key: str | None = None,
    command_id_prefix: str = "cmd:",
    idempotency_key_prefix: str = "idem:",
    canonical_session_id: str | None = None,
    include_arena_id_in_metadata: bool = False,
) -> UmfEnvelope:
    """Build the shared Arena dispatch envelope without sending it."""
    operation = "dispatch"
    body: dict[str, Any] = {
        "arena_operation": operation,
        "arena_id": arena_id,
        "session_id": session_id,
        "prompt": prompt,
        "recipient": recipient if recipient is not None else {"peer_ref": peer_ref},
        "command_id": command_id or f"{command_id_prefix}{uuid.uuid4().hex}",
        "idempotency_key": idempotency_key or f"{idempotency_key_prefix}{uuid.uuid4().hex}",
    }
    if lease_id is not None:
        body["lease_id"] = lease_id
    if required_roles:
        body["required_roles"] = required_roles
    if required_capabilities:
        body["required_capabilities"] = required_capabilities

    arena_extension: dict[str, Any] = {"operation": operation}
    if include_arena_id_in_metadata:
        arena_extension["arena_id"] = arena_id

    return UmfEnvelope(
        message_id=str(uuid.uuid4()),
        sender=sender or getpass.getuser(),
        recipient=f"{arena_peer}@arena",
        message_type="request.handle_message",
        content_type="application/json",
        body=body,
        canonical_session_id=canonical_session_id,
        metadata=EnvelopeMetadata(
            invoked_capability="arena.dispatch",
            extensions={"p3394_arena": arena_extension},
        ),
    )


def extract_arena_operation_body(report: _ArenaInvocationReportLike) -> object | None:
    """Extract the Arena operation body from an invocation-like report."""
    delivered_envelope = getattr(report, "delivered_envelope", None)
    if delivered_envelope is not None:
        return delivered_envelope.body
    error_envelope = getattr(report, "error_envelope", None)
    if error_envelope is not None:
        return error_envelope.body
    violation = getattr(report, "violation", None)
    if violation is not None:
        return {"violation": violation.model_dump(mode="json")}
    return None


def _compact(selector: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in selector.items() if value is not None}


def _put(body: dict[str, Any], key: str, value: object | None) -> None:
    if value is not None:
        body[key] = value
