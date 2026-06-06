"""CLI input-form normalizers for the four canonical -m / -p / -z / -s forms.

Sub-agent 4.3 deliverable per plan/phase-04-adapters-cli.md §5.3.

These are PURE FUNCTIONS with no I/O.  Each accepts raw CLI input and
returns an in-memory ``UmfEnvelope`` (plus, for ``-z``, a list of
``Attachment`` objects).  The channel adapter dispatches to these
normalizers; the base class ``process_inbound`` driver catches
``pydantic.ValidationError`` (CLI-005) and ``ValueError`` (CLI-006,
CLI-004, CLI-003) and converts them to ``agent.error`` envelopes.

Spec: specs/02-channel-and-channel-adapter.md — "I/O Form",
      "CLI Session-Management Shorthand", "Standard Error Response".
Plan: plan/phase-04-adapters-cli.md §5.3.

Design decisions:
  A7:  CLI input forms produce a ``UmfEnvelope`` in memory; no disk I/O.
  CLI-003: Unknown ``-s`` verb raises ``ValueError``.
  CLI-004: ``-s use|fetch|close`` without session_id raises ``ValueError``.
           ``-s create`` with session_id raises ``ValueError`` (CLI-008).
  CLI-005: ``-m`` payload that fails Pydantic UMF parsing propagates
           ``pydantic.ValidationError`` up (base catches as CLI-005).
  CLI-006: ``-z`` payload that cannot be unpacked raises ``ValueError``.
  CLI-008: ``-s create`` MUST produce an envelope with
           ``canonical_session_id`` absent.
"""

from __future__ import annotations

import io
import json
import secrets
import uuid
import zipfile
from enum import StrEnum
from typing import Any

from pydantic import (
    ValidationError as _PydanticValidationError,  # noqa: F401 – re-exported for callers
)

from p3394.umf.envelope import Attachment, UmfEnvelope
from p3394.umf.metadata import ServicePrincipal, SessionMode
from p3394.umf.session_bodies import (
    SessionContextFetchBody,
    SessionCreateBody,
    SessionLifecycleTransitionBody,
)

__all__ = [
    "CliInputForm",
    "CliSessionVerb",
    "normalize_m",
    "normalize_p",
    "normalize_s",
    "normalize_z",
]

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class CliInputForm(StrEnum):
    """The four canonical CLI input forms."""

    M = "m"  # canonical UMF JSON (full envelope)
    P = "p"  # plain prompt shorthand
    Z = "z"  # multi-part package (zip archive)
    S = "s"  # session-management shorthand


class CliSessionVerb(StrEnum):
    """Session-management shorthand verbs for the -s form."""

    CREATE = "create"
    USE = "use"
    FETCH = "fetch"
    CLOSE = "close"


# ---------------------------------------------------------------------------
# normalize_m
# ---------------------------------------------------------------------------


def normalize_m(
    raw_json: str | bytes,
    *,
    sender_default: str | None = None,
    recipient_default: str | None = None,
) -> UmfEnvelope:
    """Parse a ``-m`` payload into a ``UmfEnvelope``.

    Raises ``pydantic.ValidationError`` on malformed input.  The adapter
    base class catches this as CLI-005.

    Args:
        raw_json: The raw JSON string or bytes from the ``-m`` flag.
        sender_default: When the JSON omits ``sender``, substitute this
            value.  Passed as ``None`` by callers that want Pydantic to
            reject a missing ``sender``.
        recipient_default: Same for ``recipient``.

    Returns:
        A fully-validated ``UmfEnvelope``.

    Raises:
        pydantic.ValidationError: The payload does not conform to the
            ``UmfEnvelope`` schema (CLI-005).
    """
    if isinstance(raw_json, bytes):
        raw_json = raw_json.decode()

    data: dict[str, Any] = json.loads(raw_json)

    # Apply caller-supplied defaults for sender/recipient when absent.
    if sender_default is not None and "sender" not in data:
        data["sender"] = sender_default
    if recipient_default is not None and "recipient" not in data:
        data["recipient"] = recipient_default

    return UmfEnvelope.model_validate(data)


# ---------------------------------------------------------------------------
# normalize_p
# ---------------------------------------------------------------------------


def normalize_p(
    prompt: str,
    *,
    sender: str,
    recipient: str,
    invoked_capability: str,
) -> UmfEnvelope:
    """Wrap a plain prompt string into a ``UmfEnvelope``.

    The prompt becomes the message body verbatim; ``content_type`` is
    ``"text/plain"``; ``message_type`` is ``"request.handle_message"``
    (conservative speech-act that matches the ``request`` SpeechAct
    prefix used by Phase 3 ``authorize()``).

    Args:
        prompt: The raw prompt text.
        sender: The sending agent/user identifier.
        recipient: The receiving agent endpoint.
        invoked_capability: The manifest capability name to target.

    Returns:
        A ``UmfEnvelope`` wrapping the prompt.
    """
    from p3394.umf.envelope import EnvelopeMetadata

    metadata = EnvelopeMetadata(invoked_capability=invoked_capability)
    return UmfEnvelope(
        message_id=str(uuid.uuid4()),
        sender=sender,
        recipient=recipient,
        message_type="request.handle_message",
        content_type="text/plain",
        body=prompt,
        metadata=metadata,
    )


# ---------------------------------------------------------------------------
# normalize_z
# ---------------------------------------------------------------------------


def normalize_z(
    package_bytes: bytes,
    *,
    sender: str,
    recipient: str,
    invoked_capability: str,
) -> tuple[UmfEnvelope, list[Attachment]]:
    """Open a ``-z`` zip package in memory and return envelope + attachments.

    The zip archive MUST contain a ``manifest.json`` file that supplies
    the envelope shape (it is parsed as a ``UmfEnvelope``).  All other
    entries in the archive become ``Attachment`` objects with
    ``inline_data`` carrying their base64-encoded content.

    Per plan §3 A7, this function NEVER writes to disk.

    Args:
        package_bytes: Raw bytes of the ``.zip`` archive.
        sender: Applied as ``sender_default`` when ``manifest.json``
            omits ``sender``.
        recipient: Applied as ``recipient_default`` when ``manifest.json``
            omits ``recipient``.
        invoked_capability: Applied to ``metadata.invoked_capability``
            when ``manifest.json`` omits it.

    Returns:
        ``(envelope, attachments)`` where ``attachments`` is a (possibly
        empty) list of ``Attachment`` instances and the envelope's
        ``metadata.extensions["attachments"]`` is populated with a list
        of attachment names.

    Raises:
        ValueError: The bytes are not a valid zip archive (CLI-006).
        pydantic.ValidationError: ``manifest.json`` inside the zip does
            not conform to ``UmfEnvelope`` schema.
    """
    import base64

    try:
        zf = zipfile.ZipFile(io.BytesIO(package_bytes))
    except zipfile.BadZipFile as exc:
        raise ValueError(f"CLI-006: cannot open zip archive: {exc}") from exc

    with zf:
        names = zf.namelist()

        # Locate manifest.json (case-sensitive per zip spec).
        if "manifest.json" not in names:
            raise ValueError(
                "CLI-006: zip archive does not contain 'manifest.json'; "
                "expected: manifest.json + zero or more attachment files."
            )

        manifest_bytes = zf.read("manifest.json")
        manifest_data: Any = json.loads(manifest_bytes.decode())

        # Apply defaults the caller supplies.
        if sender and "sender" not in manifest_data:
            manifest_data["sender"] = sender
        if recipient and "recipient" not in manifest_data:
            manifest_data["recipient"] = recipient

        # Ensure metadata.invoked_capability is set.
        if invoked_capability:
            md = manifest_data.setdefault("metadata", {})
            if "invoked_capability" not in md:
                md["invoked_capability"] = invoked_capability

        # Build attachments from every other entry.
        attachment_names: list[str] = [n for n in names if n != "manifest.json"]
        attachments: list[Attachment] = []
        for name in attachment_names:
            entry_bytes = zf.read(name)
            encoded = base64.b64encode(entry_bytes).decode()
            # Guess content type from extension (best-effort).
            import mimetypes

            mime, _ = mimetypes.guess_type(name)
            content_type = mime or "application/octet-stream"
            attachments.append(
                Attachment(
                    content_type=content_type,
                    inline_data=encoded,
                    description=name,
                )
            )

        # Record attachment names in metadata.extensions so the handler
        # can discover them without re-parsing (plan §5.3 A7).
        manifest_data.setdefault("metadata", {}).setdefault("extensions", {})["attachments"] = (
            attachment_names
        )

        # Validate the composite manifest data.
        envelope = UmfEnvelope.model_validate(manifest_data)

    return envelope, attachments


# ---------------------------------------------------------------------------
# normalize_s
# ---------------------------------------------------------------------------


def normalize_s(
    verb: CliSessionVerb,
    *,
    sender: str,
    recipient: str,
    session_id: str | None = None,
    create_body: SessionCreateBody | None = None,
) -> UmfEnvelope:
    """Build the ``session.*`` UMF envelope for an ``-s`` shorthand verb.

    Mapping:
      ``CREATE``  → ``message_type="session.create"``; ``canonical_session_id``
                    MUST be absent (CLI-008 / §3 bootstrap invariant).
      ``USE``     → ``message_type="request.handle_message"``; body is an
                    empty dict; ``canonical_session_id=session_id``.
      ``FETCH``   → ``message_type="session.context.fetch"``; body is a
                    ``SessionContextFetchBody``; ``canonical_session_id=session_id``.
      ``CLOSE``   → ``message_type="session.lifecycle.transition"`` to
                    ``LifecycleState.CLOSED``; body is a
                    ``SessionLifecycleTransitionBody``;
                    ``canonical_session_id=session_id``.

    Args:
        verb: Which session shorthand to normalise.
        sender: The sending agent/user identifier.
        recipient: The receiving agent endpoint.
        session_id: The canonical session id (required for USE/FETCH/CLOSE;
            MUST be absent for CREATE).
        create_body: Optional pre-built ``SessionCreateBody`` for CREATE
            (if ``None``, a minimal root-session body is constructed with
            a random nonce and a synthetic initiator principal).

    Returns:
        A ``UmfEnvelope`` ready for ``process_inbound``.

    Raises:
        ValueError: CLI-004 — session_id supplied for CREATE; or
            session_id absent for USE/FETCH/CLOSE.
        ValueError: CLI-003 — unknown verb (should not occur via enum but
            defensive in case of raw string promotion).
    """

    if verb == CliSessionVerb.CREATE:
        return _normalize_s_create(
            sender=sender,
            recipient=recipient,
            session_id=session_id,
            create_body=create_body,
        )

    if verb == CliSessionVerb.USE:
        return _normalize_s_use(sender=sender, recipient=recipient, session_id=session_id)

    if verb == CliSessionVerb.FETCH:
        return _normalize_s_fetch(sender=sender, recipient=recipient, session_id=session_id)

    if verb == CliSessionVerb.CLOSE:
        return _normalize_s_close(sender=sender, recipient=recipient, session_id=session_id)

    # Defensive: CliSessionVerb is a StrEnum; callers using the enum cannot
    # reach here. String-promoted callers can.
    raise ValueError(
        f"CLI-003: unknown -s verb {verb!r}; must be one of: create, use, fetch, close."
    )


# ---------------------------------------------------------------------------
# Private helpers for each -s verb
# ---------------------------------------------------------------------------


def _normalize_s_create(
    *,
    sender: str,
    recipient: str,
    session_id: str | None,
    create_body: SessionCreateBody | None,
) -> UmfEnvelope:
    """Build a ``session.create`` envelope.

    CLI-004: rejects a supplied ``session_id`` (bootstrap MUST NOT carry
    a canonical_session_id on the outbound request).
    CLI-008: canonical_session_id MUST be absent.
    """
    from p3394.umf.envelope import EnvelopeMetadata

    if session_id is not None:
        raise ValueError(
            "CLI-004: -s create MUST NOT be supplied a session-id positional "
            "argument; the canonical_session_id is issued by the session owner "
            "in the response, never supplied by the initiator (§3 bootstrap)."
        )

    if create_body is None:
        # Build a minimal root-session body.
        create_body = SessionCreateBody(
            message_type="session.create",
            requested_mode=SessionMode.SESSION,
            initiator_principal=ServicePrincipal(
                person=sender,
                org="cli",
                role="initiator",
            ),
            declared_channel="cli",
            nonce=secrets.token_hex(16),
        )

    metadata = EnvelopeMetadata(invoked_capability="session_management")
    return UmfEnvelope(
        message_id=str(uuid.uuid4()),
        sender=sender,
        recipient=recipient,
        message_type="session.create",
        content_type="application/json",
        body=create_body,
        # canonical_session_id MUST be absent (CLI-008 / §3 invariant 4).
        canonical_session_id=None,
        metadata=metadata,
    )


def _normalize_s_use(
    *,
    sender: str,
    recipient: str,
    session_id: str | None,
) -> UmfEnvelope:
    """Build a ``request.handle_message`` envelope tagged with ``session_id``."""
    from p3394.umf.envelope import EnvelopeMetadata

    if session_id is None:
        raise ValueError("CLI-004: -s use requires a session-id positional argument.")

    metadata = EnvelopeMetadata(invoked_capability="handle_message")
    return UmfEnvelope(
        message_id=str(uuid.uuid4()),
        sender=sender,
        recipient=recipient,
        message_type="request.handle_message",
        content_type="application/json",
        body={},
        canonical_session_id=session_id,
        metadata=metadata,
    )


def _normalize_s_fetch(
    *,
    sender: str,
    recipient: str,
    session_id: str | None,
) -> UmfEnvelope:
    """Build a ``session.context.fetch`` envelope."""
    from p3394.umf.envelope import EnvelopeMetadata

    if session_id is None:
        raise ValueError("CLI-004: -s fetch requires a session-id positional argument.")

    body = SessionContextFetchBody(
        message_type="session.context.fetch",
        session_id=session_id,
    )
    metadata = EnvelopeMetadata(invoked_capability="session_management")
    return UmfEnvelope(
        message_id=str(uuid.uuid4()),
        sender=sender,
        recipient=recipient,
        message_type="session.context.fetch",
        content_type="application/json",
        body=body,
        canonical_session_id=session_id,
        metadata=metadata,
    )


def _normalize_s_close(
    *,
    sender: str,
    recipient: str,
    session_id: str | None,
) -> UmfEnvelope:
    """Build a ``session.lifecycle.transition`` (→ CLOSED) envelope."""
    from p3394.umf.envelope import EnvelopeMetadata

    if session_id is None:
        raise ValueError("CLI-004: -s close requires a session-id positional argument.")

    body = SessionLifecycleTransitionBody.model_validate(
        {
            "message_type": "session.lifecycle.transition",
            "session_id": session_id,
            "expected_epoch": 0,
            "from": "open",
            "to": "closing",
            "reason": "CLI -s close requested by operator.",
        }
    )
    metadata = EnvelopeMetadata(invoked_capability="session_management")
    return UmfEnvelope(
        message_id=str(uuid.uuid4()),
        sender=sender,
        recipient=recipient,
        message_type="session.lifecycle.transition",
        content_type="application/json",
        body=body,
        canonical_session_id=session_id,
        metadata=metadata,
    )
