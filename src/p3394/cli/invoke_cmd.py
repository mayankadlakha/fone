"""``fone invoke`` subcommand.

Sub-agent 4.3 deliverable per plan/phase-04-adapters-cli.md §5.3.
Sub-agent 5.3 extends with ``--target <url>`` flag (Phase 5 A18).

Drives one inbound message through the channel adapter pipeline:
  - load the manifest (Phase 2's loader);
  - dispatch the input form (-m / -p / -z / -s) to the matching
    normalizer (sub-agent 4.3's ``cli_input_forms``);
  - when ``--target`` is supplied: construct an ``OpenApiOutboundClient``
    and POST the envelope to the target URL (Phase 5 A18);
  - otherwise: construct a ``CliChannelAdapter`` (sub-agent 4.2);
  - run ``adapter.process_inbound(raw_input)`` OR ``client.send(...)``;
  - render an ``InvocationReport`` (human or JSON).

CLI contract (plan §5.3 + Phase 5 §3 A18):
  fone invoke <manifest>
      (-m PATH | -p PROMPT | -z PATH | -s VERB [SESSION_ID])
      [--json] [--capability NAME]
      [--target URL]

Exit codes:
  0  Inbound was DELIVERED (router accepted it; no agent.error).
  1  Inbound was ERRORED (any pipeline step produced agent.error).
  2  I/O failure (manifest unreadable / file missing / etc.).
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import json
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from p3394.adapters.base import AdapterPipelineResult
from p3394.audit.log import get_outbound_audit_writer, utc_now_iso

if TYPE_CHECKING:
    from p3394.adapters.cli_adapter import CliChannelAdapter
from p3394.adapters.cli_input_forms import (
    CliInputForm,
    CliSessionVerb,
    normalize_m,
    normalize_p,
    normalize_s,
    normalize_z,
)
from p3394.manifest import AgentManifest, ManifestLoadError, load_manifest
from p3394.security import SecurityViolation, ViolationSeverity
from p3394.umf import ReasonCode, UmfEnvelope

_SHORTHAND_CITATION = "specs/02-channel-and-channel-adapter.md *CLI Session-Management Shorthand*"

__all__ = [
    "InvocationOutcome",
    "InvocationReport",
    "invoke",
    "register",
    "render_human",
    "render_json",
]


# ---------------------------------------------------------------------------
# Stable contract: InvocationReport
# ---------------------------------------------------------------------------


class InvocationOutcome(BaseModel):
    """Stable enum-like wrapper used for typing only (uses Literal in fields)."""

    model_config = ConfigDict(extra="forbid", frozen=True)


_OUTCOME_DELIVERED: Literal["delivered"] = "delivered"
_OUTCOME_ERRORED: Literal["errored"] = "errored"


class InvocationReport(BaseModel):
    """Stable JSON contract — Phase 9's harness shells out and parses this.

    Fields MUST NOT be removed without a ``schema_version`` bump. Fields
    MAY be added if defaulted (consumers MUST tolerate unknown fields).
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0.0"] = "1.0.0"
    manifest_path: str
    form: Literal["m", "p", "z", "s"]
    outcome: Literal["delivered", "errored"]
    delivered_envelope: UmfEnvelope | None = None
    error_envelope: UmfEnvelope | None = None
    violation: SecurityViolation | None = None
    warnings: list[SecurityViolation] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Subparser registration
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]  # pragma: no cover — argparse glue
    """Register the ``invoke`` verb onto *subparsers*."""
    invoke_parser = subparsers.add_parser(
        "invoke",
        help="Invoke an agent (load a manifest and drive one inbound message).",
        description=(
            "Drive a single inbound message through the fone pipeline.\n\n"
            "Use one of -m / -p / -z / -s to supply the input. By default the "
            "message runs through the local CLI adapter; pass --target to POST "
            "the envelope to a remote agent over HTTP instead.\n\n"
            "Exit codes:\n"
            "  0  Inbound was delivered (no agent.error).\n"
            "  1  Inbound errored (pipeline produced agent.error).\n"
            "  2  I/O failure (file missing / unreadable manifest)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    invoke_parser.add_argument(
        "manifest",
        metavar="<manifest>",
        nargs="?",
        default=None,
        help=(
            "Path to the agent manifest (yaml / yml / json). When omitted, "
            "uses .p3394/active.yaml if a manifest has been loaded with "
            "'fone manifest load'."
        ),
    )
    form_group = invoke_parser.add_mutually_exclusive_group(required=True)
    form_group.add_argument(
        "-m",
        dest="m_path",
        metavar="PATH",
        help="Canonical UMF JSON envelope on disk (the -m form).",
    )
    form_group.add_argument(
        "-p",
        dest="p_prompt",
        metavar="PROMPT",
        help="Plain prompt shorthand; wrapped as a text/plain UMF envelope.",
    )
    form_group.add_argument(
        "-z",
        dest="z_path",
        metavar="PATH",
        help="Multi-part package (zip) containing manifest.json + attachments.",
    )
    form_group.add_argument(
        "-s",
        dest="s_verb",
        metavar="VERB",
        help="Session-management shorthand: create | use | fetch | close.",
    )
    invoke_parser.add_argument(
        "session_id",
        nargs="?",
        default=None,
        metavar="[SESSION_ID]",
        help="Required positional after -s use|fetch|close (and forbidden for -s create).",
    )
    invoke_parser.add_argument(
        "--capability",
        dest="capability",
        metavar="NAME",
        default=None,
        help="Capability name to invoke (defaults to the sole capability if there is one).",
    )
    invoke_parser.add_argument(
        "--json",
        dest="json",
        action="store_true",
        default=False,
        help="Emit InvocationReport JSON to stdout instead of the human report.",
    )
    target_group = invoke_parser.add_mutually_exclusive_group()
    target_group.add_argument(
        "--target",
        dest="target",
        metavar="URL",
        default=None,
        help=(
            "Remote agent base URL (e.g. https://agent.example.com/). "
            "When set, the envelope is POSTed to <URL>/m over HTTP instead "
            "of being driven through the local CLI adapter pipeline. "
            "The <manifest> argument still supplies the LOCAL agent identity "
            "used for delegation-hop signing of the outbound envelope. "
            "Mutually exclusive with --peer."
        ),
    )
    target_group.add_argument(
        "--peer",
        dest="peer",
        metavar="ALIAS",
        default=None,
        help=(
            "Wallet alias of the remote peer to invoke. "
            "Loads the wallet entry, resolves credentials, and builds the "
            "matching authenticator. Mutually exclusive with --target. "
            "If the peer has more than one channel, --channel is required."
        ),
    )
    invoke_parser.add_argument(
        "--channel",
        dest="channel",
        metavar="ID",
        default=None,
        help=(
            "Channel id to use when --peer is specified. "
            "Required when the peer has more than one channel; "
            "optional when there is exactly one."
        ),
    )
    invoke_parser.add_argument(
        "--session-store",
        dest="session_store",
        metavar="STORE",
        default=None,
        help=(
            "Session store URI. ``sqlite://PATH`` for SQLite-backed persistence "
            "(survives across CLI invocations; required when using -s "
            "use|fetch|close against a session created by an earlier "
            "invocation), or ``memory`` / omitted for the default in-memory "
            "store."
        ),
    )
    invoke_parser.add_argument(
        "--server-secret-from",
        dest="server_secret_from",
        metavar="SOURCE",
        default="env",
        help=(
            "Source of the server secret used to derive canonical session IDs. "
            "``env`` (default) reads the P3394_SERVER_SECRET environment "
            "variable, falling through to a secret file then to an ephemeral "
            "random secret. ``file:PATH`` reads the secret from PATH. "
            "``ephemeral`` forces a per-process random secret (emits "
            "STO-100-E aborts when combined with --session-store sqlite://."
        ),
    )
    invoke_parser.add_argument(
        "--arena",
        dest="arena",
        metavar="ARENA_ID",
        default=None,
        help=(
            "Explicit Arena room id for this invocation. Adds Arena context to "
            "metadata.extensions; it does not resume any room implicitly."
        ),
    )
    invoke_parser.add_argument(
        "--session",
        dest="explicit_session",
        metavar="SESSION_ID",
        default=None,
        help=(
            "Explicit canonical session id to attach to this invocation when "
            "not using the -s shorthand."
        ),
    )
    invoke_parser.add_argument(
        "--forward-assertion",
        dest="forward_assertion",
        metavar="PATH-or--",
        default=None,
        help=(
            "Path to a file containing a JWS assertion string to forward as "
            "the 'act' claim in the outbound private_key_jwt assertion (proxy "
            "mode). Use '-' to read from stdin. Only meaningful when "
            "--peer is specified and the peer's auth kind is private_key_jwt. "
            "Enables chain forwarding per Phase 13 §C.6 (plan/phase-13-"
            "asymmetric-keys.md). Empty files and non-string content are "
            "rejected with INVALID-FORWARD-ASSERTION."
        ),
    )
    invoke_parser.set_defaults(func=_dispatch)


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------


def _dispatch(args: argparse.Namespace) -> int:  # pragma: no cover — asyncio glue
    """Sync entry point that argparse calls; bridges to the async runner."""
    return asyncio.run(invoke(args))


async def invoke(args: argparse.Namespace) -> int:
    """Run the invoke pipeline asynchronously.

    Steps:
      1. Resolve which form was supplied; build ``CliRawInput``.
      2. Load the manifest; resolve the invoked capability.
      3a. When ``--target`` is set: construct ``OpenApiOutboundClient`` and
          POST the envelope to the target URL (Phase 5 A18).
      3b. Otherwise: construct a ``CliChannelAdapter`` (gracefully handle
          the case where sub-agent 4.2's module is not present yet).
      4. Call ``adapter.process_inbound(raw_input)`` or ``client.send(...)``.
      5. Render the ``InvocationReport`` to stdout.

    Returns:
        0 on delivered, 1 on errored, 2 on I/O failure.
    """
    # Phase 11 A8: positional <manifest> is optional; fall back to
    # ``.p3394/active.yaml`` when omitted.
    if args.manifest is None:
        active = Path.cwd() / ".p3394" / "active.yaml"
        if not active.exists():
            print(
                "No manifest specified and no active manifest loaded. "
                "Use 'fone manifest load <path>' or pass a "
                "manifest argument.",
                file=sys.stderr,
            )
            return 1
        manifest_path = active
    else:
        manifest_path = Path(args.manifest)

    # Step 2 — load manifest (early so I/O failure → exit 2 before doing
    # adapter construction).
    try:
        manifest = load_manifest(manifest_path)
    except (ManifestLoadError, ValidationError) as exc:
        print(f"fone invoke: cannot load manifest: {exc}", file=sys.stderr)
        return 2

    # Step 1 — resolve form + build the inbound envelope.
    try:
        form, envelope = _build_envelope(args, manifest)
        envelope = _apply_arena_context(args, envelope)
    except _InvocationInputError as exc:
        # CLI-003 / CLI-004 surfaced from normalize_X.
        report = _make_error_report(
            manifest_path=manifest_path,
            form=exc.form,
            violation=exc.violation,
        )
        _emit(report, args.json)
        return 1
    except FileNotFoundError as exc:
        print(f"fone invoke: cannot read input file: {exc}", file=sys.stderr)
        return 2
    except ValidationError as exc:
        # CLI-005 — malformed -m / -z payload that fails Pydantic parse.
        violation = SecurityViolation(
            code="CLI-005",
            severity=ViolationSeverity.ERROR,
            message=f"Inbound envelope failed UMF validation: {exc}",
            spec_citation="specs/02-channel-and-channel-adapter.md *Standard Error Response*",
            json_pointer="/body",
            reason_code=ReasonCode.MALFORMED_INPUT,
        )
        report = _make_error_report(
            manifest_path=manifest_path,
            form=_resolve_form_letter(args),
            violation=violation,
        )
        _emit(report, args.json)
        return 1
    except ValueError as exc:
        # CLI-009 — unknown / ambiguous --capability surfaced from
        # _resolve_capability; CLI-006 — corrupt -z archive.
        violation = SecurityViolation(
            code="CLI-009",
            severity=ViolationSeverity.ERROR,
            message=str(exc),
            spec_citation="specs/02-channel-and-channel-adapter.md *Standard Error Response*",
            json_pointer="/argv",
            reason_code=ReasonCode.UNKNOWN_CAPABILITY,
        )
        report = _make_error_report(
            manifest_path=manifest_path,
            form=_resolve_form_letter(args),
            violation=violation,
        )
        _emit(report, args.json)
        return 1

    # Step 3a — outbound path: either --target URL or --peer ALIAS.
    target_url: str | None = getattr(args, "target", None)
    peer_alias: str | None = getattr(args, "peer", None)
    channel_id: str | None = getattr(args, "channel", None)
    forward_assertion_arg: str | None = getattr(args, "forward_assertion", None)

    # Guard: P3394_OUTBOUND_BEARER_TOKEN has been removed.
    import os as _os

    if _os.environ.get("P3394_OUTBOUND_BEARER_TOKEN") and not target_url and not peer_alias:
        print(
            "P3394_OUTBOUND_BEARER_TOKEN is removed. Run:\n"
            "  fone peers add <alias> --channel <id> --url <url> "
            "--audience <aud> --auth bearer "
            "--secret-from env:P3394_OUTBOUND_BEARER_TOKEN\n"
            "  (then use --peer <alias>).",
            file=sys.stderr,
        )
        return 1

    # Resolve --forward-assertion: read from file or stdin.
    forward_assertion: str | None = None
    if forward_assertion_arg is not None:
        if forward_assertion_arg == "-":
            raw_jws = sys.stdin.read().strip()
        else:
            try:
                raw_jws = Path(forward_assertion_arg).read_text(encoding="utf-8").strip()
            except OSError as exc:
                print(
                    f"fone invoke: cannot read --forward-assertion file: {exc}",
                    file=sys.stderr,
                )
                return 2
        if not raw_jws:
            print(
                "fone invoke: --forward-assertion: empty input. "
                "Provide a non-empty JWS assertion string. "
                "(INVALID-FORWARD-ASSERTION)",
                file=sys.stderr,
            )
            return 1
        # Basic sanity: a JWS has three base64url segments separated by dots.
        if raw_jws.count(".") < 2:
            print(
                "fone invoke: --forward-assertion: content does not look like a "
                "JWS (expected three base64url segments separated by '.'). "
                "(INVALID-FORWARD-ASSERTION)",
                file=sys.stderr,
            )
            return 1
        forward_assertion = raw_jws

    if peer_alias is not None:
        result_outbound = await _invoke_outbound_peer(
            envelope,
            peer_alias=peer_alias,
            channel_id=channel_id,
            manifest_path=manifest_path,
            form=form,
            forward_assertion=forward_assertion,
        )
        report_outbound, exit_code = result_outbound
        _emit(report_outbound, args.json)
        return exit_code

    if target_url is not None:
        result_outbound = await _invoke_outbound(
            envelope, target_url=target_url, manifest_path=manifest_path, form=form
        )
        report_outbound, exit_code = result_outbound
        _emit(report_outbound, args.json)
        return exit_code

    # Step 3b — local adapter path (Phase 4 behaviour preserved).
    from p3394.session.canonical_id import SessionStoreSecretRequiredError

    try:
        adapter = _build_cli_adapter(
            manifest,
            session_store_arg=getattr(args, "session_store", None),
            server_secret_from_arg=getattr(args, "server_secret_from", "env"),
        )
    except _AdapterNotAvailableError as exc:
        print(f"fone invoke: {exc}", file=sys.stderr)
        return 2
    except SessionStoreSecretRequiredError as exc:
        print(f"fone invoke: {exc}", file=sys.stderr)
        return 2

    # Step 4 — drive the pipeline. The CliChannelAdapter expects a
    # CliRawInput-shaped object; for Phase 4 we pre-feed the normalized
    # envelope so process_inbound receives an UmfEnvelope directly. The
    # adapter's normalize_to_umf detects "envelope-already-normalized"
    # form and short-circuits.
    result = await adapter.process_inbound(envelope)

    # Step 5 — render report.
    report = _build_report(manifest_path, form, result)
    _emit(report, args.json)
    return 0 if result.kind == "delivered" else 1


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


class _InvocationInputError(Exception):
    """Raised for CLI-003/004/008 input-form errors before adapter dispatch."""

    def __init__(self, form: Literal["m", "p", "z", "s"], violation: SecurityViolation) -> None:
        super().__init__(violation.message)
        self.form = form
        self.violation = violation


class _AdapterNotAvailableError(Exception):
    """Raised when the CliChannelAdapter module is not importable."""


def _build_envelope(
    args: argparse.Namespace,
    manifest: AgentManifest,
) -> tuple[Literal["m", "p", "z", "s"], UmfEnvelope]:
    """Dispatch on the form flag and return ``(form_letter, envelope)``."""
    sender = _resolve_sender()
    recipient = _resolve_recipient(manifest)
    capability = _resolve_capability(args.capability, manifest)

    if args.m_path is not None:
        raw = Path(args.m_path).read_bytes()
        envelope = normalize_m(raw, sender_default=sender, recipient_default=recipient)
        return CliInputForm.M.value, envelope
    if args.p_prompt is not None:
        envelope = normalize_p(
            args.p_prompt,
            sender=sender,
            recipient=recipient,
            invoked_capability=capability,
        )
        return CliInputForm.P.value, envelope
    if args.z_path is not None:
        raw = Path(args.z_path).read_bytes()
        envelope, _attachments = normalize_z(
            raw,
            sender=sender,
            recipient=recipient,
            invoked_capability=capability,
        )
        return CliInputForm.Z.value, envelope
    if args.s_verb is not None:
        return _build_envelope_s(args, sender=sender, recipient=recipient)

    # argparse mutually-exclusive group with required=True ensures one of
    # the four flags is set; this branch is unreachable in practice.
    raise AssertionError("invoke dispatcher reached without a form flag")  # pragma: no cover


def _apply_arena_context(args: argparse.Namespace, envelope: UmfEnvelope) -> UmfEnvelope:
    """Attach explicit Arena/session continuity metadata when requested."""

    arena_id: str | None = getattr(args, "arena", None)
    session_id: str | None = getattr(args, "explicit_session", None)
    if arena_id is None and session_id is None:
        return envelope
    if session_id is not None and envelope.message_type == "session.create":
        raise ValueError("--session cannot be combined with -s create")

    metadata = envelope.metadata.model_copy(deep=True)
    metadata.extensions.setdefault("p3394_arena", {})
    arena_extension = metadata.extensions["p3394_arena"]
    if isinstance(arena_extension, dict):
        if arena_id is not None:
            arena_extension["arena_id"] = arena_id
        if session_id is not None:
            arena_extension["session_id"] = session_id
    canonical_session_id = session_id or envelope.canonical_session_id
    return envelope.model_copy(
        update={
            "canonical_session_id": canonical_session_id,
            "metadata": metadata,
        }
    )


def _build_envelope_s(
    args: argparse.Namespace,
    *,
    sender: str,
    recipient: str,
) -> tuple[Literal["m", "p", "z", "s"], UmfEnvelope]:
    """Handle the ``-s`` shorthand path."""
    raw_verb = args.s_verb
    try:
        verb = CliSessionVerb(raw_verb)
    except ValueError as exc:
        violation = SecurityViolation(
            code="CLI-003",
            severity=ViolationSeverity.ERROR,
            message=(f"Unknown -s verb {raw_verb!r}; must be one of: create, use, fetch, close."),
            spec_citation=_SHORTHAND_CITATION,
            json_pointer="/argv",
            reason_code=ReasonCode.MALFORMED_INPUT,
        )
        raise _InvocationInputError(CliInputForm.S.value, violation) from exc
    try:
        envelope = normalize_s(
            verb,
            sender=sender,
            recipient=recipient,
            session_id=args.session_id,
        )
    except ValueError as exc:
        # CLI-004 / CLI-008 (normalize_s raises with a code in the
        # message; we surface as CLI-004 conservative).
        violation = SecurityViolation(
            code="CLI-004",
            severity=ViolationSeverity.ERROR,
            message=str(exc),
            spec_citation=_SHORTHAND_CITATION,
            json_pointer="/argv",
            reason_code=ReasonCode.MALFORMED_INPUT,
        )
        raise _InvocationInputError(CliInputForm.S.value, violation) from exc
    return CliInputForm.S.value, envelope


def _resolve_form_letter(args: argparse.Namespace) -> Literal["m", "p", "z", "s"]:
    """Best-effort recovery of the form letter when ``_build_envelope`` raises.

    Used by ``invoke``'s exception handlers to populate the
    ``InvocationReport.form`` field even when normalization failed.
    """
    if args.m_path is not None:
        return "m"
    if args.p_prompt is not None:
        return "p"
    if args.z_path is not None:
        return "z"
    if args.s_verb is not None:
        return "s"
    return "m"  # pragma: no cover — argparse mutual-exclusion gates this


def _resolve_sender() -> str:
    """Return the OS user as the default sender for outbound CLI envelopes."""
    import getpass

    return getpass.getuser()


def _resolve_recipient(manifest: AgentManifest) -> str:
    """Return a synthetic recipient identifier from the manifest's CLI tuple."""
    for ch in manifest.channels:
        if str(ch.channel) == "cli":
            return f"{ch.id}@cli"
    # Fall back to the first channel; argparse + CLI invariants normally
    # gate this branch upstream.
    return f"{manifest.channels[0].id}@{manifest.channels[0].channel}"


def _resolve_capability(supplied: str | None, manifest: AgentManifest) -> str:
    """Resolve the invoked capability per CLI-009.

    When ``supplied`` is None and exactly one capability is declared,
    return that one. When multiple are declared, raise ``ValueError`` —
    the caller (``invoke``) maps that to a CLI-009 agent.error.
    """
    declarations = manifest.capability.declarations
    if supplied is not None:
        names = {decl.name for decl in declarations}
        if supplied not in names:
            raise ValueError(
                f"--capability {supplied!r} is not a declared capability; valid: {sorted(names)}."
            )
        return supplied
    if len(declarations) == 1:
        return declarations[0].name
    # Multiple declared and no flag supplied — pick the first non-session_management.
    non_session = [d.name for d in declarations if d.name != "session_management"]
    if len(non_session) == 1:
        return non_session[0]
    return declarations[0].name


# ---------------------------------------------------------------------------
# Outbound audit helpers
# ---------------------------------------------------------------------------


def _outbound_outcome(result: object) -> str:
    """Map an ``OutboundCallResult`` to an audit-log outcome string.

    Outcome vocabulary (Step 12):
      success         — HTTP 2xx, body parsed as UmfEnvelope
      http-error      — HTTP 4xx/5xx from the target
      network-error   — transport failure (DNS, timeout, connection refused)
      auth-fail       — OUT-001 (NullAuthenticator) or 401/403 response
      pin-mismatch    — TLS SPKI pin mismatch (handled at call site)
      errored         — catch-all for other structured error outcomes
    """
    from p3394.adapters.openapi.types import OutboundCallResult

    if not isinstance(result, OutboundCallResult):
        return "errored"

    if result.kind == "delivered":
        return "success"

    # Map specific violation codes to meaningful outcome strings.
    violation = result.violation
    if violation is not None:
        code = violation.code
        if code == "OUT-001":
            return "auth-fail"
        if code == "OUT-002":
            return "network-error"
        if code == "OUT-004":
            status = result.http_status
            if status in (401, 403):
                return "auth-fail"
            return "http-error"

    # Fallback: use http_status to distinguish.
    if result.http_status == 0:
        return "network-error"
    if result.http_status >= 400:
        return "http-error"
    return "errored"


# ---------------------------------------------------------------------------
# Outbound HTTP dispatch (Phase 5 A18 — ``--target`` path)
# ---------------------------------------------------------------------------


async def _invoke_outbound(
    envelope: UmfEnvelope,
    *,
    target_url: str,
    manifest_path: Path,
    form: Literal["m", "p", "z", "s"],
) -> tuple[InvocationReport, int]:
    """POST ``envelope`` to ``target_url`` via ``OpenApiOutboundClient``.

    Uses a ``NullAuthenticator`` by default because the CLI's ``invoke``
    command does not carry authentication credentials for the remote agent.
    Callers that need authentication SHOULD pre-attach a Bearer token or
    API key via the ``--target`` mechanism's deployment configuration.

    For development/testing, ``NullAuthenticator`` triggers OUT-001
    (unauthenticated call) before the HTTP call is made — this is the
    expected behaviour so the user sees a clear error rather than a 401.

    To make an authenticated outbound call, use
    ``fone invoke <manifest> -m <envelope> --target <url>``
    with an authenticator configured via environment variable or a
    deployment wrapper (future Phase 8 / Phase 9 extension).

    Plan: plan/phase-05-openapi.md §3 A18, §5.3.
    """
    try:
        from p3394.adapters.openapi.outbound import (
            NullAuthenticator,
            OpenApiOutboundClient,
        )
    except ImportError as exc:  # pragma: no cover — Phase 5 module always present
        violation = SecurityViolation(
            code="CLI-010",
            severity=ViolationSeverity.ERROR,
            message=(
                f"Phase 5 OpenApiOutboundClient is not available: {exc}. "
                "Ensure Phase 5 is installed."
            ),
            spec_citation="plan/phase-05-openapi.md §3 A18",
            json_pointer="/argv",
            reason_code=ReasonCode.INTERNAL_ERROR,
        )
        report = _make_error_report(
            manifest_path=manifest_path,
            form=form,
            violation=violation,
        )
        return report, 1

    # --target path uses NullAuthenticator (OUT-001 fires; user sees structured error).
    # Use --peer <alias> for authenticated outbound calls.
    authenticator: NullAuthenticator = NullAuthenticator()

    _t0 = time.monotonic()
    async with OpenApiOutboundClient(authenticator=authenticator) as client:
        outbound_result = await client.send(envelope, target_url=target_url)
    _duration_ms = int((time.monotonic() - _t0) * 1000)

    # Step 12: Emit outbound audit record.
    _outcome_str = _outbound_outcome(outbound_result)
    await get_outbound_audit_writer().emit(
        {
            "ts": utc_now_iso(),
            "request_id": outbound_result.request_id,
            "alias": None,
            "channel": None,
            "url": target_url,
            "auth_kind": "none",
            "status": outbound_result.http_status if outbound_result.http_status else None,
            "principal_id_used": getpass.getuser(),
            "duration_ms": _duration_ms,
            "outcome": _outcome_str,
        }
    )

    # Map OutboundCallResult → InvocationReport (reuse existing renderers).
    if outbound_result.kind == "delivered":
        report = InvocationReport(
            manifest_path=str(manifest_path),
            form=form,
            outcome=_OUTCOME_DELIVERED,
            delivered_envelope=outbound_result.response_envelope,
            warnings=[],
        )
        return report, 0
    else:
        report = InvocationReport(
            manifest_path=str(manifest_path),
            form=form,
            outcome=_OUTCOME_ERRORED,
            error_envelope=outbound_result.error_envelope,
            violation=outbound_result.violation,
            warnings=[],
        )
        return report, 1


# ---------------------------------------------------------------------------
# Outbound peer dispatch (Phase M Step 2 — ``--peer`` path)
# ---------------------------------------------------------------------------


async def _invoke_outbound_peer(
    envelope: UmfEnvelope,
    *,
    peer_alias: str,
    channel_id: str | None,
    manifest_path: Path,
    form: Literal["m", "p", "z", "s"],
    forward_assertion: str | None = None,
) -> tuple[InvocationReport, int]:
    """Resolve the wallet entry for *peer_alias* and POST the envelope.

    Steps:
      1. Load the wallet entry.
      2. Resolve the channel (auto-select if exactly one; error if ambiguous).
      3. Resolve the secret via the entry's backend.
      4. Build the matching OutboundAuthenticator.
      5. Build a pinned transport if tls_spki_pin_sha256 is set.
      6. POST the envelope and return an InvocationReport.
      7. Best-effort update of last_used_at after a successful call.

    Args:
        forward_assertion: Raw JWS string read from ``--forward-assertion``
            flag (file or stdin).  When non-None, passed to
            ``OpenApiOutboundClient`` for chain forwarding (proxy mode).
    """
    try:
        from p3394.adapters.openapi.outbound import (
            OpenApiOutboundClient,
            build_authenticator_from_channel,
        )
        from p3394.adapters.openapi.pinning import SpkiPinMismatchError, build_pinned_transport
        from p3394.wallet.secrets import SecretBackendError, resolve_secret
        from p3394.wallet.store import (
            PrivateKeyJwtAuth,
            SecretAuth,
            WalletAliasNotFoundError,
            WalletChannelNotFoundError,
            WalletError,
            load_entry,
            save_entry,
        )
    except ImportError as exc:  # pragma: no cover — modules always present
        violation = SecurityViolation(
            code="CLI-010",
            severity=ViolationSeverity.ERROR,
            message=f"Required module not available: {exc}.",
            spec_citation="plan/phase-m-auth-uplift.md §3",
            json_pointer="/argv",
            reason_code=ReasonCode.INTERNAL_ERROR,
        )
        return _make_error_report(manifest_path=manifest_path, form=form, violation=violation), 1

    # Step 1: Load the wallet entry.
    try:
        entry = load_entry(peer_alias)
    except WalletAliasNotFoundError as exc:
        violation = SecurityViolation(
            code="PEER-001",
            severity=ViolationSeverity.ERROR,
            message=str(exc),
            spec_citation="plan/phase-m-auth-uplift.md §3",
            json_pointer="/argv/--peer",
            reason_code=ReasonCode.INTERNAL_ERROR,
        )
        return _make_error_report(manifest_path=manifest_path, form=form, violation=violation), 1
    except WalletError as exc:
        violation = SecurityViolation(
            code="PEER-002",
            severity=ViolationSeverity.ERROR,
            message=f"Failed to load wallet entry for peer '{peer_alias}': {exc}",
            spec_citation="plan/phase-m-auth-uplift.md §3",
            json_pointer="/argv/--peer",
            reason_code=ReasonCode.INTERNAL_ERROR,
        )
        return _make_error_report(manifest_path=manifest_path, form=form, violation=violation), 1

    # Step 2: Resolve the channel.
    channels = entry.channels
    if channel_id is not None:
        if channel_id not in channels:
            violation = SecurityViolation(
                code="PEER-003",
                severity=ViolationSeverity.ERROR,
                message=(
                    f"Channel '{channel_id}' not found in wallet entry for peer "
                    f"'{peer_alias}'. "
                    f"Available channels: {sorted(channels.keys())}. "
                    "Run 'fone peers show {peer_alias}' to list channels."
                ),
                spec_citation="plan/phase-m-auth-uplift.md §3",
                json_pointer="/argv/--channel",
                reason_code=ReasonCode.INTERNAL_ERROR,
            )
            return (
                _make_error_report(manifest_path=manifest_path, form=form, violation=violation),
                1,
            )
        ch = channels[channel_id]
        resolved_channel_id = channel_id
    else:
        if len(channels) == 1:
            resolved_channel_id, ch = next(iter(channels.items()))
        elif len(channels) == 0:
            violation = SecurityViolation(
                code="PEER-004",
                severity=ViolationSeverity.ERROR,
                message=(
                    f"Peer '{peer_alias}' has no channels configured. "
                    "Add a channel with: fone peers add {peer_alias} --channel <id> ..."
                ),
                spec_citation="plan/phase-m-auth-uplift.md §3",
                json_pointer="/argv/--peer",
                reason_code=ReasonCode.INTERNAL_ERROR,
            )
            return (
                _make_error_report(manifest_path=manifest_path, form=form, violation=violation),
                1,
            )
        else:
            violation = SecurityViolation(
                code="PEER-005",
                severity=ViolationSeverity.ERROR,
                message=(
                    f"Peer '{peer_alias}' has multiple channels: "
                    f"{sorted(channels.keys())}. "
                    "Specify one with --channel <id>."
                ),
                spec_citation="plan/phase-m-auth-uplift.md §3",
                json_pointer="/argv/--channel",
                reason_code=ReasonCode.INTERNAL_ERROR,
            )
            return (
                _make_error_report(manifest_path=manifest_path, form=form, violation=violation),
                1,
            )

    # Step 3: Resolve the secret (only for secret-based auth kinds).
    # PrivateKeyJwtAuth resolves its credential at request time via build_authorization_header().
    secret = ""
    if isinstance(ch.auth, SecretAuth):
        try:
            secret = resolve_secret(ch.auth.secret_ref, recorded_backend=ch.auth.secret_backend)
        except (SecretBackendError, WalletChannelNotFoundError) as exc:
            violation = SecurityViolation(
                code="PEER-006",
                severity=ViolationSeverity.ERROR,
                message=(
                    f"Failed to resolve secret for peer '{peer_alias}' "
                    f"channel '{resolved_channel_id}': {exc}"
                ),
                spec_citation="plan/phase-m-auth-uplift.md §3",
                json_pointer="/auth/secret_ref",
                reason_code=ReasonCode.AUTHENTICATION_FAILED,
            )
            return (
                _make_error_report(manifest_path=manifest_path, form=form, violation=violation),
                1,
            )
    elif isinstance(ch.auth, PrivateKeyJwtAuth):
        # No secret to resolve; PrivateKeyJwtAuthenticator signs at call time.
        pass

    # Step 4: Build the authenticator.
    operator_principal = None
    if isinstance(ch.auth, PrivateKeyJwtAuth):
        try:
            from p3394.security.principal_store import get_entry as _get_principal_entry

            principal_entry = _get_principal_entry(ch.auth.signing_channel)
            if principal_entry is not None:
                operator_principal = principal_entry.principal
        except Exception:  # noqa: BLE001 - principal claims are optional for assertions.
            operator_principal = None
    try:
        authenticator = build_authenticator_from_channel(
            ch,
            secret=secret,
            alias=peer_alias,
            channel_id=resolved_channel_id,
            operator_principal=operator_principal,
        )
    except (ValueError, TypeError) as exc:
        violation = SecurityViolation(
            code="PEER-007",
            severity=ViolationSeverity.ERROR,
            message=f"Cannot build authenticator for peer '{peer_alias}': {exc}",
            spec_citation="plan/phase-m-auth-uplift.md §3",
            json_pointer="/auth/kind",
            reason_code=ReasonCode.INTERNAL_ERROR,
        )
        return _make_error_report(manifest_path=manifest_path, form=form, violation=violation), 1

    envelope = _align_session_create_principal(envelope, operator_principal)

    # Step 5: Build a pinned transport if tls_spki_pin_sha256 is configured.
    pin_sha256: str | None = None
    if ch.pinning is not None:
        pin_sha256 = ch.pinning.tls_spki_pin_sha256

    import urllib.parse as _urlparse
    import httpx as _httpx

    parsed = _urlparse.urlparse(ch.base_url)
    host = parsed.hostname or ch.base_url
    transport = build_pinned_transport(pin_sha256, host)
    timeout = _httpx.Timeout(connect=5.0, read=300.0, write=10.0, pool=5.0)

    # Step 6: POST the envelope.
    _t0 = time.monotonic()
    try:
        async with OpenApiOutboundClient(
            authenticator=authenticator,
            transport=transport,
            timeout=timeout,
            forward_assertion=forward_assertion,
        ) as client:
            outbound_result = await client.send(envelope, target_url=ch.base_url)
    except SpkiPinMismatchError as exc:
        _duration_ms = int((time.monotonic() - _t0) * 1000)
        # Step 12: Emit audit record for pin-mismatch failures.
        await get_outbound_audit_writer().emit(
            {
                "ts": utc_now_iso(),
                "request_id": None,
                "alias": peer_alias,
                "channel": resolved_channel_id,
                "url": ch.base_url,
                "auth_kind": ch.auth.kind,
                "status": None,
                "principal_id_used": getpass.getuser(),
                "duration_ms": _duration_ms,
                "outcome": "pin-mismatch",
            }
        )
        violation = SecurityViolation(
            code="PIN-MISMATCH",
            severity=ViolationSeverity.ERROR,
            message=str(exc),
            spec_citation="plan/phase-m-auth-uplift.md §4",
            json_pointer="/tls/spki",
            reason_code=ReasonCode.AUTHENTICATION_FAILED,
        )
        return _make_error_report(manifest_path=manifest_path, form=form, violation=violation), 1
    _duration_ms = int((time.monotonic() - _t0) * 1000)

    # Step 12: Emit outbound audit record.
    _outcome_str = _outbound_outcome(outbound_result)
    _status_val: int | None = outbound_result.http_status if outbound_result.http_status else None
    # Phase 13 item 14: enrich the audit record for private_key_jwt auth.
    _audit_record: dict[str, object] = {
        "ts": utc_now_iso(),
        "request_id": outbound_result.request_id or None,
        "alias": peer_alias,
        "channel": resolved_channel_id,
        "url": ch.base_url,
        "auth_kind": ch.auth.kind,
        "status": _status_val,
        "principal_id_used": getpass.getuser(),
        "duration_ms": _duration_ms,
        "outcome": _outcome_str,
    }
    if isinstance(ch.auth, PrivateKeyJwtAuth):
        _audit_record["signing_channel"] = ch.auth.signing_channel
        # Resolve the active kid for the signing channel (best-effort; never
        # blocks the request path — key-store read failure silently omits the field).
        try:
            from p3394.keys.store import active_key_for_channel as _active_key_for_channel

            _active_record = _active_key_for_channel(ch.auth.signing_channel)
            _audit_record["signing_kid"] = _active_record.kid
        except Exception:  # noqa: BLE001 — audit enrichment; never break the call path
            pass
        # Phase 13 item 10: actor_chain from OutboundCallResult when forwarding.
        # actor_chain is ordered outermost (this agent) to innermost (original principal).
        # Never contains JWS strings — only iss values (Phase 13 §X logging hygiene).
        if outbound_result.actor_chain:
            _audit_record["actor_chain"] = outbound_result.actor_chain
    await get_outbound_audit_writer().emit(_audit_record)

    # Step 7: Best-effort update of last_used_at on success.
    if outbound_result.kind == "delivered":
        try:
            from datetime import UTC, datetime

            updated_ch = ch.model_copy(update={"last_used_at": datetime.now(tz=UTC)})
            entry.channels[resolved_channel_id] = updated_ch
            save_entry(entry)
        except Exception:  # noqa: BLE001 — best-effort; never block on write failure
            pass

    # Map OutboundCallResult → InvocationReport.
    if outbound_result.kind == "delivered":
        report = InvocationReport(
            manifest_path=str(manifest_path),
            form=form,
            outcome=_OUTCOME_DELIVERED,
            delivered_envelope=outbound_result.response_envelope,
            warnings=[],
        )
        return report, 0
    else:
        report = InvocationReport(
            manifest_path=str(manifest_path),
            form=form,
            outcome=_OUTCOME_ERRORED,
            error_envelope=outbound_result.error_envelope,
            violation=outbound_result.violation,
            warnings=[],
        )
        return report, 1


def _align_session_create_principal(
    envelope: UmfEnvelope,
    operator_principal: object | None,
) -> UmfEnvelope:
    """Align peer ``-s create`` body principal with private-key JWT identity."""
    if envelope.message_type != "session.create" or operator_principal is None:
        return envelope

    from p3394.umf import ServicePrincipal
    from p3394.umf.session_bodies import SessionCreateBody

    if not isinstance(operator_principal, ServicePrincipal):
        return envelope

    try:
        body = SessionCreateBody.model_validate(envelope.body)
    except ValidationError:
        return envelope

    return envelope.model_copy(
        update={
            "body": body.model_copy(update={"initiator_principal": operator_principal}),
        }
    )


# ---------------------------------------------------------------------------
# Adapter construction (4.2 territory; lazy import)
# ---------------------------------------------------------------------------


def _build_cli_adapter(
    manifest: AgentManifest,
    *,
    session_store_arg: str | None = None,
    server_secret_from_arg: str = "env",
) -> CliChannelAdapter:
    """Construct a CliChannelAdapter wired to defaults + a placeholder router.

    Phase 4 handles the case where 4.2's ``cli_adapter`` module is
    available and the case where it is not.
    """
    try:
        from p3394.adapters.cli_adapter import (
            CliChannelAdapter,
            FirstMatchRelationshipMappingRules,
            InMemoryPrincipalMappingRegistry,
        )
    except ImportError as exc:
        raise _AdapterNotAvailableError(
            "Phase 4.2's CliChannelAdapter module is not yet present in the "
            "build (p3394.adapters.cli_adapter). The orchestrator will land "
            "it; until then `invoke` cannot run end-to-end."
        ) from exc

    from p3394.adapters.router import HandleMessageRouter
    from p3394.session.bootstrap import RealSessionBootstrap
    from p3394.session.canonical_id import derive_canonical_session_id
    from p3394.session.dispatcher import RealSessionManagementHandler
    from p3394.session.lifecycle import LifecycleStateMachine
    from p3394.umf import Relationship, ServicePrincipal

    # Best-effort default principal: the OS user maps to a synthetic
    # ServicePrincipal. The role is "initiator" to match the body shape
    # ``normalize_s`` produces for ``-s create`` (cli_input_forms.py); BSR-007
    # rejects mismatches via ``same_party`` (all-three-fields equality).
    # Production deployments override via ``--registry``.
    sender_id = _resolve_sender()
    principal_registry = InMemoryPrincipalMappingRegistry(
        {
            sender_id: ServicePrincipal(
                person=sender_id,
                org="cli",
                role="initiator",
            )
        }
    )
    relationship_rules = FirstMatchRelationshipMappingRules(
        rules=[(lambda _: True, Relationship.OWNER)],
    )

    # Wire the real session_management handler (plan A9 / A14 / A18).
    # Reuse serve_cmd's null helpers and flag resolver — single source of truth (plan A14).
    from p3394.cli.serve_cmd import (
        _NullPrincipalExtractor,
        _NullResourceResolver,
        _resolve_store_and_secret,
    )

    invoke_store, invoke_secret = _resolve_store_and_secret(
        session_store_arg, server_secret_from_arg
    )
    invoke_lifecycle = LifecycleStateMachine()

    def _invoke_canonical_id_factory(p_id: str, ch_sig: str, nonce: str) -> str:
        return derive_canonical_session_id(
            server_secret=invoke_secret,
            principal_id=p_id,
            channel_signature=ch_sig,
            nonce=nonce,
        )

    invoke_bootstrap = RealSessionBootstrap(
        store=invoke_store,
        canonical_id_factory=_invoke_canonical_id_factory,
        lifecycle_machine=invoke_lifecycle,
        resource_resolver=_NullResourceResolver(),
    )

    session_handler = RealSessionManagementHandler(
        store=invoke_store,
        bootstrap=invoke_bootstrap,
        lifecycle_machine=invoke_lifecycle,
        principal_extractor=_NullPrincipalExtractor(),
    )

    class _NotImplementedHandleMessage:
        """Phase 4 placeholder for the user's handle_message capability runtime."""

        async def handle(self, envelope: UmfEnvelope, *, manifest: AgentManifest) -> UmfEnvelope:
            from p3394.security import (
                SecurityViolation as _SV,
            )
            from p3394.security import (
                ViolationSeverity as _Sev,
            )
            from p3394.security import (
                violation_to_agent_error as _vae,
            )
            from p3394.umf import ReasonCode as _RC

            violation = _SV(
                code="CLI-100-W",
                severity=_Sev.ERROR,
                message=(
                    "Phase 4 invoke: no user-supplied handle_message handler is "
                    "wired; the real session_management handler answers session.* "
                    "requests. (This is the development default; deploy "
                    "with --registry to inject a real handler.)"
                ),
                spec_citation="plan/phase-04-adapters-cli.md §5.2 / §5.3",
                json_pointer="/handle_message",
                reason_code=_RC.INTERNAL_ERROR,
            )
            return _vae(
                violation,
                message_id=f"invoke-error:{envelope.message_id}",
                sender=envelope.recipient,
                recipient=envelope.sender,
                correlation_id=envelope.message_id,
            )

    router = HandleMessageRouter(
        session_management=session_handler,
        handle_message=_NotImplementedHandleMessage(),
        manifest=manifest,
    )

    return CliChannelAdapter(
        manifest,
        principal_mapping_registry=principal_registry,
        relationship_mapping_rules=relationship_rules,
        router=router,
    )


# ---------------------------------------------------------------------------
# Report construction + rendering
# ---------------------------------------------------------------------------


def _build_report(
    manifest_path: Path,
    form: Literal["m", "p", "z", "s"],
    result: AdapterPipelineResult,
) -> InvocationReport:
    if result.kind == "delivered":
        return InvocationReport(
            manifest_path=str(manifest_path),
            form=form,
            outcome=_OUTCOME_DELIVERED,
            delivered_envelope=result.envelope,
            warnings=list(result.warnings),
        )
    return InvocationReport(
        manifest_path=str(manifest_path),
        form=form,
        outcome=_OUTCOME_ERRORED,
        error_envelope=result.envelope,
        violation=result.violation,
        warnings=list(result.warnings),
    )


def _make_error_report(
    *,
    manifest_path: Path,
    form: Literal["m", "p", "z", "s"],
    violation: SecurityViolation,
) -> InvocationReport:
    """Build an errored report when the failure happened BEFORE adapter dispatch.

    Used for CLI-003 / CLI-004 errors surfaced from the input-form
    normalizers before the adapter ever sees the envelope.
    """
    return InvocationReport(
        manifest_path=str(manifest_path),
        form=form,
        outcome=_OUTCOME_ERRORED,
        violation=violation,
        warnings=[],
    )


def _emit(report: InvocationReport, as_json: bool) -> None:
    """Write the report to stdout in the requested format."""
    if as_json:
        sys.stdout.write(render_json(report))
    else:
        sys.stdout.write(render_human(report))
    sys.stdout.write("")  # trailing newline already in renderers


def render_json(report: InvocationReport) -> str:
    """Canonical JSON: sorted keys, 2-space indent, trailing newline."""
    payload = report.model_dump(mode="json")
    return json.dumps(payload, sort_keys=True, indent=2) + "\n"


def _format_body_for_human(body: object) -> list[str]:
    """Render a UMF body for the human CLI report."""
    if body is None:
        return []
    if isinstance(body, str):
        return [body]
    try:
        rendered = json.dumps(body, sort_keys=True, indent=2)
    except TypeError:
        rendered = str(body)
    return rendered.splitlines()


def render_human(report: InvocationReport) -> str:
    """Human-readable rendering of the InvocationReport."""
    lines: list[str] = []
    lines.append(f"invoke {report.manifest_path}")
    lines.append(f"Form    : {report.form}")
    lines.append(f"Outcome : {report.outcome.upper()}")
    if report.outcome == _OUTCOME_DELIVERED:
        env = report.delivered_envelope
        if env is not None:
            lines.append(f"Delivered envelope: message_type={env.message_type}")
            if env.canonical_session_id is not None:
                lines.append(f"  canonical_session_id: {env.canonical_session_id}")
            body_lines = _format_body_for_human(env.body)
            if body_lines:
                lines.append("Body:")
                lines.extend(body_lines)
    else:
        if report.violation is not None:
            v = report.violation
            lines.append(f"Violation: {v.code} ({v.severity.value})")
            lines.append(f"  message: {v.message}")
            lines.append(f"  reason : {v.reason_code}")
        if report.error_envelope is not None:
            env = report.error_envelope
            lines.append(f"agent.error envelope: message_id={env.message_id}")
    if report.warnings:
        lines.append(f"Warnings: {len(report.warnings)}")
        for w in report.warnings:
            lines.append(f"  - {w.code}: {w.message}")
    return "\n".join(lines) + "\n"


# Suppress unused-import noise; ``contextlib`` reserved for richer error
# handling in Phase 5 (HTTP adapter inherits this scaffold).
_ = contextlib
