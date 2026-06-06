"""``fone keys`` subcommand group — agent signing key CRUD.

# Plan: plan/phase-13-asymmetric-keys.md §2 "CRUD commands"

Subcommands:
  fone keys generate <channel-id>
                     [--alg EdDSA]
                     [--secret-backend keyring|sealed-file:PATH|file]
                     [--not-after DAYS]
  fone keys list [--channel <id>] [--show-advisory]
  fone keys show <kid>
  fone keys rotate <channel-id>
  fone keys revoke <kid> [--reason TEXT]
  fone keys export-jwks [--channel <id>] [--include-retiring] [--output PATH]

Exit codes:
  0  Success.
  1  Operational failure (channel/kid not found, backend error, state error).
  2  Usage error (missing required argument, invalid option).

Design decisions (Phase 13 §2):
  - Default backend: keyring.
  - Default not_after: 90 days (hint; not enforced).
  - New key starts as ``active`` if first for channel, ``pending`` otherwise.
  - ``list`` always calls print_agent_isolation_advisory(); also forces reprint
    when a file-backed key exists (advisory carries ``force=True`` in that case).
  - No ``edit`` or ``import`` — keys are append-only (rotate/revoke instead).

Status state machine (enforced in the store layer):
  [generate]  --> pending (or active if first)
  [rotate]    --> pending -> active; active -> retiring; retiring -> retired
  [revoke]    --> any -> revoked
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from p3394.cli._advisory import print_agent_isolation_advisory
from p3394.keys.errors import (
    KeysBackendError,
    KeysChannelNotFoundError,
    KeysError,
    KeysIndexCorruptError,
    KeysKidNotFoundError,
    KeysNoPendingError,
)
from p3394.keys.store import (
    export_jwks,
    find_key_by_kid,
    generate_key,
    list_channels,
    load_index,
    revoke_key,
    rotate_channel,
)
from p3394.logging import CLI, get_logger

__all__ = ["register"]

_LOG = get_logger(CLI)

# ANSI colour codes — only used when stdout is a tty.
_RED = "\033[31m"
_RESET = "\033[0m"


def _ansi(text: str, code: str) -> str:
    """Wrap *text* in ANSI *code* if stdout is a tty."""
    if sys.stdout.isatty():
        return f"{code}{text}{_RESET}"
    return text


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    """Register the ``keys`` subcommand group onto the top-level subparsers."""
    keys_parser = subparsers.add_parser(
        "keys",
        help="Manage agent signing keys (~/.p3394/keys/).",
        description=(
            "CRUD for the local signing key store.  Keys are per-channel and\n"
            "follow a strict status state machine:\n"
            "  pending -> active -> retiring -> retired\n"
            "  any     -> revoked  (emergency)\n"
            "\n"
            "Exit codes:\n"
            "   0  Success.\n"
            "   1  Operational failure.\n"
            "   2  Usage error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    keys_sub = keys_parser.add_subparsers(dest="keys_command", metavar="<subcommand>")
    keys_parser.set_defaults(func=_keys_no_subcommand)

    # --- generate ---
    gen_parser = keys_sub.add_parser(
        "generate",
        help="Generate a new Ed25519 keypair for a channel.",
        description=(
            "Create a new keypair for <channel-id>.  The key starts as:\n"
            "  active   — if this is the first key for the channel.\n"
            "  pending  — if an active key already exists (run 'rotate' to promote).\n"
            "\n"
            "Prints the kid and public PEM to stdout."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    gen_parser.add_argument(
        "channel_id",
        metavar="<channel-id>",
        help="Channel ID (MUST equal manifest.channels[*].id).",
    )
    gen_parser.add_argument(
        "--alg",
        default="EdDSA",
        choices=["EdDSA"],
        metavar="EdDSA",
        help="Signing algorithm (default: EdDSA).",
    )
    gen_parser.add_argument(
        "--secret-backend",
        default="keyring",
        metavar="{keyring|sealed-file:PATH|file}",
        dest="secret_backend",
        help=(
            "Where to store the private key.  "
            "'keyring' (default) uses the OS keyring.  "
            "'sealed-file:PATH' writes to an absolute path (mode 0600).  "
            "'file' writes to <channel-dir>/<kid>.ed25519 (mode 0600) — flagged red in list."
        ),
    )
    gen_parser.add_argument(
        "--not-after",
        default=90,
        type=int,
        metavar="DAYS",
        dest="not_after_days",
        help="Hint for rotation reminder in days (default: 90; not enforced).",
    )
    gen_parser.set_defaults(func=cmd_generate)

    # --- list ---
    list_parser = keys_sub.add_parser(
        "list",
        help="List all keys across channels (or one channel).",
        description=(
            "Columns: channel, kid, alg, status, created, backend.\n"
            "'file' backend entries are shown in red as a security reminder.\n"
            "\n"
            "An agent-isolation advisory is printed on first run (suppressed by\n"
            "~/.p3394/.advisory_ack_agent_isolation); re-printed unconditionally\n"
            "when any 'file'-backend key exists."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    list_parser.add_argument(
        "--channel",
        default=None,
        metavar="<id>",
        help="Restrict to a single channel.",
    )
    list_parser.add_argument(
        "--show-advisory",
        action="store_true",
        default=False,
        dest="show_advisory",
        help="Re-print the agent-isolation advisory regardless of the ack marker.",
    )
    list_parser.set_defaults(func=cmd_list)

    # --- show ---
    show_parser = keys_sub.add_parser(
        "show",
        help="Show full record for a key (public PEM included).",
        description=(
            "Shows all index fields for <kid> plus the public key PEM.\n"
            "The private key is never shown."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    show_parser.add_argument("kid", metavar="<kid>", help="Key ID (ULID).")
    show_parser.set_defaults(func=cmd_show)

    # --- rotate ---
    rotate_parser = keys_sub.add_parser(
        "rotate",
        help="Promote pending key to active, demote active to retiring.",
        description=(
            "Atomically promotes the oldest pending key to active, demotes\n"
            "the current active key to retiring, and retires the previous\n"
            "retiring key (if any).\n"
            "\n"
            "Errors with KEYS-NO-PENDING if no pending key exists."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    rotate_parser.add_argument(
        "channel_id",
        metavar="<channel-id>",
        help="Channel ID to rotate keys for.",
    )
    rotate_parser.set_defaults(func=cmd_rotate)

    # --- revoke ---
    revoke_parser = keys_sub.add_parser(
        "revoke",
        help="Mark a key revoked (emergency; audit-only — no peer propagation).",
        description=(
            "Sets status to 'revoked' immediately.  The kid is dropped from the\n"
            "next published JWKS.\n"
            "\n"
            "Operator must out-of-band notify affected peers to refresh their JWKS\n"
            "cache or wait the TTL."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    revoke_parser.add_argument("kid", metavar="<kid>", help="Key ID (ULID) to revoke.")
    revoke_parser.add_argument(
        "--reason",
        default="",
        metavar="TEXT",
        help="Human-readable revocation reason (stored in the index).",
    )
    revoke_parser.set_defaults(func=cmd_revoke)

    # --- export-jwks ---
    jwks_parser = keys_sub.add_parser(
        "export-jwks",
        help="Emit a JWKS document for one or all channels.",
        description=(
            "Emits a JWKS document containing all active (and optionally retiring)\n"
            "keys.  Useful for seeding peer pinning before the server is up, or\n"
            "for offline trust handover.\n"
            "\n"
            "Output defaults to stdout.  Use --output to write to a file."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    jwks_parser.add_argument(
        "--channel",
        default=None,
        metavar="<id>",
        help="Restrict to a single channel (default: all channels).",
    )
    jwks_parser.add_argument(
        "--include-retiring",
        action="store_true",
        default=False,
        dest="include_retiring",
        help="Include retiring keys in the JWKS (default: active only).",
    )
    jwks_parser.add_argument(
        "--output",
        default=None,
        metavar="PATH",
        dest="output",
        help="Write to PATH instead of stdout.",
    )
    jwks_parser.set_defaults(func=cmd_export_jwks)


def _keys_no_subcommand(args: argparse.Namespace) -> int:
    """Handles ``fone keys`` with no subcommand — print help."""
    print(
        "fone keys: a subcommand is required.  "
        "Use 'fone keys --help' for the list of subcommands.",
        file=sys.stderr,
    )
    return 2


# ---------------------------------------------------------------------------
# Secret backend parsing
# ---------------------------------------------------------------------------


def _parse_secret_backend(spec: str) -> tuple[str, str | None]:
    """Parse the --secret-backend option.

    Returns:
        (backend_kind, path_or_none)
          "keyring"     → ("keyring", None)
          "file"        → ("file", None)
          "sealed-file:PATH" → ("sealed-file", PATH)

    Raises:
        ValueError: If the format is invalid.
    """
    if spec == "keyring":
        return "keyring", None
    if spec == "file":
        return "file", None
    if spec.startswith("sealed-file:"):
        path_str = spec[len("sealed-file:"):]
        if not path_str:
            raise ValueError(
                "--secret-backend sealed-file: requires a path, "
                "e.g. --secret-backend sealed-file:/home/user/.p3394/keys/agent-a/kid.pem"
            )
        return "sealed-file", path_str
    raise ValueError(
        f"Unrecognised --secret-backend value '{spec}'. "
        "Expected: keyring, file, or sealed-file:PATH."
    )


# ---------------------------------------------------------------------------
# generate
# ---------------------------------------------------------------------------


def cmd_generate(args: argparse.Namespace) -> int:
    """Implementation for ``fone keys generate <channel-id>``."""
    channel_id: str = args.channel_id
    alg: str = args.alg
    backend_spec: str = args.secret_backend
    not_after_days: int = args.not_after_days

    try:
        backend_kind, sealed_path = _parse_secret_backend(backend_spec)
    except ValueError as exc:
        print(f"fone keys generate: {exc}", file=sys.stderr)
        return 2

    # Validate alg.
    if alg != "EdDSA":
        print(
            f"fone keys generate: unsupported algorithm '{alg}'. Only 'EdDSA' is supported.",
            file=sys.stderr,
        )
        return 2

    try:
        record, public_pem = generate_key(
            channel_id,
            alg=alg,
            backend=backend_kind,  # type: ignore[arg-type]
            not_after_days=not_after_days,
            sealed_file_path=sealed_path,
        )
    except KeysBackendError as exc:
        print(f"fone keys generate: backend error: {exc}", file=sys.stderr)
        return 1
    except KeysError as exc:
        print(f"fone keys generate: {exc}", file=sys.stderr)
        return 1

    print(f"keys generate: kid={record.kid}  channel={channel_id}  status={record.status}")
    print(f"  alg    : {record.alg}")
    print(f"  backend: {record.secret_backend}")
    print(f"  ref    : {record.secret_ref}")
    if record.not_after:
        print(f"  hint   : not_after={record.not_after.isoformat()}")
    print()
    print("Public key (PEM):")
    print(public_pem.decode("utf-8").rstrip())

    # Advisory: always force-reprint when file backend was used.
    if backend_kind == "file":
        print_agent_isolation_advisory(force=True)
    else:
        print_agent_isolation_advisory(force=False)

    _LOG.info(
        "keys generate: channel=%r kid=%r status=%r backend=%r",
        channel_id,
        record.kid,
        record.status,
        record.secret_backend,
    )
    return 0


# ---------------------------------------------------------------------------
# list
# ---------------------------------------------------------------------------


def cmd_list(args: argparse.Namespace) -> int:
    """Implementation for ``fone keys list [--channel <id>] [--show-advisory]``."""
    channel_filter: str | None = args.channel
    show_advisory: bool = getattr(args, "show_advisory", False)

    channels = list_channels()
    if channel_filter is not None:
        if channel_filter not in channels:
            print(
                f"fone keys list: channel '{channel_filter}' not found. "
                f"Known channels: {channels}.",
                file=sys.stderr,
            )
            return 1
        channels = [channel_filter]

    if not channels:
        print("keys list: no key channels found.")
        return 0

    # Collect rows.
    rows: list[tuple[str, str, str, str, str, str, bool]] = []
    for ch_id in channels:
        try:
            index = load_index(ch_id)
        except (KeysChannelNotFoundError, KeysIndexCorruptError) as exc:
            print(f"  Warning: {exc}", file=sys.stderr)
            continue
        for record in index.keys:
            created = record.created_at.strftime("%Y-%m-%d")
            is_file = record.secret_backend == "file"
            rows.append((
                ch_id,
                record.kid,
                record.alg,
                record.status,
                created,
                record.secret_backend,
                is_file,
            ))

    has_file_backend = any(r[6] for r in rows)

    # Advisory: force-reprint if file-backend key exists, else one-time.
    print_agent_isolation_advisory(force=show_advisory or has_file_backend)

    if not rows:
        print("keys list: no keys found.")
        return 0

    # Column widths (without the bool sentinel).
    headers = ("CHANNEL", "KID", "ALG", "STATUS", "CREATED", "BACKEND")
    col_widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row[:6]):
            col_widths[i] = max(col_widths[i], len(cell))

    fmt = "  ".join(f"{{:<{w}}}" for w in col_widths)
    print(fmt.format(*headers))
    print("  ".join("-" * w for w in col_widths))
    for row in rows:
        line = fmt.format(*row[:6])
        if row[6]:  # is_file_backend
            line = _ansi(line, _RED)
        print(line)

    return 0


# ---------------------------------------------------------------------------
# show
# ---------------------------------------------------------------------------


def cmd_show(args: argparse.Namespace) -> int:
    """Implementation for ``fone keys show <kid>``."""
    kid: str = args.kid
    try:
        channel_id, record = find_key_by_kid(kid)
    except KeysKidNotFoundError as exc:
        print(f"fone keys show: {exc}", file=sys.stderr)
        return 1
    except KeysError as exc:
        print(f"fone keys show: {exc}", file=sys.stderr)
        return 1

    # Load the public PEM from file.
    from p3394.keys.store import channel_dir as _channel_dir

    pub_file = _channel_dir(channel_id) / record.public_pem_path
    public_pem_str = "(file not found)"
    if pub_file.exists():
        public_pem_str = pub_file.read_text(encoding="utf-8").rstrip()

    print(f"kid      : {record.kid}")
    print(f"channel  : {channel_id}")
    print(f"alg      : {record.alg}")
    print(f"status   : {record.status}")
    print(f"created  : {record.created_at.isoformat()}")
    print(f"not_before: {record.not_before.isoformat()}")
    if record.not_after:
        print(f"not_after: {record.not_after.isoformat()}")
    print(f"backend  : {record.secret_backend}")
    print(f"ref      : {record.secret_ref}")
    if record.revocation_reason:
        print(f"revoked  : {record.revocation_reason}")
    print()
    print("Public key (PEM):")
    print(public_pem_str)
    return 0


# ---------------------------------------------------------------------------
# rotate
# ---------------------------------------------------------------------------


def cmd_rotate(args: argparse.Namespace) -> int:
    """Implementation for ``fone keys rotate <channel-id>``."""
    channel_id: str = args.channel_id
    try:
        new_kid, demoted_kid = rotate_channel(channel_id)
    except KeysChannelNotFoundError as exc:
        print(f"fone keys rotate: {exc}", file=sys.stderr)
        return 1
    except KeysNoPendingError as exc:
        print(f"fone keys rotate: {exc}", file=sys.stderr)
        return 1
    except KeysError as exc:
        print(f"fone keys rotate: {exc}", file=sys.stderr)
        return 1

    print(f"keys rotate: channel={channel_id}")
    print(f"  promoted  : {new_kid}  (pending -> active)")
    if demoted_kid:
        print(f"  demoted   : {demoted_kid}  (active -> retiring)")
    _LOG.info(
        "keys rotate: channel=%r promoted=%r demoted=%r",
        channel_id,
        new_kid,
        demoted_kid,
    )
    return 0


# ---------------------------------------------------------------------------
# revoke
# ---------------------------------------------------------------------------


def cmd_revoke(args: argparse.Namespace) -> int:
    """Implementation for ``fone keys revoke <kid> [--reason TEXT]``."""
    kid: str = args.kid
    reason: str = getattr(args, "reason", "")
    try:
        revoke_key(kid, reason=reason)
    except KeysKidNotFoundError as exc:
        print(f"fone keys revoke: {exc}", file=sys.stderr)
        return 1
    except KeysError as exc:
        print(f"fone keys revoke: {exc}", file=sys.stderr)
        return 1

    print(f"keys revoke: kid={kid}  status=revoked")
    if reason:
        print(f"  reason : {reason}")
    print("  Note: the kid is dropped from the next published JWKS.")
    print("  Operator must out-of-band notify affected peers to refresh their JWKS cache.")
    _LOG.warning(
        "KEYS-REVOKE: kid=%r reason=%r",
        kid,
        reason,
    )
    return 0


# ---------------------------------------------------------------------------
# export-jwks
# ---------------------------------------------------------------------------


def cmd_export_jwks(args: argparse.Namespace) -> int:
    """Implementation for ``fone keys export-jwks``."""
    channel_filter: str | None = args.channel
    include_retiring: bool = args.include_retiring
    output_path: str | None = args.output

    try:
        jwks = export_jwks(channel_filter, include_retiring=include_retiring)
    except KeysChannelNotFoundError as exc:
        print(f"fone keys export-jwks: {exc}", file=sys.stderr)
        return 1
    except KeysError as exc:
        print(f"fone keys export-jwks: {exc}", file=sys.stderr)
        return 1

    doc = json.dumps(jwks, indent=2)

    if output_path:
        out = Path(output_path)
        try:
            out.write_text(doc + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"fone keys export-jwks: failed to write {out}: {exc}", file=sys.stderr)
            return 1
        n_keys = len(jwks.get("keys", []))  # type: ignore[arg-type]
        print(f"keys export-jwks: {n_keys} key(s) written to {out}")
    else:
        print(doc)

    return 0
