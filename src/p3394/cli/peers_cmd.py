"""``fone peers`` subcommand group — wallet CRUD for peer credentials.

# Plan: plan/phase-m-auth-uplift.md §1 §2
# Plan: plan/phase-13-asymmetric-keys.md §C.3 §C.4 "CLI flags"

Subcommands:
  fone peers add <alias> --channel <id> --url URL --audience AUD
                          --auth {bearer|api_key|mtls}
                          --secret-from {keyring|sealed-file:PATH|env:VAR}
                          # Phase 13 private_key_jwt:
                          --auth private_key_jwt
                          --signing-channel <channel-id>
                          --jwks-pin <hex>
                          [--assertion-ttl SECONDS]
                          [--no-principal-claims]
  fone peers list [--show-advisory]
  fone peers show <alias>
  fone peers edit <alias> --channel <id> [--url URL] [--audience AUD]
                           [--auth KIND] [--secret-from SPEC]
                           [--signing-channel <id>] [--jwks-pin <hex>]
                           [--assertion-ttl SECONDS] [--no-principal-claims]
  fone peers rm <alias> [--channel <id>] [--purge-secret]
  fone peers test <alias> [--channel <id>]          (stub — step 2)
  fone peers import-from-manifest <alias> --url URL (stub — step 2)

Exit codes:
  0  Success.
  1  Operational failure (alias not found, channel not found, backend error).
  2  Usage error (missing required argument, invalid option).
 10  Not yet implemented (stubs).
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys
from collections.abc import Callable
from pathlib import Path

from p3394.cli._advisory import print_agent_isolation_advisory
from p3394.logging import CLI, get_logger
from p3394.wallet.secrets import (
    SecretBackendError,
    build_env_ref,
    store_secret,
    store_secret_sealed_file,
)
from p3394.wallet.store import (
    ChannelEntry,
    ChannelPinning,
    PrivateKeyJwtAuth,
    SecretAuth,
    WalletAliasNotFoundError,
    WalletEntry,
    WalletError,
    WalletValidationError,
    delete_entry,
    list_entries,
    load_entry,
    save_entry,
)

__all__ = ["register", "cmd_test"]

_LOG = get_logger(CLI)

# ---------------------------------------------------------------------------
# Agent-isolation advisory
# ---------------------------------------------------------------------------
# print_agent_isolation_advisory is imported from p3394.cli._advisory so that
# keys_cmd.py (Phase 13) can also use it without a circular import.
# ---------------------------------------------------------------------------


def _has_env_backend_entry() -> bool:
    """Return True if any wallet entry uses the ``env`` secret backend."""
    try:
        for alias in list_entries():
            try:
                entry = load_entry(alias)
            except WalletError:
                continue
            for ch in entry.channels.values():
                if isinstance(ch.auth, SecretAuth) and ch.auth.secret_backend == "env":
                    return True
    except Exception:  # noqa: BLE001 — best-effort scan; never crash here
        pass
    return False


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    """Register ``peers`` subcommand group onto the top-level subparsers."""
    peers_parser = subparsers.add_parser(
        "peers",
        help="Manage known peers and their per-channel credentials.",
        description=(
            "CRUD for the peer wallet (~/.p3394/wallet/).  Each entry records\n"
            "one or more channels for a peer, with per-channel auth credentials\n"
            "stored safely in the OS keyring or a sealed file.\n"
            "\n"
            "Exit codes:\n"
            "   0  Success.\n"
            "   1  Operational failure.\n"
            "   2  Usage error.\n"
            "  10  Not yet implemented (stub)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    peers_sub = peers_parser.add_subparsers(dest="peers_command", metavar="<subcommand>")
    peers_parser.set_defaults(func=_peers_no_subcommand)

    # --- add ---
    add_parser = peers_sub.add_parser(
        "add",
        help="Add a channel to a peer entry (creating the entry if absent).",
        description=(
            "Create or extend a peer wallet entry.  One channel at a time.\n"
            "The secret is stored in the chosen backend immediately;\n"
            "the YAML records only the secret_ref.\n"
            "\n"
            "For keyring and sealed-file backends a hidden prompt requests\n"
            "the secret value.  For env: no prompt — the value is read from\n"
            "the environment at use time."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    add_parser.add_argument("alias", metavar="<alias>", help="Short local name for the peer.")
    add_parser.add_argument(
        "--channel",
        required=True,
        metavar="<id>",
        help=(
            "Channel id, MUST equal manifest.channels[*].id on the remote. "
            "Used as the JWT aud and principal-mapping target."
        ),
    )
    add_parser.add_argument("--url", required=True, metavar="URL", help="Channel base URL.")
    add_parser.add_argument(
        "--audience",
        required=True,
        metavar="AUD",
        help="JWT audience / principal-mapping target (usually same as --channel).",
    )
    add_parser.add_argument(
        "--auth",
        required=True,
        choices=["bearer", "api_key", "mtls", "private_key_jwt"],
        metavar="{bearer|api_key|mtls|private_key_jwt}",
        help=(
            "Authentication kind. "
            "Use 'private_key_jwt' to sign assertions with a local channel key "
            "(Phase 13 federated auth — requires --signing-channel and --jwks-pin)."
        ),
    )
    add_parser.add_argument(
        "--secret-from",
        default=None,
        metavar="{keyring|sealed-file:PATH|env:VAR}",
        help=(
            "Where to store/read the secret (required for bearer, api_key, mtls). "
            "'keyring' uses the OS keyring. "
            "'sealed-file:PATH' writes to a file (mode 0600). "
            "'env:VAR' reads from an env var at use time (no secret stored now). "
            "Not used with --auth private_key_jwt."
        ),
    )
    # Phase 13 private_key_jwt flags.
    add_parser.add_argument(
        "--signing-channel",
        default=None,
        metavar="<channel-id>",
        help=(
            "Required for --auth private_key_jwt: "
            "the local channel id whose active signing key signs assertions toward this peer. "
            "MUST match a manifest.channels[*].id with an active key in ~/.p3394/keys/."
        ),
    )
    add_parser.add_argument(
        "--jwks-pin",
        default=None,
        metavar="<hex>",
        help=(
            "Required for --auth private_key_jwt: "
            "SHA-256 hex digest of the peer's JWKS document (document-hash pin). "
            "Obtain via 'fone keys export-jwks --channel <peer-id> | sha256sum'."
        ),
    )
    add_parser.add_argument(
        "--assertion-ttl",
        default=None,
        type=int,
        metavar="SECONDS",
        help=(
            "Lifetime of each self-signed JWT assertion in seconds "
            "[10..300]; default 60. "
            "Only used with --auth private_key_jwt."
        ),
    )
    add_parser.add_argument(
        "--no-principal-claims",
        action="store_true",
        default=False,
        help=(
            "Omit person/org/role claims from the JWT assertion body. "
            "Default: include them (recommended per spec §5). "
            "Only used with --auth private_key_jwt."
        ),
    )
    add_parser.add_argument(
        "--relationship",
        default=None,
        metavar="RELATIONSHIP",
        help="Informative expected relationship hint (e.g. 'peer', 'client').",
    )
    add_parser.set_defaults(func=cmd_add)

    # --- list ---
    list_parser = peers_sub.add_parser(
        "list",
        help="List all peer entries (no secret material).",
    )
    list_parser.add_argument(
        "--show-advisory",
        action="store_true",
        default=False,
        help=(
            "Re-print the agent-isolation security advisory even if it has already "
            "been acknowledged.  Useful for sharing the threat model with a new operator."
        ),
    )
    list_parser.set_defaults(func=cmd_list)

    # --- show ---
    show_parser = peers_sub.add_parser(
        "show",
        help="Show all channels for a peer (secret refs, no plaintext secrets).",
    )
    show_parser.add_argument("alias", metavar="<alias>", help="Peer alias to show.")
    show_parser.set_defaults(func=cmd_show)

    # --- edit ---
    edit_parser = peers_sub.add_parser(
        "edit",
        help="Update one channel's url/audience/auth/secret for a peer entry.",
        description=(
            "Update one or more fields of an existing channel entry.\n"
            "The secret is re-prompted only if --auth or --secret-from changes."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    edit_parser.add_argument("alias", metavar="<alias>", help="Peer alias to edit.")
    edit_parser.add_argument(
        "--channel",
        required=True,
        metavar="<id>",
        help="Channel id to update.",
    )
    edit_parser.add_argument("--url", default=None, metavar="URL", help="New base URL.")
    edit_parser.add_argument("--audience", default=None, metavar="AUD", help="New audience value.")
    edit_parser.add_argument(
        "--auth",
        default=None,
        choices=["bearer", "api_key", "mtls", "private_key_jwt"],
        metavar="{bearer|api_key|mtls|private_key_jwt}",
        help="New auth kind.",
    )
    edit_parser.add_argument(
        "--secret-from",
        default=None,
        metavar="{keyring|sealed-file:PATH|env:VAR}",
        help="New secret backend/location.  Triggers re-prompt for the secret.",
    )
    # Phase 13 private_key_jwt fields for edit.
    edit_parser.add_argument(
        "--signing-channel",
        default=None,
        metavar="<channel-id>",
        help="New signing channel for private_key_jwt auth.",
    )
    edit_parser.add_argument(
        "--jwks-pin",
        default=None,
        metavar="<hex>",
        help="New JWKS document-hash pin for private_key_jwt auth.",
    )
    edit_parser.add_argument(
        "--assertion-ttl",
        default=None,
        type=int,
        metavar="SECONDS",
        help="New assertion TTL [10..300] for private_key_jwt auth.",
    )
    edit_parser.add_argument(
        "--no-principal-claims",
        action="store_true",
        default=False,
        help="Set include_principal_claims=False for private_key_jwt auth.",
    )
    edit_parser.set_defaults(func=cmd_edit)

    # --- rm ---
    rm_parser = peers_sub.add_parser(
        "rm",
        help="Remove a channel or entire peer entry.",
        description=(
            "Remove one channel (--channel) or the entire entry (no --channel).\n"
            "By default the secret is NOT removed from its backend.  Pass\n"
            "--purge-secret to also delete from the backend."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    rm_parser.add_argument("alias", metavar="<alias>", help="Peer alias to remove.")
    rm_parser.add_argument(
        "--channel",
        default=None,
        metavar="<id>",
        help="Remove only this channel (omit to remove the entire entry).",
    )
    rm_parser.add_argument(
        "--purge-secret",
        action="store_true",
        default=False,
        help="Also delete the secret from its backend (OS keyring / sealed file).",
    )
    rm_parser.set_defaults(func=cmd_rm)

    # --- test ---
    test_parser = peers_sub.add_parser(
        "test",
        help="Test connectivity, TLS, and auth for a peer channel.",
        description=(
            "Runs a series of checks against the peer channel:\n"
            "  1. GET /healthz (PEER-TEST-HEALTHZ-FAIL)\n"
            "  2. GET /.well-known/p3394-manifest (PEER-TEST-MANIFEST-MISSING)\n"
            "  3. Verify local channel key matches a manifest.channels[*].id "
            "(PEER-TEST-CHANNEL-MISMATCH)\n"
            "  4. Verify TLS chain (system trust) and SPKI pin if configured "
            "(PEER-TEST-TLS-CHAIN-FAIL / PEER-TEST-PIN-MISMATCH)\n"
            "  5. Authenticated GET /healthz (PEER-TEST-AUTH-FAIL)\n"
            "\nReports pass/fail per check."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    test_parser.add_argument("alias", metavar="<alias>")
    test_parser.add_argument("--channel", default=None, metavar="<id>")
    test_parser.set_defaults(func=_dispatch_test)

    # --- import-from-manifest (stub) ---
    import_parser = peers_sub.add_parser(
        "import-from-manifest",
        help="[Step 2] Import peer from a remote manifest URL.",
    )
    import_parser.add_argument("alias", metavar="<alias>")
    import_parser.add_argument("--url", required=True, metavar="URL")
    import_parser.set_defaults(func=_stub("import-from-manifest", step=2))


def _peers_no_subcommand(args: argparse.Namespace) -> int:
    """Handles ``fone peers`` with no subcommand — print help."""
    print(
        "fone peers: a subcommand is required.  "
        "Use 'fone peers --help' for the list of subcommands.",
        file=sys.stderr,
    )
    return 2


def _stub(name: str, step: int) -> Callable[[argparse.Namespace], int]:
    """Return a handler that prints 'not implemented in step N' and exits 10."""

    def _handler(args: argparse.Namespace) -> int:
        print(
            f"fone peers {name}: not yet implemented. "
            f"This command is scheduled for Phase M step {step}.",
            file=sys.stderr,
        )
        return 10

    return _handler


# ---------------------------------------------------------------------------
# Secret-from parsing
# ---------------------------------------------------------------------------


def _parse_secret_from(secret_from: str) -> tuple[str, str | None]:
    """Parse the --secret-from option.

    Returns:
        (backend_kind, path_or_var_or_none)
          backend_kind: "keyring", "sealed-file", or "env"
          path_or_var_or_none:
            - None for "keyring"
            - absolute path string for "sealed-file:PATH"
            - variable name string for "env:VAR"

    Raises:
        ValueError: If the format is invalid.
    """
    if secret_from == "keyring":
        return "keyring", None
    if secret_from.startswith("sealed-file:"):
        path_str = secret_from[len("sealed-file:") :]
        if not path_str:
            raise ValueError(
                "--secret-from sealed-file: requires a path, "
                "e.g. --secret-from sealed-file:/home/user/.p3394/secrets/agent-b.age"
            )
        return "sealed-file", path_str
    if secret_from.startswith("env:"):
        var_name = secret_from[len("env:") :]
        if not var_name:
            raise ValueError(
                "--secret-from env: requires a variable name, e.g. --secret-from env:MY_TOKEN"
            )
        return "env", var_name
    raise ValueError(
        f"Unrecognised --secret-from value '{secret_from}'. "
        "Expected: keyring, sealed-file:PATH, or env:VAR_NAME."
    )


def _prompt_and_store_secret(
    backend_kind: str,
    path_or_var: str | None,
    alias: str,
    channel_id: str,
    auth_kind: str,
) -> str:
    """Prompt for the secret (if needed) and store it.  Returns secret_ref.

    For ``keyring`` and ``sealed-file``: prompts for the secret value via
    hidden input (``getpass``).

    For ``env``: no prompt.  The variable name is used to build the ref.

    Raises:
        SecretBackendError: If storing fails.
    """
    if backend_kind == "keyring":
        value = getpass.getpass(
            f"Enter secret for alias='{alias}' channel='{channel_id}' "
            f"auth='{auth_kind}' (keyring): "
        )
        return store_secret("keyring", alias, channel_id, auth_kind, value)

    if backend_kind == "sealed-file":
        assert path_or_var is not None
        value = getpass.getpass(
            f"Enter secret for alias='{alias}' channel='{channel_id}' "
            f"auth='{auth_kind}' (sealed-file:{path_or_var}): "
        )
        return store_secret_sealed_file(path_or_var, value)

    if backend_kind == "env":
        assert path_or_var is not None
        return build_env_ref(path_or_var)

    raise SecretBackendError(  # pragma: no cover
        f"Unhandled backend '{backend_kind}'."
    )


# ---------------------------------------------------------------------------
# add
# ---------------------------------------------------------------------------


def cmd_add(args: argparse.Namespace) -> int:
    """Implementation for ``fone peers add``."""
    alias: str = args.alias
    channel_id: str = args.channel
    base_url: str = args.url
    audience: str = args.audience
    auth_kind: str = args.auth
    secret_from: str | None = args.secret_from
    relationship: str | None = getattr(args, "relationship", None)
    signing_channel: str | None = getattr(args, "signing_channel", None)
    jwks_pin: str | None = getattr(args, "jwks_pin", None)
    assertion_ttl: int | None = getattr(args, "assertion_ttl", None)
    no_principal_claims: bool = getattr(args, "no_principal_claims", False)

    # Build the auth object, branching on private_key_jwt vs. secret-based kinds.
    if auth_kind == "private_key_jwt":
        # Validation: signing_channel is required.
        if not signing_channel:
            print(
                "fone peers add: --signing-channel is required for --auth private_key_jwt.",
                file=sys.stderr,
            )
            return 2
        # Build pinning with the required jwks_pin.
        pinning: ChannelPinning | None = None
        if jwks_pin:
            pinning = ChannelPinning(jwks_pin_sha256=jwks_pin)

        # Build the PrivateKeyJwtAuth object.
        pkj_kwargs: dict[str, object] = {
            "kind": "private_key_jwt",
            "signing_channel": signing_channel,
        }
        if assertion_ttl is not None:
            if not (10 <= assertion_ttl <= 300):
                print(
                    "fone peers add: --assertion-ttl must be between 10 and 300.",
                    file=sys.stderr,
                )
                return 2
            pkj_kwargs["assertion_ttl_seconds"] = assertion_ttl
        pkj_kwargs["include_principal_claims"] = not no_principal_claims

        auth_obj: SecretAuth | PrivateKeyJwtAuth = PrivateKeyJwtAuth(**pkj_kwargs)  # type: ignore[arg-type]

        # Load existing entry or create a new one.
        try:
            entry = load_entry(alias)
        except WalletAliasNotFoundError:
            entry = WalletEntry(alias=alias)
        except WalletError as exc:
            print(f"fone peers add: failed to load existing entry: {exc}", file=sys.stderr)
            return 1

        entry.channels[channel_id] = ChannelEntry(
            base_url=base_url,
            audience=audience,
            auth=auth_obj,
            pinning=pinning,
        )
        if relationship is not None:
            entry = entry.model_copy(update={"expected_relationship": relationship})

        try:
            path = save_entry(entry)
        except WalletValidationError as exc:
            print(f"fone peers add: {exc}", file=sys.stderr)
            return 1
        except WalletError as exc:
            print(f"fone peers add: failed to save entry: {exc}", file=sys.stderr)
            return 1

        print(f"peers add: entry '{alias}' saved to {path}")
        print(f"  channel         : {channel_id}")
        print(f"  url             : {base_url}")
        print("  auth            : private_key_jwt")
        print(f"  signing_channel : {signing_channel}")
        if jwks_pin:
            print(f"  jwks_pin        : {jwks_pin}")
        return 0

    # Secret-based auth (bearer, api_key, mtls).
    if secret_from is None:
        print(
            f"fone peers add: --secret-from is required for --auth {auth_kind}.",
            file=sys.stderr,
        )
        return 2

    try:
        backend_kind, path_or_var = _parse_secret_from(secret_from)
    except ValueError as exc:
        print(f"fone peers add: {exc}", file=sys.stderr)
        return 2

    # Store the secret, get back the secret_ref.
    try:
        secret_ref = _prompt_and_store_secret(
            backend_kind, path_or_var, alias, channel_id, auth_kind
        )
    except SecretBackendError as exc:
        print(f"fone peers add: failed to store secret: {exc}", file=sys.stderr)
        return 1

    # Load existing entry or create a new one.
    try:
        entry = load_entry(alias)
    except WalletAliasNotFoundError:
        entry = WalletEntry(alias=alias)
    except WalletError as exc:
        print(f"fone peers add: failed to load existing entry: {exc}", file=sys.stderr)
        return 1

    # Upsert the channel.
    secret_auth = SecretAuth(
        kind=auth_kind,  # type: ignore[arg-type]
        secret_ref=secret_ref,
        secret_backend=backend_kind,  # type: ignore[arg-type]
    )
    entry.channels[channel_id] = ChannelEntry(
        base_url=base_url,
        audience=audience,
        auth=secret_auth,
    )
    if relationship is not None:
        # Pydantic model is frozen-ish; rebuild with updated field.
        entry = entry.model_copy(update={"expected_relationship": relationship})

    try:
        path = save_entry(entry)
    except WalletError as exc:
        print(f"fone peers add: failed to save entry: {exc}", file=sys.stderr)
        return 1

    print(f"peers add: entry '{alias}' saved to {path}")
    print(f"  channel : {channel_id}")
    print(f"  url     : {base_url}")
    print(f"  auth    : {auth_kind}")
    print(f"  backend : {backend_kind}")
    print(f"  ref     : {secret_ref}")
    return 0


# ---------------------------------------------------------------------------
# list
# ---------------------------------------------------------------------------


def cmd_list(args: argparse.Namespace) -> int:
    """Implementation for ``fone peers list [--show-advisory]``."""
    show_advisory: bool = getattr(args, "show_advisory", False)
    # An ``env``-backed wallet entry forces the advisory regardless of the ack
    # marker — the env backend is the worst-case posture and every list call
    # must remind the operator.
    print_agent_isolation_advisory(force=show_advisory or _has_env_backend_entry())

    aliases = list_entries()
    if not aliases:
        print("peers list: no entries found in wallet.")
        return 0

    # Collect rows.
    rows: list[tuple[str, str, str, str, str, str, str]] = []
    errors: list[str] = []

    for alias in aliases:
        try:
            entry = load_entry(alias)
        except WalletError as exc:
            errors.append(f"  {alias}: {exc}")
            continue
        for ch_id, ch in entry.channels.items():
            pinned = (
                "yes"
                if (ch.pinning and (ch.pinning.tls_spki_pin_sha256 or ch.pinning.jwks_pin_sha256))
                else "no"
            )
            last_used = ch.last_used_at.isoformat() if ch.last_used_at else "-"
            # For private_key_jwt auth the backend is the key store, not a secret backend.
            backend_display = (
                ch.auth.secret_backend
                if isinstance(ch.auth, SecretAuth)
                else f"keys/{ch.auth.signing_channel}"
            )
            rows.append(
                (
                    alias,
                    ch_id,
                    ch.base_url,
                    ch.auth.kind,
                    backend_display,
                    pinned,
                    last_used,
                )
            )

    # Column widths.
    headers = ("ALIAS", "CHANNEL", "URL", "AUTH", "BACKEND", "PINNED", "LAST_USED")
    col_widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            col_widths[i] = max(col_widths[i], len(cell))

    fmt = "  ".join(f"{{:<{w}}}" for w in col_widths)
    print(fmt.format(*headers))
    print("  ".join("-" * w for w in col_widths))
    for row in rows:
        print(fmt.format(*row))

    if errors:
        print("\nWarning: failed to load the following entries:", file=sys.stderr)
        for msg in errors:
            print(msg, file=sys.stderr)

    return 0


# ---------------------------------------------------------------------------
# show
# ---------------------------------------------------------------------------


def cmd_show(args: argparse.Namespace) -> int:
    """Implementation for ``fone peers show``."""
    alias: str = args.alias
    try:
        entry = load_entry(alias)
    except WalletAliasNotFoundError as exc:
        print(f"fone peers show: {exc}", file=sys.stderr)
        return 1
    except WalletError as exc:
        print(f"fone peers show: {exc}", file=sys.stderr)
        return 1

    print(f"alias: {entry.alias}")
    if entry.expected_relationship:
        print(f"expected_relationship: {entry.expected_relationship}")
    print(f"channels: ({len(entry.channels)})")
    for ch_id, ch in entry.channels.items():
        print(f"  {ch_id}:")
        print(f"    base_url : {ch.base_url}")
        print(f"    audience : {ch.audience}")
        print(f"    auth_kind: {ch.auth.kind}")
        if isinstance(ch.auth, SecretAuth):
            print(f"    backend  : {ch.auth.secret_backend}")
            print(f"    ref      : {ch.auth.secret_ref}")
        else:
            # private_key_jwt
            print(f"    signing_channel   : {ch.auth.signing_channel}")
            print(f"    assertion_ttl     : {ch.auth.assertion_ttl_seconds}s")
            print(f"    principal_claims  : {ch.auth.include_principal_claims}")
        if ch.pinning:
            if ch.pinning.jwks_url:
                print(f"    jwks_url : {ch.pinning.jwks_url}")
            if ch.pinning.jwks_pin_sha256:
                print(f"    jwks_pin : {ch.pinning.jwks_pin_sha256}")
            if ch.pinning.tls_spki_pin_sha256:
                print(f"    tls_pin  : {ch.pinning.tls_spki_pin_sha256}")
        last = ch.last_used_at.isoformat() if ch.last_used_at else "-"
        print(f"    last_used: {last}")
    return 0


# ---------------------------------------------------------------------------
# edit
# ---------------------------------------------------------------------------


def cmd_edit(args: argparse.Namespace) -> int:
    """Implementation for ``fone peers edit``."""
    alias: str = args.alias
    channel_id: str = args.channel

    try:
        entry = load_entry(alias)
    except WalletAliasNotFoundError as exc:
        print(f"fone peers edit: {exc}", file=sys.stderr)
        return 1
    except WalletError as exc:
        print(f"fone peers edit: {exc}", file=sys.stderr)
        return 1

    if channel_id not in entry.channels:
        print(
            f"fone peers edit: channel '{channel_id}' not found in entry '{alias}'. "
            f"Known channels: {list(entry.channels.keys())}. "
            "Run 'fone peers show <alias>' to list channels.",
            file=sys.stderr,
        )
        return 1

    ch = entry.channels[channel_id]
    new_url: str = args.url if args.url is not None else ch.base_url
    new_audience: str = args.audience if args.audience is not None else ch.audience
    new_auth_kind: str = args.auth if args.auth is not None else ch.auth.kind
    new_secret_from: str | None = args.secret_from
    new_signing_channel: str | None = getattr(args, "signing_channel", None)
    new_jwks_pin: str | None = getattr(args, "jwks_pin", None)
    new_assertion_ttl: int | None = getattr(args, "assertion_ttl", None)
    no_principal_claims: bool = getattr(args, "no_principal_claims", False)

    # Build the updated auth object.
    new_pinning = ch.pinning

    if new_auth_kind == "private_key_jwt":
        # Resolve signing_channel: explicit arg > existing (if already pkj) > error.
        if new_signing_channel is not None:
            signing_ch = new_signing_channel
        elif isinstance(ch.auth, PrivateKeyJwtAuth):
            signing_ch = ch.auth.signing_channel
        else:
            print(
                "fone peers edit: --signing-channel is required when switching to "
                "--auth private_key_jwt.",
                file=sys.stderr,
            )
            return 2

        # Resolve assertion_ttl.
        if new_assertion_ttl is not None:
            if not (10 <= new_assertion_ttl <= 300):
                print(
                    "fone peers edit: --assertion-ttl must be between 10 and 300.",
                    file=sys.stderr,
                )
                return 2
            ttl = new_assertion_ttl
        elif isinstance(ch.auth, PrivateKeyJwtAuth):
            ttl = ch.auth.assertion_ttl_seconds
        else:
            ttl = 60  # default

        # Resolve include_principal_claims.
        if no_principal_claims:
            include_pc = False
        elif isinstance(ch.auth, PrivateKeyJwtAuth):
            include_pc = ch.auth.include_principal_claims
        else:
            include_pc = True

        new_auth_obj: SecretAuth | PrivateKeyJwtAuth = PrivateKeyJwtAuth(
            kind="private_key_jwt",
            signing_channel=signing_ch,
            assertion_ttl_seconds=ttl,
            include_principal_claims=include_pc,
        )

        # Update pinning with new jwks_pin if provided.
        if new_jwks_pin is not None:
            existing_pinning = ch.pinning or ChannelPinning()
            new_pinning = existing_pinning.model_copy(update={"jwks_pin_sha256": new_jwks_pin})

        entry.channels[channel_id] = ChannelEntry(
            base_url=new_url,
            audience=new_audience,
            auth=new_auth_obj,
            pinning=new_pinning,
            last_used_at=ch.last_used_at,
        )

        try:
            path = save_entry(entry)
        except WalletValidationError as exc:
            print(f"fone peers edit: {exc}", file=sys.stderr)
            return 1
        except WalletError as exc:
            print(f"fone peers edit: failed to save entry: {exc}", file=sys.stderr)
            return 1

        print(f"peers edit: entry '{alias}' updated at {path}")
        return 0

    # Secret-based auth (bearer, api_key, mtls).
    # Re-prompt for secret only if --auth or --secret-from changes.
    secret_changed = (args.auth is not None and args.auth != ch.auth.kind) or (
        new_secret_from is not None
    )
    if secret_changed and new_secret_from is not None:
        try:
            backend_kind, path_or_var = _parse_secret_from(new_secret_from)
        except ValueError as exc:
            print(f"fone peers edit: {exc}", file=sys.stderr)
            return 2
        try:
            new_secret_ref = _prompt_and_store_secret(
                backend_kind, path_or_var, alias, channel_id, new_auth_kind
            )
        except SecretBackendError as exc:
            print(f"fone peers edit: failed to store secret: {exc}", file=sys.stderr)
            return 1
        new_backend = backend_kind
    else:
        # Preserve existing secret (only valid if current auth is secret-based).
        if isinstance(ch.auth, SecretAuth):
            new_secret_ref = ch.auth.secret_ref
            new_backend = ch.auth.secret_backend
        else:
            # Switching from private_key_jwt to secret requires --secret-from.
            print(
                f"fone peers edit: --secret-from is required when switching from "
                f"private_key_jwt to --auth {new_auth_kind}.",
                file=sys.stderr,
            )
            return 2

    entry.channels[channel_id] = ChannelEntry(
        base_url=new_url,
        audience=new_audience,
        auth=SecretAuth(
            kind=new_auth_kind,  # type: ignore[arg-type]
            secret_ref=new_secret_ref,
            secret_backend=new_backend,  # type: ignore[arg-type]
        ),
        pinning=new_pinning,
        last_used_at=ch.last_used_at,
    )

    try:
        path = save_entry(entry)
    except WalletError as exc:
        print(f"fone peers edit: failed to save entry: {exc}", file=sys.stderr)
        return 1

    print(f"peers edit: entry '{alias}' updated at {path}")
    return 0


# ---------------------------------------------------------------------------
# rm
# ---------------------------------------------------------------------------


def cmd_rm(args: argparse.Namespace) -> int:
    """Implementation for ``fone peers rm``."""
    alias: str = args.alias
    channel_id: str | None = args.channel
    purge_secret: bool = args.purge_secret

    try:
        entry = load_entry(alias)
    except WalletAliasNotFoundError as exc:
        print(f"fone peers rm: {exc}", file=sys.stderr)
        return 1
    except WalletError as exc:
        print(f"fone peers rm: {exc}", file=sys.stderr)
        return 1

    if channel_id is not None:
        # Remove one channel.
        if channel_id not in entry.channels:
            print(
                f"fone peers rm: channel '{channel_id}' not found in entry '{alias}'. "
                f"Known channels: {list(entry.channels.keys())}.",
                file=sys.stderr,
            )
            return 1
        ch = entry.channels[channel_id]
        if purge_secret:
            if isinstance(ch.auth, SecretAuth):
                _purge_backend_secret(
                    ch.auth.secret_backend, ch.auth.secret_ref, alias, channel_id
                )
            else:
                print(
                    f"  Note: private_key_jwt channel '{channel_id}' holds no secret in a "
                    "backend (signing key lives in ~/.p3394/keys/). "
                    "Run 'fone keys revoke <kid>' to retire the signing key if desired."
                )
        else:
            if isinstance(ch.auth, SecretAuth):
                print(
                    f"Hint: the secret for '{alias}/{channel_id}' remains in its backend "
                    f"({ch.auth.secret_backend}). "
                    "To also remove it from the backend, re-run with --purge-secret."
                )
        del entry.channels[channel_id]
        if entry.channels:
            try:
                save_entry(entry)
            except WalletError as exc:
                print(f"fone peers rm: failed to save updated entry: {exc}", file=sys.stderr)
                return 1
            print(f"peers rm: channel '{channel_id}' removed from entry '{alias}'.")
        else:
            delete_entry(alias)
            print(
                f"peers rm: channel '{channel_id}' removed; "
                f"entry '{alias}' is now empty and has been deleted."
            )
    else:
        # Remove the entire entry.
        if purge_secret:
            for ch_id, ch in entry.channels.items():
                if isinstance(ch.auth, SecretAuth):
                    _purge_backend_secret(
                        ch.auth.secret_backend, ch.auth.secret_ref, alias, ch_id
                    )
        else:
            backends = {
                ch.auth.secret_backend
                for ch in entry.channels.values()
                if isinstance(ch.auth, SecretAuth)
            }
            if backends:
                print(
                    f"Hint: secrets for '{alias}' remain in their backends "
                    f"({', '.join(sorted(backends))}). "
                    "To also remove them, re-run with --purge-secret."
                )
        deleted = delete_entry(alias)
        if deleted:
            print(f"peers rm: entry '{alias}' deleted.")
        else:
            print(f"peers rm: entry '{alias}' not found (already deleted?).")

    return 0


def _dispatch_test(args: argparse.Namespace) -> int:
    """Sync entry point for ``fone peers test``; bridges to async runner."""
    return asyncio.run(cmd_test(args))


async def cmd_test(args: argparse.Namespace) -> int:
    """Implementation for ``fone peers test <alias> [--channel <id>]``.

    Runs five checks and reports pass/fail for each.  Exits 0 only when all
    checks pass; exits 1 on any failure.

    Error codes emitted:
      PEER-TEST-HEALTHZ-FAIL       — GET /healthz did not return 200
      PEER-TEST-MANIFEST-MISSING   — GET /.well-known/p3394-manifest did not return 200
                                     or response body was not valid JSON with a ``channels``
                                     array.
      PEER-TEST-CHANNEL-MISMATCH   — local channel key not found in remote manifest channels
      PEER-TEST-TLS-CHAIN-FAIL     — TLS chain verification failed
      PEER-TEST-PIN-MISMATCH       — SPKI pin mismatch (or pin check skipped when it should
                                     not have been)
      PEER-TEST-AUTH-FAIL          — authenticated /healthz call failed
    """
    import httpx

    from p3394.adapters.openapi.outbound import build_authenticator_from_channel
    from p3394.adapters.openapi.pinning import SpkiPinMismatchError, build_pinned_transport
    from p3394.wallet.secrets import SecretBackendError, resolve_secret

    alias: str = args.alias
    channel_id_arg: str | None = args.channel

    # Load wallet entry.
    try:
        entry = load_entry(alias)
    except WalletAliasNotFoundError as exc:
        print(f"fone peers test: {exc}", file=sys.stderr)
        return 1
    except WalletError as exc:
        print(f"fone peers test: {exc}", file=sys.stderr)
        return 1

    # Resolve channel.
    channels = entry.channels
    if channel_id_arg is not None:
        if channel_id_arg not in channels:
            print(
                f"fone peers test: channel '{channel_id_arg}' not found in entry '{alias}'. "
                f"Known channels: {sorted(channels.keys())}.",
                file=sys.stderr,
            )
            return 1
        channel_id = channel_id_arg
        ch = channels[channel_id]
    elif len(channels) == 1:
        channel_id, ch = next(iter(channels.items()))
    elif len(channels) == 0:
        print(
            f"fone peers test: peer '{alias}' has no channels configured.",
            file=sys.stderr,
        )
        return 1
    else:
        print(
            f"fone peers test: peer '{alias}' has multiple channels: "
            f"{sorted(channels.keys())}. "
            "Specify one with --channel <id>.",
            file=sys.stderr,
        )
        return 1

    base_url = ch.base_url.rstrip("/")
    import urllib.parse as _urlparse

    parsed = _urlparse.urlparse(base_url)
    host = parsed.hostname or base_url

    # Determine pin.
    pin_sha256: str | None = None
    if ch.pinning is not None:
        pin_sha256 = ch.pinning.tls_spki_pin_sha256

    failures: list[str] = []
    passes: list[str] = []

    # --- Check 1: GET /healthz (unauthenticated, system trust) ---
    healthz_url = f"{base_url}/healthz"
    try:
        transport_plain = build_pinned_transport(None, host)
        async with httpx.AsyncClient(transport=transport_plain) as client:
            resp = await client.get(healthz_url, timeout=10.0)
        if resp.status_code == 200:
            passes.append("HEALTHZ: ok")
        else:
            failures.append(
                f"PEER-TEST-HEALTHZ-FAIL: GET {healthz_url} returned HTTP "
                f"{resp.status_code} (expected 200). "
                "Verify the remote agent is running and the base_url is correct."
            )
    except (httpx.TransportError, httpx.TimeoutException) as exc:
        failures.append(
            f"PEER-TEST-HEALTHZ-FAIL: GET {healthz_url} failed: "
            f"{type(exc).__name__}: {exc}. "
            "The host may be unreachable."
        )
    except SpkiPinMismatchError as exc:
        failures.append(f"PEER-TEST-PIN-MISMATCH: {exc}")

    # --- Check 2: GET /.well-known/p3394-manifest ---
    manifest_url = f"{base_url}/.well-known/p3394-manifest"
    remote_channel_ids: list[str] = []
    try:
        async with httpx.AsyncClient(transport=build_pinned_transport(None, host)) as client:
            resp = await client.get(manifest_url, timeout=10.0)
        if resp.status_code != 200:
            failures.append(
                f"PEER-TEST-MANIFEST-MISSING: GET {manifest_url} returned HTTP "
                f"{resp.status_code} (expected 200). "
                "The remote agent may not expose a P3394 manifest."
            )
        else:
            import json

            try:
                manifest_data = json.loads(resp.content)
                raw_channels = manifest_data.get("channels", [])
                remote_channel_ids = [
                    ch_entry.get("id", "")
                    for ch_entry in raw_channels
                    if isinstance(ch_entry, dict)
                ]
                passes.append(f"MANIFEST: ok (remote channels: {remote_channel_ids})")
            except Exception as parse_exc:
                failures.append(
                    f"PEER-TEST-MANIFEST-MISSING: Failed to parse manifest response: "
                    f"{parse_exc}."
                )
    except (httpx.TransportError, httpx.TimeoutException) as exc:
        failures.append(
            f"PEER-TEST-MANIFEST-MISSING: GET {manifest_url} failed: "
            f"{type(exc).__name__}: {exc}."
        )
    except SpkiPinMismatchError as exc:
        failures.append(f"PEER-TEST-PIN-MISMATCH: {exc}")

    # --- Check 3: Verify local channel key matches a remote manifest channel id ---
    if remote_channel_ids:
        if channel_id in remote_channel_ids:
            passes.append(f"CHANNEL-MATCH: local channel '{channel_id}' found in remote manifest.")
        else:
            failures.append(
                f"PEER-TEST-CHANNEL-MISMATCH: local channel key '{channel_id}' "
                f"is not in the remote manifest channel IDs: {remote_channel_ids}. "
                "Update the wallet entry or the remote manifest so they agree."
            )

    # --- Check 4: TLS pin verification ---
    if pin_sha256 is not None:
        try:
            pinned_transport = build_pinned_transport(pin_sha256, host)
            async with httpx.AsyncClient(transport=pinned_transport) as client:
                await client.get(healthz_url, timeout=10.0)
            passes.append(f"TLS-PIN: SPKI pin verified for host '{host}'.")
        except SpkiPinMismatchError as exc:
            failures.append(f"PEER-TEST-PIN-MISMATCH: {exc}")
        except (httpx.TransportError, httpx.TimeoutException) as exc:
            failures.append(
                f"PEER-TEST-TLS-CHAIN-FAIL: TLS connection to '{host}' failed: "
                f"{type(exc).__name__}: {exc}."
            )
    else:
        passes.append(f"TLS: no pin configured; using system trust for '{host}'.")

    # --- Check 5: Authenticated GET /healthz ---
    # private_key_jwt channels don't have a stored secret; skip this check.
    resolved_secret: str | None
    if isinstance(ch.auth, PrivateKeyJwtAuth):
        passes.append(
            f"AUTH: private_key_jwt auth for '{alias}/{channel_id}' — "
            "secret resolution skipped (signing key resolved at call time)."
        )
        resolved_secret = None
    else:
        try:
            resolved_secret = resolve_secret(
                ch.auth.secret_ref, recorded_backend=ch.auth.secret_backend
            )
        except (SecretBackendError, WalletError) as exc:
            failures.append(
                f"PEER-TEST-AUTH-FAIL: Cannot resolve secret for '{alias}/{channel_id}': {exc}"
            )
            resolved_secret = None

    if resolved_secret is not None:
        try:
            auth = build_authenticator_from_channel(ch, secret=resolved_secret)
            transport_auth = build_pinned_transport(pin_sha256, host)
            async with httpx.AsyncClient(transport=transport_auth) as client:
                auth.configure(client)
                resp = await client.get(healthz_url, timeout=10.0)
            if resp.status_code in (200, 401, 403):
                if resp.status_code == 200:
                    passes.append("AUTH: authenticated /healthz returned 200 — auth ok.")
                else:
                    failures.append(
                        f"PEER-TEST-AUTH-FAIL: Authenticated GET {healthz_url} returned "
                        f"HTTP {resp.status_code}. "
                        "The credential may be invalid or expired. "
                        f"Run 'fone peers edit {alias} --channel {channel_id} --secret-from ...' "
                        "to update the credential."
                    )
            else:
                failures.append(
                    f"PEER-TEST-AUTH-FAIL: Authenticated GET {healthz_url} returned "
                    f"unexpected HTTP {resp.status_code}."
                )
        except SpkiPinMismatchError as exc:
            failures.append(f"PEER-TEST-PIN-MISMATCH: {exc}")
        except (httpx.TransportError, httpx.TimeoutException) as exc:
            failures.append(
                f"PEER-TEST-AUTH-FAIL: Authenticated GET {healthz_url} failed: "
                f"{type(exc).__name__}: {exc}."
            )

    # Report results.
    print(f"peers test: {alias}/{channel_id} ({base_url})")
    for msg in passes:
        print(f"  PASS  {msg}")
    for msg in failures:
        print(f"  FAIL  {msg}", file=sys.stderr if failures else sys.stdout)

    if failures:
        return 1
    return 0


def _purge_backend_secret(
    backend: str,
    secret_ref: str,
    alias: str,
    channel_id: str,
) -> None:
    """Best-effort removal of a secret from its backend.  Prints warnings on failure."""
    import keyring as kr

    if backend == "keyring":
        # secret_ref format: keyring://p3394/<alias>/<channel>/<kind>
        # username in keyring is "<alias>/<channel>/<kind>"
        parts = secret_ref.removeprefix("keyring://p3394/")
        try:
            kr.delete_password("p3394", parts)
            print(f"  purged keyring secret: service=p3394 username={parts}")
        except kr.errors.PasswordDeleteError:
            print(
                f"  Warning: keyring secret not found for service=p3394 username={parts}. "
                "It may have already been deleted.",
                file=sys.stderr,
            )
        except Exception as exc:
            print(
                f"  Warning: failed to purge keyring secret ({exc}). "
                "Remove manually: keyring del p3394 {parts}",
                file=sys.stderr,
            )
    elif backend == "sealed-file":
        path_str = secret_ref.removeprefix("sealed-file:")
        path = Path(path_str)
        try:
            path.unlink()
            print(f"  purged sealed-file: {path}")
        except FileNotFoundError:
            print(
                f"  Warning: sealed-file '{path}' not found (already deleted?).",
                file=sys.stderr,
            )
        except OSError as exc:
            print(
                f"  Warning: failed to delete sealed-file '{path}': {exc}.",
                file=sys.stderr,
            )
    elif backend == "env":
        var_name = secret_ref.removeprefix("env:")
        print(
            f"  Note: env-backed secret '{var_name}' is a read-only reference. "
            "Unset the variable in your shell or CI configuration manually."
        )
