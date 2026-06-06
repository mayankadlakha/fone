"""``fone principals`` subcommand group — principal-mapping registry CRUD.

# Plan: plan/phase-m-auth-uplift.md §"Server-side uplift" §1
# Plan: plan/phase-13-asymmetric-keys.md §"Federated trust" item 6

Subcommands:
  fone principals add --channel-unique-id ID --person P --org O --role R
                      [--metadata k=v ...] [--source manual|jwt-import|cert-import]
                      [--federated --jwks-url URL --jwks-pin HASH
                       --accepted-audience <chid> [--accepted-audience <chid>]
                       [--issuer <iss>] [--allowed-algorithm EdDSA]]
  fone principals list
  fone principals show <channel-unique-id>
  fone principals edit <channel-unique-id> [--person P] [--org O] [--role R]
                        [--add-metadata k=v] [--rm-metadata k]
  fone principals rm <channel-unique-id>
  fone principals import --from-jwt TOKEN --issuer URL
  fone principals import --from-cert PATH
  fone principals import --from-jwks URL

Exit codes:
  0  Success.
  1  Operational failure (not found, duplicate, parse error, JWT/cert error).
  2  Usage error (missing required argument, invalid option).
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import Any

from p3394.logging import AUTH, get_logger
from p3394.security.principal_store import (
    FederatedTrust,
    PrincipalEntry,
    PrincipalStoreError,
    add_entry,
    get_entry,
    list_entries,
    remove_entry,
    update_entry,
)
from p3394.umf import ServicePrincipal

_LOG = get_logger(AUTH)

__all__ = ["register"]


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    """Register ``principals`` subcommand group onto the top-level subparsers."""
    principals_parser = subparsers.add_parser(
        "principals",
        help="Manage the inbound principal-mapping registry (~/.p3394/principals.yaml).",
        description=(
            "CRUD for the principal-mapping registry.  Each entry maps a\n"
            "channel_unique_id (JWT sub, API-key id, mTLS cert subject DN,\n"
            "OS username) to a ServicePrincipal(person, org, role).\n"
            "\n"
            "Exit codes:\n"
            "   0  Success.\n"
            "   1  Operational failure.\n"
            "   2  Usage error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    principals_sub = principals_parser.add_subparsers(
        dest="principals_command", metavar="<subcommand>"
    )
    principals_parser.set_defaults(func=_no_subcommand)

    # --- add ---
    add_parser = principals_sub.add_parser(
        "add",
        help="Add a principal mapping entry.",
        description=(
            "Create a new entry mapping channel_unique_id to a ServicePrincipal.\n"
            "The channel_unique_id is the exact string produced by the channel's\n"
            "extract_channel_unique_id hook (JWT 'sub', mTLS subject DN, etc.)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    add_parser.add_argument(
        "--channel-unique-id",
        required=True,
        metavar="ID",
        help="Channel-extracted caller id (JWT sub, mTLS subject DN, API-key id, OS user).",
    )
    add_parser.add_argument("--person", required=True, metavar="P", help="Principal person field.")
    add_parser.add_argument("--org", required=True, metavar="O", help="Principal org field.")
    add_parser.add_argument("--role", required=True, metavar="R", help="Principal role field.")
    add_parser.add_argument(
        "--metadata",
        action="append",
        default=[],
        metavar="k=v",
        help="Free-form metadata key=value pair (may be repeated).",
    )
    add_parser.add_argument(
        "--source",
        choices=["manual", "jwt-import", "cert-import", "federated"],
        default="manual",
        metavar="{manual|jwt-import|cert-import|federated}",
        help="How the entry was created (for audit, default: manual).",
    )

    # ---- Phase 13: federated trust flags ----
    add_parser.add_argument(
        "--federated",
        action="store_true",
        default=False,
        help=(
            "Add a federated_trust block.  Requires --jwks-url, --jwks-pin, and "
            "at least one --accepted-audience."
        ),
    )
    add_parser.add_argument(
        "--jwks-url",
        metavar="URL",
        default=None,
        help="Peer's JWKS endpoint URL (required with --federated).",
    )
    add_parser.add_argument(
        "--jwks-pin",
        metavar="HASH",
        default=None,
        help=(
            "SHA-256 hex digest of the expected JWKS document (required with --federated). "
            "Use 'fone principals import --from-jwks URL' to compute the hash interactively."
        ),
    )
    add_parser.add_argument(
        "--accepted-audience",
        action="append",
        dest="accepted_audiences",
        default=[],
        metavar="CHANNEL-ID",
        help=(
            "A channel-id of ours that this peer may call (may be repeated).  "
            "Required with --federated."
        ),
    )
    add_parser.add_argument(
        "--issuer",
        metavar="ISS",
        default=None,
        help=(
            "JWT 'iss' claim to expect from this peer.  "
            "Defaults to --channel-unique-id (Phase 13 identity convention)."
        ),
    )
    add_parser.add_argument(
        "--allowed-algorithm",
        action="append",
        dest="allowed_algorithms",
        default=[],
        metavar="ALG",
        help=(
            "Algorithm to allow for this peer (may be repeated).  "
            "Defaults to ['EdDSA'].  'none' is always forbidden."
        ),
    )

    add_parser.set_defaults(func=cmd_add)

    # --- list ---
    list_parser = principals_sub.add_parser(
        "list",
        help="List all principal entries (table: id, person, org, role, source).",
    )
    list_parser.set_defaults(func=cmd_list)

    # --- show ---
    show_parser = principals_sub.add_parser(
        "show",
        help="Show full details for a principal entry as YAML.",
    )
    show_parser.add_argument(
        "channel_unique_id",
        metavar="<channel-unique-id>",
        help="Exact channel-unique-id to show.",
    )
    show_parser.set_defaults(func=cmd_show)

    # --- edit ---
    edit_parser = principals_sub.add_parser(
        "edit",
        help="Update fields of an existing principal entry.",
        description=(
            "Update one or more fields of an existing entry.\n"
            "Only the fields you specify are changed."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    edit_parser.add_argument(
        "channel_unique_id",
        metavar="<channel-unique-id>",
        help="Channel-unique-id of the entry to update.",
    )
    edit_parser.add_argument("--person", default=None, metavar="P", help="New person field.")
    edit_parser.add_argument("--org", default=None, metavar="O", help="New org field.")
    edit_parser.add_argument("--role", default=None, metavar="R", help="New role field.")
    edit_parser.add_argument(
        "--add-metadata",
        action="append",
        default=[],
        metavar="k=v",
        help="Add or update a metadata key=value pair (may be repeated).",
    )
    edit_parser.add_argument(
        "--rm-metadata",
        action="append",
        default=[],
        metavar="k",
        help="Remove a metadata key (may be repeated).",
    )
    edit_parser.set_defaults(func=cmd_edit)

    # --- rm ---
    rm_parser = principals_sub.add_parser(
        "rm",
        help="Remove a principal entry.",
    )
    rm_parser.add_argument(
        "channel_unique_id",
        metavar="<channel-unique-id>",
        help="Channel-unique-id to remove.",
    )
    rm_parser.set_defaults(func=cmd_rm)

    # --- import ---
    import_parser = principals_sub.add_parser(
        "import",
        help="Import a principal entry from a JWT token, PEM certificate, or JWKS URL.",
        description=(
            "Import an entry from an external credential:\n"
            "\n"
            "  --from-jwt TOKEN --issuer URL\n"
            "        Decode and verify TOKEN against the issuer's JWKS.\n"
            "        Drafts an entry from sub/iss/aud claims; prompts for\n"
            "        person/org/role; sets source=jwt-import.\n"
            "        Error codes: JWT-IMPORT-VERIFY-FAIL, JWT-IMPORT-MISSING-SUB.\n"
            "\n"
            "  --from-cert PATH\n"
            "        Read a PEM-encoded certificate; use the subject DN as the\n"
            "        channel_unique_id; prompts for person/org/role; sets\n"
            "        source=cert-import.\n"
            "        Error codes: CERT-IMPORT-PARSE-FAIL.\n"
            "\n"
            "  --from-jwks URL\n"
            "        Fetch the peer's JWKS endpoint.  Displays the kids/alg/kty\n"
            "        table, computes the document hash, prompts the operator to\n"
            "        confirm pinning, then prompts for federated metadata\n"
            "        (issuer, accepted audiences, allowed algorithms).\n"
            "        Sets source=federated.\n"
            "        Error codes: JWKS-FETCH-FAIL, JWKS-EMPTY.\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    import_group = import_parser.add_mutually_exclusive_group(required=True)
    import_group.add_argument(
        "--from-jwt",
        metavar="TOKEN",
        help="Bearer JWT token to decode and verify.",
    )
    import_group.add_argument(
        "--from-cert",
        metavar="PATH",
        help="Path to a PEM-encoded X.509 certificate.",
    )
    import_group.add_argument(
        "--from-jwks",
        metavar="URL",
        help=(
            "Peer's JWKS endpoint URL.  Fetch, display kids, prompt to confirm "
            "document-hash pin, then prompt for federated metadata."
        ),
    )
    import_parser.add_argument(
        "--issuer",
        metavar="URL",
        help="JWKS issuer URL (required with --from-jwt).",
    )
    # --channel-unique-id is used with --from-jwks to set the principal's id.
    import_parser.add_argument(
        "--channel-unique-id",
        metavar="ID",
        default=None,
        help=(
            "Channel-unique-id to use for the new federated entry "
            "(required with --from-jwks; defaults to the JWKS URL if omitted)."
        ),
    )
    import_parser.set_defaults(func=cmd_import)


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------


def _no_subcommand(args: argparse.Namespace) -> int:
    print(
        "fone principals: a subcommand is required.  "
        "Use 'fone principals --help' for the list of subcommands.",
        file=sys.stderr,
    )
    return 2


def _parse_metadata(kv_list: list[str]) -> dict[str, str]:
    """Parse a list of ``k=v`` strings into a dict.

    Raises ``SystemExit(2)`` on malformed entries.
    """
    result: dict[str, str] = {}
    for kv in kv_list:
        if "=" not in kv:
            print(
                f"fone principals: invalid metadata '{kv}' — expected key=value format.",
                file=sys.stderr,
            )
            sys.exit(2)
        k, _, v = kv.partition("=")
        result[k] = v
    return result


def cmd_add(args: argparse.Namespace) -> int:
    """Handle ``fone principals add``."""
    metadata = _parse_metadata(args.metadata)
    principal = ServicePrincipal(person=args.person, org=args.org, role=args.role)

    # ---- Phase 13: build federated_trust block when --federated flag given ----
    federated_trust: FederatedTrust | None = None
    if getattr(args, "federated", False):
        jwks_url = getattr(args, "jwks_url", None)
        jwks_pin = getattr(args, "jwks_pin", None)
        accepted_audiences: list[str] = list(getattr(args, "accepted_audiences", []) or [])
        issuer = getattr(args, "issuer", None)
        allowed_algorithms: list[str] = list(getattr(args, "allowed_algorithms", []) or [])

        if not jwks_url:
            print(
                "fone principals add --federated: --jwks-url URL is required.",
                file=sys.stderr,
            )
            return 2
        if not jwks_pin:
            print(
                "fone principals add --federated: --jwks-pin HASH is required.  "
                "Use 'fone principals import --from-jwks URL' to compute the hash interactively.",
                file=sys.stderr,
            )
            return 2
        if not accepted_audiences:
            print(
                "fone principals add --federated: at least one --accepted-audience CHANNEL-ID "
                "is required.",
                file=sys.stderr,
            )
            return 2

        try:
            federated_trust = FederatedTrust(
                issuer=issuer,
                jwks_url=jwks_url,
                jwks_pin_sha256=jwks_pin,
                allowed_algorithms=allowed_algorithms if allowed_algorithms else ["EdDSA"],
                accepted_audiences=accepted_audiences,
            )
        except Exception as exc:
            print(
                f"fone principals add --federated: invalid federated_trust: {exc}",
                file=sys.stderr,
            )
            return 1

        pin_preview = federated_trust.jwks_pin_sha256[:8]
        _LOG.info(
            "principals: add federated entry id=%s jwks_url=%s pin_prefix=%s...",
            args.channel_unique_id,
            jwks_url,
            pin_preview,
        )
        # auto-set source to "federated" when --federated is given
        if args.source == "manual":
            args.source = "federated"

    entry = PrincipalEntry(
        channel_unique_id=args.channel_unique_id,
        principal=principal,
        metadata=metadata,
        source=args.source,
        federated_trust=federated_trust,
    )
    try:
        path = getattr(args, "principals_file", None)
        p = Path(path) if path else None
        add_entry(entry, path=p)
    except PrincipalStoreError as exc:
        print(f"fone principals add: {exc}", file=sys.stderr)
        return 1
    if federated_trust is not None:
        print(
            f"Added federated principal entry for '{args.channel_unique_id}' "
            f"(JWKS pin: {federated_trust.jwks_pin_sha256[:8]}...)."
        )
    else:
        print(f"Added principal entry for '{args.channel_unique_id}'.")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    """Handle ``fone principals list``."""
    path = getattr(args, "principals_file", None)
    p = Path(path) if path else None
    try:
        entries = list_entries(path=p)
    except Exception as exc:
        print(f"fone principals list: {exc}", file=sys.stderr)
        return 1

    if not entries:
        print("No principal entries found. Run 'fone principals add' to create one.")
        return 0

    # Table: ID (truncated to 40), person, org, role, source, FED marker
    col_id_w = min(
        40, max(len("channel_unique_id"), max(len(e.channel_unique_id) for e in entries))
    )
    header = (
        f"{'channel_unique_id':<{col_id_w}}  "
        f"{'person':<20}  {'org':<20}  {'role':<15}  {'source':<12}  {'FED':<3}"
    )
    print(header)
    print("-" * len(header))
    for e in entries:
        uid = e.channel_unique_id
        if len(uid) > col_id_w:
            uid = uid[: col_id_w - 1] + "…"
        fed_marker = "YES" if e.federated_trust is not None else ""
        print(
            f"{uid:<{col_id_w}}  "
            f"{e.principal.person:<20}  "
            f"{e.principal.org:<20}  "
            f"{e.principal.role:<15}  "
            f"{e.source:<12}  "
            f"{fed_marker:<3}"
        )
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    """Handle ``fone principals show <channel-unique-id>``."""
    import yaml as _yaml

    path = getattr(args, "principals_file", None)
    p = Path(path) if path else None
    try:
        entry = get_entry(args.channel_unique_id, path=p)
    except Exception as exc:
        print(f"fone principals show: {exc}", file=sys.stderr)
        return 1
    if entry is None:
        print(
            f"fone principals show: no entry for '{args.channel_unique_id}'. "
            "Run 'fone principals list' to see all entries.",
            file=sys.stderr,
        )
        return 1
    print(_yaml.dump(entry.model_dump(mode="json"), default_flow_style=False, allow_unicode=True))
    return 0


def cmd_edit(args: argparse.Namespace) -> int:
    """Handle ``fone principals edit <channel-unique-id> ...``."""
    path = getattr(args, "principals_file", None)
    p = Path(path) if path else None
    try:
        entry = get_entry(args.channel_unique_id, path=p)
    except Exception as exc:
        print(f"fone principals edit: {exc}", file=sys.stderr)
        return 1
    if entry is None:
        print(
            f"fone principals edit: no entry for '{args.channel_unique_id}'.",
            file=sys.stderr,
        )
        return 1

    new_person = args.person if args.person is not None else entry.principal.person
    new_org = args.org if args.org is not None else entry.principal.org
    new_role = args.role if args.role is not None else entry.principal.role
    new_principal = ServicePrincipal(person=new_person, org=new_org, role=new_role)

    new_metadata = dict(entry.metadata)
    add_meta = _parse_metadata(args.add_metadata)
    new_metadata.update(add_meta)
    for k in args.rm_metadata:
        new_metadata.pop(k, None)

    updated = PrincipalEntry(
        channel_unique_id=entry.channel_unique_id,
        principal=new_principal,
        metadata=new_metadata,
        source=entry.source,
    )
    try:
        update_entry(updated, path=p)
    except PrincipalStoreError as exc:
        print(f"fone principals edit: {exc}", file=sys.stderr)
        return 1
    print(f"Updated principal entry for '{args.channel_unique_id}'.")
    return 0


def cmd_rm(args: argparse.Namespace) -> int:
    """Handle ``fone principals rm <channel-unique-id>``."""
    path = getattr(args, "principals_file", None)
    p = Path(path) if path else None
    try:
        remove_entry(args.channel_unique_id, path=p)
    except PrincipalStoreError as exc:
        print(f"fone principals rm: {exc}", file=sys.stderr)
        return 1
    print(f"Removed principal entry for '{args.channel_unique_id}'.")
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    """Handle ``fone principals import``.

    Dispatches to the appropriate handler based on which mode flag is present:
    ``--from-jwt``, ``--from-cert``, or ``--from-jwks``.
    """
    if args.from_jwt is not None:
        return _import_from_jwt(args)
    if getattr(args, "from_jwks", None) is not None:
        return _import_from_jwks(args)
    return _import_from_cert(args)


def _import_from_jwt(args: argparse.Namespace) -> int:
    """Import from a JWT token, verifying against the issuer's JWKS."""
    if not args.issuer:
        print(
            "fone principals import --from-jwt: --issuer URL is required.",
            file=sys.stderr,
        )
        return 2

    token: str = args.from_jwt
    issuer: str = args.issuer

    # Build the JWKS URL from the issuer (standard OpenID Connect discovery
    # convention: <issuer>/.well-known/jwks.json).  Operators who have a
    # non-standard JWKS URL can pass it directly as --issuer.
    jwks_url = issuer.rstrip("/") + "/.well-known/jwks.json"

    try:
        claims = asyncio.run(_verify_jwt_via_jwks(token, jwks_url, issuer))
    except _JwtImportError as exc:
        print(f"fone principals import: {exc}", file=sys.stderr)
        return 1

    # Draft channel_unique_id from the 'sub' claim.
    sub: str | None = claims.get("sub")
    if not sub:
        print(
            f"JWT-IMPORT-MISSING-SUB: the JWT has no 'sub' claim. "
            f"'sub' is required to derive the channel_unique_id. "
            f"Present claims: {sorted(claims.keys())}",
            file=sys.stderr,
        )
        return 1

    # Display what was found and prompt for person/org/role.
    print("JWT verified successfully.")
    print(f"  sub (channel_unique_id): {sub}")
    print(f"  iss: {claims.get('iss', '<not present>')}")
    print(f"  aud: {claims.get('aud', '<not present>')}")
    print()
    print("Enter the ServicePrincipal fields for this identity:")
    try:
        person = input("  person: ").strip()
        org = input("  org: ").strip()
        role = input("  role: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.", file=sys.stderr)
        return 1

    if not person or not org or not role:
        print(
            "fone principals import: person, org, and role are all required.",
            file=sys.stderr,
        )
        return 1

    metadata: dict[str, str] = {}
    if claims.get("iss"):
        metadata["issuer"] = str(claims["iss"])

    entry = PrincipalEntry(
        channel_unique_id=sub,
        principal=ServicePrincipal(person=person, org=org, role=role),
        metadata=metadata,
        source="jwt-import",
    )
    path = getattr(args, "principals_file", None)
    p = Path(path) if path else None
    try:
        add_entry(entry, path=p)
    except PrincipalStoreError as exc:
        print(f"fone principals import: {exc}", file=sys.stderr)
        return 1
    print(f"Added principal entry for '{sub}' (source: jwt-import).")
    return 0


def _import_from_cert(args: argparse.Namespace) -> int:
    """Import from a PEM-encoded X.509 certificate."""
    cert_path = Path(args.from_cert)
    if not cert_path.exists():
        print(
            f"CERT-IMPORT-PARSE-FAIL: {cert_path} does not exist.",
            file=sys.stderr,
        )
        return 1

    try:
        subject_dn = _extract_cert_subject_dn(cert_path)
    except _CertImportError as exc:
        print(f"fone principals import: {exc}", file=sys.stderr)
        return 1

    print("Certificate parsed successfully.")
    print(f"  Subject DN (channel_unique_id): {subject_dn}")
    print()
    print("Enter the ServicePrincipal fields for this identity:")
    try:
        person = input("  person: ").strip()
        org = input("  org: ").strip()
        role = input("  role: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.", file=sys.stderr)
        return 1

    if not person or not org or not role:
        print(
            "fone principals import: person, org, and role are all required.",
            file=sys.stderr,
        )
        return 1

    entry = PrincipalEntry(
        channel_unique_id=subject_dn,
        principal=ServicePrincipal(person=person, org=org, role=role),
        source="cert-import",
    )
    path = getattr(args, "principals_file", None)
    p = Path(path) if path else None
    try:
        add_entry(entry, path=p)
    except PrincipalStoreError as exc:
        print(f"fone principals import: {exc}", file=sys.stderr)
        return 1
    print(f"Added principal entry for '{subject_dn}' (source: cert-import).")
    return 0


# ---------------------------------------------------------------------------
# JWKS-based federated import (Phase 13)
# ---------------------------------------------------------------------------


def _import_from_jwks(args: argparse.Namespace) -> int:
    """Handle ``fone principals import --from-jwks URL``.

    Steps:
      1. Fetch the peer's JWKS endpoint.
      2. Display a table of kids (kid, alg, kty).
      3. Compute the document-hash (SHA-256 of the raw JSON bytes).
      4. Prompt the operator to confirm pinning that hash.
      5. Prompt for federated metadata: channel_unique_id, issuer, accepted
         audiences (comma-separated), allowed algorithms (comma-separated;
         default EdDSA), person/org/role.
      6. Write the entry with source=federated.

    Error codes: JWKS-FETCH-FAIL, JWKS-EMPTY.
    """
    import hashlib

    jwks_url: str = args.from_jwks
    channel_unique_id_arg: str | None = getattr(args, "channel_unique_id", None)

    print(f"Fetching JWKS from {jwks_url!r} ...")
    try:
        raw_body, kids_info = asyncio.run(_fetch_jwks_raw(jwks_url))
    except _JwksImportError as exc:
        print(f"fone principals import --from-jwks: {exc}", file=sys.stderr)
        return 1

    # Display keys table.
    print()
    print(f"  {'kid':<40}  {'alg':<10}  {'kty':<6}")
    print(f"  {'-'*40}  {'-'*10}  {'-'*6}")
    for info in kids_info:
        kid_str = info.get("kid", "<no kid>") or "<no kid>"
        alg_str = info.get("alg", "?") or "?"
        kty_str = info.get("kty", "?") or "?"
        print(f"  {kid_str:<40}  {alg_str:<10}  {kty_str:<6}")
    print()

    # Compute document hash.
    doc_hash = hashlib.sha256(raw_body).hexdigest().lower()
    print(f"JWKS document SHA-256: {doc_hash}")
    print()

    # Prompt to confirm pin.
    try:
        confirm = input("Pin this document hash for the peer? [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.", file=sys.stderr)
        return 1
    if confirm not in ("y", "yes"):
        print("Aborted — hash not confirmed.", file=sys.stderr)
        return 1

    # Prompt for federated metadata.
    print()
    print("Enter federated peer metadata (press Enter for defaults):")
    try:
        default_uid = channel_unique_id_arg or ""
        uid_prompt = f"  channel_unique_id [{default_uid or 'required'}]: "
        channel_unique_id = input(uid_prompt).strip() or default_uid
        if not channel_unique_id:
            print(
                "fone principals import --from-jwks: channel_unique_id is required.  "
                "Pass --channel-unique-id or enter it at the prompt.",
                file=sys.stderr,
            )
            return 1

        issuer_input = input(
            f"  issuer (JWT 'iss' claim; default={channel_unique_id!r}): "
        ).strip()
        issuer: str | None = issuer_input if issuer_input else None

        audiences_raw = input(
            "  accepted_audiences (comma-separated channel-ids): "
        ).strip()
        accepted_audiences = [a.strip() for a in audiences_raw.split(",") if a.strip()]
        if not accepted_audiences:
            print(
                "fone principals import --from-jwks: accepted_audiences is required — "
                "enter at least one channel-id (comma-separated).",
                file=sys.stderr,
            )
            return 1

        algorithms_raw = input(
            "  allowed_algorithms (comma-separated; default=EdDSA): "
        ).strip()
        allowed_algorithms = (
            [a.strip() for a in algorithms_raw.split(",") if a.strip()]
            if algorithms_raw
            else ["EdDSA"]
        )

        print()
        print("Enter the ServicePrincipal fields for this peer:")
        person = input("  person: ").strip()
        org = input("  org: ").strip()
        role = input("  role: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.", file=sys.stderr)
        return 1

    if not person or not org or not role:
        print(
            "fone principals import --from-jwks: person, org, and role are all required.",
            file=sys.stderr,
        )
        return 1

    # Validate and build.
    try:
        federated_trust = FederatedTrust(
            issuer=issuer,
            jwks_url=jwks_url,
            jwks_pin_sha256=doc_hash,
            allowed_algorithms=allowed_algorithms,
            accepted_audiences=accepted_audiences,
        )
    except Exception as exc:
        print(
            f"fone principals import --from-jwks: invalid federated_trust config: {exc}",
            file=sys.stderr,
        )
        return 1

    pin_preview = federated_trust.jwks_pin_sha256[:8]
    _LOG.info(
        "principals: import-from-jwks id=%s jwks_url=%s pin_prefix=%s...",
        channel_unique_id,
        jwks_url,
        pin_preview,
    )

    entry = PrincipalEntry(
        channel_unique_id=channel_unique_id,
        principal=ServicePrincipal(person=person, org=org, role=role),
        source="federated",
        federated_trust=federated_trust,
    )
    path_arg = getattr(args, "principals_file", None)
    p = Path(path_arg) if path_arg else None
    try:
        add_entry(entry, path=p)
    except PrincipalStoreError as exc:
        print(f"fone principals import --from-jwks: {exc}", file=sys.stderr)
        return 1

    print(
        f"Added federated principal entry for '{channel_unique_id}' "
        f"(JWKS pin: {federated_trust.jwks_pin_sha256[:8]}...)."
    )
    return 0


class _JwksImportError(Exception):
    """Raised when JWKS fetch or parse fails during federated import."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


async def _fetch_jwks_raw(jwks_url: str) -> tuple[bytes, list[dict[str, Any]]]:
    """Fetch *jwks_url* and return (raw_bytes, list_of_key_info_dicts).

    Each key-info dict has at minimum the keys present in the JWK (kid, alg, kty
    are most useful; others are silently passed through).

    Raises:
        _JwksImportError: On network error, non-200, or no usable keys.
    """
    import json

    import httpx

    try:
        async with httpx.AsyncClient(verify=True) as client:
            resp = await client.get(jwks_url)
    except httpx.HTTPError as exc:
        raise _JwksImportError(
            "JWKS-FETCH-FAIL",
            f"JWKS-FETCH-FAIL: network error fetching {jwks_url!r}: {exc}. "
            "Check connectivity and that the peer's JWKS URL is reachable.",
        ) from exc

    if resp.status_code != 200:
        raise _JwksImportError(
            "JWKS-FETCH-FAIL",
            f"JWKS-FETCH-FAIL: {jwks_url!r} returned HTTP {resp.status_code}. "
            "Check the URL and that the peer's JWKS endpoint is healthy.",
        )

    raw_body = resp.content
    try:
        parsed: dict[str, Any] = json.loads(raw_body)
    except Exception as exc:
        raise _JwksImportError(
            "JWKS-FETCH-FAIL",
            f"JWKS-FETCH-FAIL: could not parse JSON from {jwks_url!r}: {exc}.",
        ) from exc

    keys_list: list[dict[str, Any]] = parsed.get("keys", [])
    if not keys_list:
        raise _JwksImportError(
            "JWKS-EMPTY",
            f"JWKS-EMPTY: {jwks_url!r} returned a 200 response with an empty 'keys' list. "
            "The peer's JWKS must contain at least one key.",
        )

    return raw_body, keys_list


# ---------------------------------------------------------------------------
# JWT verification helper (async — uses JwksKeyResolver from Step 4)
# ---------------------------------------------------------------------------


class _JwtImportError(Exception):
    """Raised when JWT import verification fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


async def _verify_jwt_via_jwks(
    token: str,
    jwks_url: str,
    issuer: str,
) -> dict[str, Any]:
    """Verify *token* against the JWKS at *jwks_url* and return its claims.

    Uses ``JwksKeyResolver`` from ``p3394.adapters.openapi.jwks`` (Step 4).

    Raises:
        _JwtImportError: With code ``JWT-IMPORT-VERIFY-FAIL`` on any failure.
    """
    import jwt as _jwt

    from p3394.adapters.openapi.jwks import (
        JwksFetchError,
        JwksKeyResolver,
        JwksPinMismatchError,
    )

    # Decode the header without verification to get the kid.
    try:
        header = _jwt.get_unverified_header(token)
    except Exception as exc:
        raise _JwtImportError(
            "JWT-IMPORT-VERIFY-FAIL",
            f"JWT-IMPORT-VERIFY-FAIL: cannot decode JWT header: {exc}. "
            "Ensure the token is a valid JWT string.",
        ) from exc

    kid: str | None = header.get("kid")
    alg: str | None = header.get("alg")

    # Reject alg=none unconditionally.
    if alg and alg.lower() == "none":
        raise _JwtImportError(
            "JWT-IMPORT-VERIFY-FAIL",
            "JWT-IMPORT-VERIFY-FAIL: JWT uses alg=none which is never permitted. "
            "Only cryptographically signed tokens are accepted for import.",
        )

    resolver = JwksKeyResolver(jwks_url)
    try:
        if kid:
            signing_key = await resolver.get_key(kid)
        else:
            # No kid: fetch the keyset and use the first available key.
            # This is a best-effort path for issuers that don't set kid.
            await resolver._do_fetch_and_update()  # noqa: SLF001
            keys = resolver._keyset.keys if resolver._keyset else []  # noqa: SLF001
            if not keys:
                raise _JwtImportError(
                    "JWT-IMPORT-VERIFY-FAIL",
                    f"JWT-IMPORT-VERIFY-FAIL: JWKS at {jwks_url!r} has no keys. "
                    "Check the issuer URL and try again.",
                )
            signing_key = keys[0]
    except (JwksFetchError, JwksPinMismatchError) as exc:
        raise _JwtImportError(
            "JWT-IMPORT-VERIFY-FAIL",
            f"JWT-IMPORT-VERIFY-FAIL: cannot fetch JWKS from {jwks_url!r}: {exc}. "
            "Check the issuer URL and ensure the endpoint is reachable.",
        ) from exc
    finally:
        await resolver.aclose()

    # Verify the token.
    # Note: audience verification is intentionally skipped here — we are importing
    # an identity from an existing JWT, not authenticating an inbound request.
    # The issuer is verified; the audience is recorded in metadata but not checked
    # against any local audience value. Inbound auth (Step 7) performs audience checks.
    try:
        claims: dict[str, Any] = _jwt.decode(
            token,
            signing_key.key,
            algorithms=[alg] if alg else ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"],
            issuer=issuer,
            options={"require": ["sub", "iss"], "verify_aud": False},
        )
    except _jwt.ExpiredSignatureError as exc:
        raise _JwtImportError(
            "JWT-IMPORT-VERIFY-FAIL",
            f"JWT-IMPORT-VERIFY-FAIL: JWT is expired: {exc}. " "Obtain a fresh token and retry.",
        ) from exc
    except _jwt.InvalidAudienceError as exc:
        raise _JwtImportError(
            "JWT-IMPORT-VERIFY-FAIL",
            f"JWT-IMPORT-VERIFY-FAIL: JWT audience does not match: {exc}. "
            "Verify the token was issued for this server.",
        ) from exc
    except _jwt.PyJWTError as exc:
        raise _JwtImportError(
            "JWT-IMPORT-VERIFY-FAIL",
            f"JWT-IMPORT-VERIFY-FAIL: JWT verification failed: {exc}. "
            "Ensure the token is valid and was signed by the declared issuer.",
        ) from exc

    return claims


# ---------------------------------------------------------------------------
# Certificate subject-DN extraction helper
# ---------------------------------------------------------------------------


class _CertImportError(Exception):
    """Raised when certificate parsing or DN extraction fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _extract_cert_subject_dn(cert_path: Path) -> str:
    """Read a PEM certificate at *cert_path* and return its subject DN string.

    Raises:
        _CertImportError: With code ``CERT-IMPORT-PARSE-FAIL`` on any failure.
    """
    try:
        from cryptography import x509
    except ImportError as exc:
        raise _CertImportError(
            "CERT-IMPORT-PARSE-FAIL",
            f"CERT-IMPORT-PARSE-FAIL: the 'cryptography' package is required for "
            f"certificate import but is not installed: {exc}. "
            "Install it with: uv add cryptography",
        ) from exc

    try:
        pem_data = cert_path.read_bytes()
        cert = x509.load_pem_x509_certificate(pem_data)
    except Exception as exc:
        raise _CertImportError(
            "CERT-IMPORT-PARSE-FAIL",
            f"CERT-IMPORT-PARSE-FAIL: cannot parse PEM certificate at {cert_path}: {exc}. "
            "Ensure the file is a valid PEM-encoded X.509 certificate.",
        ) from exc

    # Build a human-readable RFC 4514-style subject DN.
    try:
        subject = cert.subject
        # Use the RFC 4514 string representation (e.g. "CN=Alice,O=Example,C=US").
        dn = subject.rfc4514_string()
    except Exception as exc:
        raise _CertImportError(
            "CERT-IMPORT-PARSE-FAIL",
            f"CERT-IMPORT-PARSE-FAIL: cannot extract subject DN from {cert_path}: {exc}.",
        ) from exc

    return dn
