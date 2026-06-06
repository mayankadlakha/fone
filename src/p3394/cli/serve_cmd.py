"""``fone serve`` subcommand.

Sub-agent 4.2 deliverable per plan/phase-04-adapters-cli.md §5.2.
Sub-agent 5.2 extends with ``--openapi`` flag (plan/phase-05-openapi.md §5.2).
Orchestrator post-merge (Phase 6): wires ``RealSessionManagementHandler``
in place of the deleted ``SessionManagementBootstrapStub`` (plan A9 / A14).

Single-shot variant for CLI mode: load a manifest, build a
``CliChannelAdapter``, read one inbound on stdin, drive the adapter, render
the result, exit.

When ``--openapi`` is set, builds the OpenAPI FastAPI app instead and
runs it under uvicorn (blocking until SIGTERM). The default (no flag)
preserves Phase 4 single-shot CLI behaviour unchanged.

CLI contract (plan §5.2 + §5.2 Phase 5 + Phase 6 A18 + Phase 7 A18 extensions):
  fone serve <manifest> [--registry <python.path:callable>]
                                 [--quiet]
                                 [--openapi]
                                 [--host HOST] [--port PORT]
                                 [--workers N]
                                 [--session-store sqlite://PATH | memory]
                                 [--server-secret-from env | file:PATH | ephemeral]
                                 [--enable-elevation]

  --registry  Dotted Python path to a no-arg callable returning a
              ``PrincipalMappingRegistry``. Default: a development-mode
              registry mapping the current OS user to a synthetic
              ServicePrincipal (CLI-100-W warning is emitted at
              startup).
  --quiet     Suppress the human-readable result; only set the exit code.
  --openapi   Run the OpenAPI FastAPI channel instead of the CLI
              single-shot adapter. Starts uvicorn; blocks until shutdown.
  --host      Uvicorn host (default: 127.0.0.1). Only used with --openapi.
  --port      Uvicorn port (default: 8000). Only used with --openapi.
  --workers   Uvicorn worker count (default: 1). Only used with --openapi.
  --session-store  ``sqlite://PATH`` for SQLite-backed persistence (survives
              CLI invocations) or ``memory`` for the default in-memory store.
              Default: in-memory (None → InMemorySessionStore).
  --server-secret-from  ``env`` (default, reads P3394_SERVER_SECRET),
              ``file:PATH`` (reads the secret from a file), or ``ephemeral``
              (per-process random; only valid when not using SQLite store).
              Per plan A7 / A18.
  --enable-elevation  Activate the Phase 7 elevation runtime so that
              ``session.elevation_request`` / ``session.elevation_grant`` verbs
              are accepted.  Default: False (elevation verbs return SEC-002).
              Plan A18 deliberate friction: elevation is sensitive surface area.

Exit codes:
  0  Inbound delivered (CLI mode) / clean uvicorn shutdown (openapi mode).
  1  Inbound errored (agent.error produced).
  2  I/O failure (manifest read / stdin read / etc.).
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import ipaddress
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import ValidationError

from p3394.logging import CLI, get_logger
from p3394.manifest import ManifestLoadError, load_manifest
from p3394.security.principal import (
    PrincipalBoundResourceSet,
    ResourceBinding,
)
from p3394.security.tokens import (
    ApiKey,
    ExtractPrincipalResult,
    ImplicitOsUser,
    MtlsSubject,
    OAuth2Token,
)
from p3394.umf import Relationship, ServicePrincipal, UmfEnvelope

if TYPE_CHECKING:
    from p3394.manifest import AgentManifest
    from p3394.manifest.models import AnonymousPrincipalSpec
    from p3394.session.storage import SessionStore

__all__ = [
    "register",
    "serve",
]

_LOG = get_logger(CLI)


# ---------------------------------------------------------------------------
# Development-mode stubs for Phase 6 handler wiring (plan A14)
# ---------------------------------------------------------------------------


class _NullResourceResolver:
    """No-op ``ResourceBindingResolver`` for development / CLI single-shot mode.

    The real resolver (Phase 6 A20) would enumerate memory_pointers from an
    external registry scoped to the authenticated principal. In the CLI
    single-shot path, there is no external registry, so this resolver always
    returns an empty ``PrincipalBoundResourceSet`` and unconditionally
    re-authorizes (no live revocation check in dev mode).

    Plan A14: orchestrator wires this in serve_cmd; Phase 7+ or a custom
    deployment wires a real resolver via ``--registry`` equivalent flag.
    """

    async def resolve(
        self,
        principal: ServicePrincipal,
        *,
        required_resource_kinds: tuple[str, ...],
    ) -> PrincipalBoundResourceSet:
        del required_resource_kinds
        return PrincipalBoundResourceSet(principal=principal, bindings=())

    async def check_live_authorization(
        self,
        principal: ServicePrincipal,
        binding: ResourceBinding,
    ) -> bool:
        """Unreachable in dev mode — null resolver returns no bindings."""
        del principal, binding
        return True  # pragma: no cover


class _NullPrincipalExtractor:
    """Development-mode PrincipalExtractor stub.

    The dispatcher (Phase 6 RealSessionManagementHandler) extracts the
    authenticated principal from ``envelope.metadata.service_principal``
    (populated by the adapter pipeline), so this extractor is never called
    in the CLI path. It satisfies the constructor type requirement only.

    Plan A14: a real extractor is injected by production deployments.
    """

    def extract(
        self,
        token: OAuth2Token | MtlsSubject | ApiKey | ImplicitOsUser,
        *,
        principal_source: str,
    ) -> ExtractPrincipalResult:
        """Unreachable in CLI mode — principal comes from envelope metadata."""
        del token, principal_source
        return ExtractPrincipalResult(principal=None)  # pragma: no cover


class _NullOutboundDispatcher:
    """Best-effort null outbound dispatcher for cascade orchestrator wiring.

    Phase 7 plan (§6 post-merge item #2): for the 1.0-stable milestone when no real outbound
    channel is wired, the cascade orchestrator receives this stub.  All
    dispatch attempts return ``None``, which the ``LifecycleCascadeOrchestrator``
    interprets as a best-effort failure and records as ``aborted_on_loss`` in
    the cascade audit entry — no exception is raised and the parent's
    terminal transition is not rolled back (plan A19 best-effort discipline).

    A real outbound dispatcher (CLI ``CliChannelAdapter`` or OpenAPI
    ``OpenApiOutboundClient``) would be wired here in a production deployment.
    """

    async def dispatch(
        self,
        envelope: UmfEnvelope,
    ) -> UmfEnvelope | None:
        """Return None unconditionally — cascade treats this as best-effort loss."""
        del envelope
        return None


# ---------------------------------------------------------------------------
# Mode=none helpers (Step 6 / 6a)
# ---------------------------------------------------------------------------


def _get_anonymous_principal_spec(
    manifest: AgentManifest,
) -> AnonymousPrincipalSpec | None:
    """Return the ``AnonymousPrincipalSpec`` from the first openapi channel tuple.

    Returns ``None`` when no openapi channel tuple is found or when the spec
    is absent (e.g. mode is not 'none').
    """

    for ch in manifest.channels:
        if (
            str(ch.channel) == "openapi"
            and ch.security is not None
            and ch.security.inbound is not None
            and ch.security.inbound.anonymous_principal is not None
        ):
            return ch.security.inbound.anonymous_principal
    return None


def _get_openapi_inbound_mode(manifest: AgentManifest) -> str | None:
    """Return the inbound security mode string for the first openapi channel tuple.

    Returns ``None`` when the manifest has no openapi channel tuple or when the
    tuple has no ``security.inbound.mode`` set.
    """
    for ch in manifest.channels:
        if (
            str(ch.channel) == "openapi"
            and ch.security is not None
            and ch.security.inbound is not None
        ):
            mode = ch.security.inbound.mode
            return str(mode) if mode is not None else None
    return None


def _is_loopback_or_unix(host: str) -> bool:
    """Return True when *host* is a loopback address or a Unix-domain socket path.

    Loopback addresses: 127.0.0.0/8 (IPv4) and ::1 (IPv6).
    Unix sockets are not supported by uvicorn's standard host/port interface,
    but the guard must not block them when someone passes ``unix:`` style paths.

    DNS names are NOT resolved here — a hostname that happens to resolve to
    127.0.0.1 is treated as non-loopback (safe-default: if you want loopback
    use the literal IP).  This is documented in the plan.
    """
    # Unix-domain socket style (not a standard uvicorn flag but guard anyway).
    if host.startswith("unix:") or host.startswith("/"):
        return True
    try:
        addr = ipaddress.ip_address(host)
        return addr.is_loopback
    except ValueError:
        # Not a valid IP literal — treat as non-loopback (conservative).
        return False


def _emit_unsuppressable_banner(principal_id: str) -> None:
    """Write the mode=none startup banner unconditionally to stderr.

    This write bypasses all log-level filtering (including ``--quiet``) to
    guarantee visibility.  The banner goes to stderr so it does not pollute
    structured stdout output.

    Error code: INBOUND-AUTH-DISABLED
    Plan: plan/phase-m-auth-uplift.md §2a unsuppressable startup banner.
    Step 6a.
    """
    sys.stderr.write(
        f"INBOUND-AUTH-DISABLED — all requests will resolve to "
        f"{principal_id} with relationship CLIENT\n"
    )
    sys.stderr.flush()


def _emit_mtls_header_fallback_banner(header: str, cidr_list: list[str]) -> None:
    """Write the mTLS header-fallback startup banner unconditionally to stderr.

    This write bypasses all log-level filtering (including ``--quiet``) to
    guarantee operator visibility — the same "unsuppressable" semantics as
    the INBOUND-AUTH-DISABLED banner from Step 6a.  The banner goes to
    stderr so it does not pollute structured stdout output.

    Error code: MTLS-HEADER-FALLBACK-ENABLED (WARNING level).
    Plan: plan/phase-m-auth-uplift.md §"Server-side uplift" §3 mTLS bullet.
    Step 8.
    """
    cidr_str = ", ".join(cidr_list) if cidr_list else "<none>"
    sys.stderr.write(
        f"MTLS-HEADER-FALLBACK-ENABLED — accepting subject DN from header "
        f'"{header}" for requests from CIDR {cidr_str}\n'
    )
    sys.stderr.flush()


class _AnonymousPrincipalMappingRegistry:
    """Fixed-result PrincipalMappingRegistry for mode=none.

    All ``lookup`` calls return the configured ``ServicePrincipal``
    regardless of ``channel_unique_id``.  This ensures every request
    resolves to the same anonymous principal.

    Plan: plan/phase-m-auth-uplift.md §2a. Step 6a.
    """

    def __init__(self, principal: ServicePrincipal) -> None:
        self._principal = principal

    def lookup(
        self,
        channel_unique_id: str,
        *,
        channel_kind: str,
        principal_source: str,
    ) -> ServicePrincipal | None:
        del channel_unique_id, channel_kind, principal_source
        return self._principal


class _AnonymousRelationshipMappingRules:
    """Fixed-CLIENT RelationshipMappingRules for mode=none.

    ``resolve`` always returns ``Relationship.CLIENT`` regardless of principal.
    ``OWNER`` is NEVER synthesized in mode=none.

    Plan: plan/phase-m-auth-uplift.md §2a. Step 6a.
    """

    def resolve(self, principal: ServicePrincipal) -> Relationship | None:
        del principal
        return Relationship.CLIENT


# ---------------------------------------------------------------------------
# Flag-parsing helpers (plan A18)
# ---------------------------------------------------------------------------


def _resolve_store_and_secret(
    session_store_arg: str | None,
    server_secret_from_arg: str,
) -> tuple[SessionStore, bytes]:
    """Resolve ``--session-store`` and ``--server-secret-from`` to a store + secret.

    Returns:
        ``(store, server_secret_bytes)``

    Plan A18 / A7 / Phase M §5:
      - ``--session-store``  ``None`` or ``"memory"`` → ``InMemorySessionStore()``.
      - ``--session-store``  ``"sqlite://PATH"`` → ``SqliteSessionStore(Path(PATH))``;
        raises ``SessionStoreSecretRequiredError`` (STO-100-E) when no server secret
        resolves, because ephemeral ids + SQLite = silent data divergence across restarts.
      - ``--server-secret-from`` ``"env"`` →
        ``resolve_server_secret(env_var=SERVER_SECRET_ENV_VAR)``.
      - ``--server-secret-from`` ``"file:PATH"`` →
        ``resolve_server_secret(file_path=Path(PATH))``.
      - ``--server-secret-from`` ``"ephemeral"`` → only permitted with in-memory store.
        With SQLite raises ``SessionStoreSecretRequiredError`` immediately.

    Raises:
        SessionStoreSecretRequiredError: When SQLite store is configured AND no secret
            resolves (STO-100-E). Callers should print the exception message and
            exit non-zero.
    """
    from p3394.session.canonical_id import (
        SERVER_SECRET_ENV_VAR,
        resolve_server_secret,
    )
    from p3394.session.in_memory_store import InMemorySessionStore
    from p3394.session.sqlite_store import SqliteSessionStore

    # Determine whether a persistent store is being requested so we can pass
    # persistent=True to resolve_server_secret. This causes it to abort with
    # STO-100-E instead of silently falling back to ephemeral when no secret
    # is configured — ephemeral ids + SQLite is a silent data-divergence footgun.
    persistent = session_store_arg is not None and session_store_arg.startswith("sqlite://")

    # Resolve server secret. When persistent=True and no secret resolves,
    # resolve_server_secret raises SessionStoreSecretRequiredError (STO-100-E).
    source_str = server_secret_from_arg
    if source_str == "env":
        server_secret, _source = resolve_server_secret(
            env_var=SERVER_SECRET_ENV_VAR, persistent=persistent
        )
    elif source_str.startswith("file:"):
        file_path = Path(source_str[len("file:") :])
        server_secret, _source = resolve_server_secret(
            env_var="",  # skip env lookup
            file_path=file_path,
            persistent=persistent,
        )
    else:
        # "ephemeral" — bypass env + file, fall through to ephemeral random.
        # With a persistent store this raises STO-100-E immediately.
        server_secret, _source = resolve_server_secret(
            env_var="", file_path=None, persistent=persistent
        )

    # Resolve session store.
    store: SessionStore
    if persistent:
        db_path = Path(session_store_arg[len("sqlite://") :])  # type: ignore[index]
        store = SqliteSessionStore(db_path)
    else:
        store = InMemorySessionStore()

    return store, server_secret


# ---------------------------------------------------------------------------
# Subparser registration
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]  # pragma: no cover — argparse glue
    """Register the ``serve`` verb onto *subparsers*."""
    serve_parser = subparsers.add_parser(
        "serve",
        help="Run an agent: load a manifest and drive one stdin-supplied inbound message.",
        description=(
            "Single-shot serve loop: read one UMF envelope from stdin, drive "
            "it through the CLI adapter pipeline, render the result, and exit.\n\n"
            "Pass --openapi to instead run the agent as a long-lived HTTP "
            "service under uvicorn (blocks until shutdown).\n\n"
            "Exit codes:\n"
            "  0  Inbound delivered (single-shot) / clean uvicorn shutdown (--openapi).\n"
            "  1  Inbound errored (agent.error produced).\n"
            "  2  I/O failure."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    serve_parser.add_argument(
        "manifest",
        metavar="<manifest>",
        help="Path to the agent manifest (yaml / yml / json).",
    )
    serve_parser.add_argument(
        "--registry",
        dest="registry",
        metavar="MODULE:CALLABLE",
        default=None,
        help=(
            "Dotted Python path to a no-arg callable returning a "
            "PrincipalMappingRegistry. Escape hatch for embedding teams. "
            "Default: file-backed registry from --principals-file "
            "(~/.p3394/principals.yaml or P3394_PRINCIPALS_FILE env var). "
            "When --registry is given, the dotted path takes precedence and "
            "its module path is logged at startup."
        ),
    )
    serve_parser.add_argument(
        "--principals-file",
        dest="principals_file",
        metavar="PATH",
        default=None,
        help=(
            "Path to the principals YAML file "
            "(default: ~/.p3394/principals.yaml or P3394_PRINCIPALS_FILE env var). "
            "Ignored when --registry is given."
        ),
    )
    serve_parser.add_argument(
        "--rules-file",
        dest="rules_file",
        metavar="PATH",
        default=None,
        help=(
            "Path to the relationship-rules YAML file "
            "(default: ~/.p3394/relationships.yaml or P3394_RELATIONSHIPS_FILE env var)."
        ),
    )
    serve_parser.add_argument(
        "--quiet",
        dest="quiet",
        action="store_true",
        default=False,
        help="Suppress human-readable result; only set the exit code.",
    )
    serve_parser.add_argument(
        "--openapi",
        dest="openapi",
        action="store_true",
        default=False,
        help=(
            "Run the OpenAPI FastAPI channel instead of the CLI single-shot "
            "adapter. Starts uvicorn on --host/--port; blocks until shutdown."
        ),
    )
    serve_parser.add_argument(
        "--host",
        dest="host",
        metavar="HOST",
        default="127.0.0.1",
        help="Uvicorn bind host (default: 127.0.0.1). Only used with --openapi.",
    )
    serve_parser.add_argument(
        "--port",
        dest="port",
        type=int,
        metavar="PORT",
        default=8000,
        help="Uvicorn bind port (default: 8000). Only used with --openapi.",
    )
    serve_parser.add_argument(
        "--workers",
        dest="workers",
        type=int,
        metavar="N",
        default=1,
        help="Uvicorn worker count (default: 1). Only used with --openapi.",
    )
    serve_parser.add_argument(
        "--session-store",
        dest="session_store",
        metavar="STORE",
        default=None,
        help=(
            "Session store URI. ``sqlite://PATH`` for SQLite-backed persistence "
            "that survives across CLI invocations, or ``memory`` / omitted for "
            "the default in-memory store."
        ),
    )
    serve_parser.add_argument(
        "--server-secret-from",
        dest="server_secret_from",
        metavar="SOURCE",
        default="env",
        help=(
            "Source of the server secret used to derive canonical session IDs. "
            "``env`` (default) reads the P3394_SERVER_SECRET environment "
            "variable, falling through to a secret file then to an ephemeral "
            "random secret. ``file:PATH`` reads the secret from PATH. "
            "``ephemeral`` forces a per-process random secret; not valid "
            "with --session-store sqlite:// (aborts with STO-100-E)."
        ),
    )
    serve_parser.add_argument(
        "--enable-elevation",
        dest="enable_elevation",
        action="store_true",
        default=False,
        help=(
            "Activate the elevation runtime so that "
            "``session.elevation_request`` and ``session.elevation_grant`` "
            "verbs are accepted and processed. When omitted (default), "
            "elevation verbs return a SEC-002 error — deliberate friction "
            "for sensitive surface area."
        ),
    )
    serve_parser.add_argument(
        "--i-accept-unauthenticated-public-bind",
        dest="i_accept_unauthenticated_public_bind",
        action="store_true",
        default=False,
        help=(
            "When security.inbound.mode = none AND --host is a non-loopback "
            "address, this flag is REQUIRED to allow the bind. "
            "Its verbosity is intentional: it must be visible in process "
            "listings and runbooks. "
            "Silently ignored when mode != none. "
            "Step 6a: AUTH-NONE-PUBLIC-BIND guard."
        ),
    )
    serve_parser.add_argument(
        "--inbound-config",
        dest="inbound_config",
        metavar="PATH",
        default=None,
        help=(
            "Path to a YAML file whose contents override "
            "security.inbound from the manifest. "
            "The file MUST have the same shape as the manifest's "
            "security.inbound block. Manifest is the primary source; "
            "this flag is for local dev/test overrides only. "
            "Step 7: inbound credential verification config. "
            "Only used with --openapi."
        ),
    )
    serve_parser.add_argument(
        "--accept-mtls-header-fallback",
        dest="accept_mtls_header_fallback",
        action="store_true",
        default=False,
        help=(
            "When set, accept the mTLS client-certificate subject DN from the "
            "configured header (default: X-Client-Cert-Subject) for requests "
            "from trusted upstream proxies. "
            "REQUIRES --trusted-proxy-cidr to specify which proxies are trusted. "
            "Overrides security.inbound.accept_header_fallback in the manifest. "
            "Step 8: mTLS header-fallback hardening."
        ),
    )
    serve_parser.add_argument(
        "--trusted-proxy-cidr",
        dest="trusted_proxy_cidr",
        metavar="CIDR",
        action="append",
        default=None,
        help=(
            "CIDR block of trusted upstream proxy IPs for mTLS header fallback. "
            "Repeatable: --trusted-proxy-cidr 10.0.0.0/8 --trusted-proxy-cidr 192.168.0.0/16. "
            "Overrides security.inbound.trusted_proxy_cidr in the manifest. "
            "Required when --accept-mtls-header-fallback is set. "
            "Step 8: mTLS header-fallback hardening."
        ),
    )
    serve_parser.add_argument(
        "--dry-run",
        dest="dry_run",
        action="store_true",
        default=False,
        help=(
            "Load manifest + registry + rules + inbound config, validate "
            "everything, print one structured line per check, then exit "
            "0 (all PASS) or 1 (any FAIL). No port bind. "
            "Mutually exclusive with --print-effective-config. "
            "Step 11: server diagnostics."
        ),
    )
    serve_parser.add_argument(
        "--print-effective-config",
        dest="print_effective_config",
        action="store_true",
        default=False,
        help=(
            "Run the full config resolution (same as --dry-run) but dump "
            "the post-merge effective config as YAML to stdout instead of "
            "pass/fail lines. Exits 0 unless the config is unparseable. "
            "Redacts secret values — only secret_ref strings are emitted. "
            "Mutually exclusive with --dry-run. "
            "Step 11: server diagnostics."
        ),
    )
    serve_parser.set_defaults(func=_dispatch)


def _dispatch(args: argparse.Namespace) -> int:  # pragma: no cover — asyncio glue
    """Sync entry point that argparse calls; bridges to the appropriate runner.

    The openapi path is dispatched synchronously because uvicorn manages
    its own event loop; wrapping it in ``asyncio.run`` would nest two
    loops and crash on Python 3.13 (``RuntimeError: asyncio.run() cannot
    be called from a running event loop``). The CLI single-shot path
    remains async per Phase 4 (stdin read via ``asyncio.to_thread``).
    """
    dry_run = getattr(args, "dry_run", False)
    print_effective = getattr(args, "print_effective_config", False)
    if dry_run and print_effective:
        print(
            "fone serve: --dry-run and --print-effective-config are mutually exclusive.",
            file=sys.stderr,
        )
        return 2
    if dry_run:
        return asyncio.run(_serve_dry_run(args))
    if print_effective:
        return asyncio.run(_serve_print_effective_config(args))
    if getattr(args, "openapi", False):
        return _serve_openapi(args, Path(args.manifest))
    return asyncio.run(serve(args))


# ---------------------------------------------------------------------------
# Shared config-resolution result (Step 11)
# ---------------------------------------------------------------------------


@dataclass
class _ResolvedServeConfig:
    """Resolved server configuration produced by ``_resolve_openapi_config``.

    Used by ``--dry-run`` and ``--print-effective-config`` (both call the
    same resolution path; only the output differs).

    Fields follow the ``resolved:`` YAML structure defined in the plan's
    §11 Deliverable B output specification.
    """

    # Source paths (may be None when defaulted or ephemeral).
    manifest_path: Path
    inbound_config_path: str | None
    principals_file: str
    rules_file: str
    server_secret_source: str  # "env:VAR", "file:PATH", "ephemeral", "not-resolved"

    # Resolved counts.
    principals_count: int
    rules_count: int

    # Resolved session store.
    session_store_type: str  # "memory" or "sqlite"
    session_store_secret_resolved: bool

    # Resolved inbound mode.
    inbound_mode: str  # e.g. "oauth2", "api_key", "mtls", "none", "bearer_token"

    # Resolved JWKS (oauth2 mode only).
    jwks_url: str | None
    jwks_pin: str | None

    # Resolved mTLS fallback.
    mtls_fallback_enabled: bool
    mtls_fallback_header: str
    mtls_fallback_cidr: list[str]

    # Resolved rate-limit.
    rate_limit_enabled: bool
    rate_limit_burst: int
    rate_limit_period_seconds: float
    rate_limit_max_ips: int

    # Resolved bind (openapi mode only).
    bind_host: str
    bind_port: int
    public_bind_accepted: bool

    # Allowed algorithms (oauth2 mode only; empty list when not applicable).
    allowed_algorithms: list[str] = field(default_factory=list)

    # Clock skew (seconds).
    clock_skew_seconds: int = 30

    # Mode=none anonymous principal id (only when inbound_mode == "none").
    anonymous_principal_id: str | None = None

    # Phase 13 — key-store checks.
    # channels_missing_keys: channel-ids with outbound.mode=private_key_jwt and no active key.
    channels_missing_keys: list[str] = field(default_factory=list)

    # Phase 13 — federated-trust checks.
    # channels_missing_federated_peers: channel-ids with inbound.federated=true and zero
    # federated_trust entries in the principal registry.
    channels_missing_federated_peers: list[str] = field(default_factory=list)

    # Phase 13 — boot banner per channel: list of (channel_id, secret_backend).
    private_key_jwt_channels: list[tuple[str, str]] = field(default_factory=list)

    # Phase 13 — federated trust list for --print-effective-config.
    # Each entry: {"issuer": ..., "jwks_url": ..., "jwks_pin_sha256_prefix": ...,
    #              "accepted_audiences": [...]}
    federated_trust_list: list[dict[str, object]] = field(default_factory=list)

    # Phase 13 — per-channel JWKS documents for --print-effective-config.
    # Dict: channel_id -> JWKS dict (only for channels with active/retiring keys
    # and outbound.jwks_publish == True).
    channel_jwks_documents: dict[str, dict[str, object]] = field(default_factory=dict)


async def _resolve_openapi_config(
    args: argparse.Namespace,
    manifest_path: Path,
) -> tuple[_ResolvedServeConfig, list[tuple[bool, str, str]]]:
    """Resolve the full server config without binding ports or starting uvicorn.

    Runs the same resolution steps as ``_serve_openapi`` but stops before
    calling ``build_openapi_app`` / ``OpenApiUvicornRunner``.  Used by
    ``--dry-run`` and ``--print-effective-config`` so the two diagnostic
    modes share one resolution code path.

    Returns:
        ``(config, checks)`` where ``checks`` is a list of
        ``(passed, label, detail)`` tuples — one per validation step.
        ``passed`` is True on success.  On hard errors (e.g. missing
        manifest), an exception is raised instead.

    Raises:
        ManifestLoadError, ValidationError: manifest load failed.
        ImportError: Phase 5 deps not available.
    """
    from pydantic import ValidationError as _VE

    from p3394.adapters.openapi.auth_rate_limit import AuthFailureRateLimitSpec
    from p3394.manifest import ManifestLoadError as _MLE
    from p3394.manifest import load_manifest as _lm

    checks: list[tuple[bool, str, str]] = []

    # ---- manifest --------------------------------------------------------
    try:
        manifest = _lm(manifest_path)
    except (_MLE, _VE) as exc:
        raise _MLE(manifest_path, str(exc)) from exc
    checks.append((True, "manifest", f"loaded from {manifest_path}"))

    # ---- inbound-config override (Step 7) --------------------------------
    inbound_config_path: str | None = getattr(args, "inbound_config", None)
    if inbound_config_path is not None:
        try:
            import yaml as _yaml

            from p3394.manifest.models import ChannelSecurityInbound as _CSI

            with open(inbound_config_path, encoding="utf-8") as _fh:
                _raw_inbound = _yaml.safe_load(_fh)
            if not isinstance(_raw_inbound, dict):
                checks.append(
                    (
                        False,
                        "inbound-config",
                        f"file must be a YAML mapping, got {type(_raw_inbound).__name__}",
                    )
                )
                raise ValueError(f"inbound-config {inbound_config_path!r}: not a mapping")
            _override_inbound = _CSI(**_raw_inbound)
            for ch in manifest.channels:
                if str(ch.channel) == "openapi":
                    if ch.security is None:
                        from p3394.manifest.models import ChannelSecurity as _CS

                        object.__setattr__(ch, "security", _CS(inbound=_override_inbound))
                    else:
                        object.__setattr__(ch.security, "inbound", _override_inbound)
                    break
            checks.append((True, "inbound-config", f"loaded from {inbound_config_path}"))
        except ValueError:
            raise
        except Exception as exc:  # noqa: BLE001
            checks.append((False, "inbound-config", str(exc)))
            raise ValueError(str(exc)) from exc
    else:
        checks.append((True, "inbound-config", "not set (using manifest values)"))

    # ---- detect mode --------------------------------------------------------
    inbound_mode = _get_openapi_inbound_mode(manifest) or "bearer_token"
    mode_is_none = inbound_mode == "none"

    # ---- public-bind guard (mode=none) ------------------------------------
    host = getattr(args, "host", "127.0.0.1")
    accept_public = getattr(args, "i_accept_unauthenticated_public_bind", False)
    if mode_is_none and not _is_loopback_or_unix(host):
        if not accept_public:
            checks.append(
                (
                    False,
                    "public-bind",
                    f"AUTH-NONE-PUBLIC-BIND: mode=none and host={host!r} is not loopback",
                )
            )
        else:
            checks.append((True, "public-bind", f"AUTH-NONE-PUBLIC-BIND-ACCEPTED: host={host!r}"))
    else:
        checks.append((True, "public-bind", f"{host} (loopback or auth-required)"))

    # ---- anonymous principal (mode=none) ----------------------------------
    anonymous_principal_id: str | None = None
    if mode_is_none:
        anon_spec = _get_anonymous_principal_spec(manifest)
        if anon_spec is None:
            checks.append(
                (
                    False,
                    "anonymous-principal",
                    "AUTH-NONE-MISSING-PRINCIPAL: mode=none but anonymous_principal not set",
                )
            )
        else:
            anonymous_principal_id = anon_spec.principal_id()
            checks.append((True, "anonymous-principal", f"id={anonymous_principal_id}"))

    # ---- registry / rules --------------------------------------------------
    principals_count: int = 0
    rules_count: int = 0
    principals_file_str: str = "~/.p3394/principals.yaml (default)"
    rules_file_str: str = "~/.p3394/relationships.yaml (default)"

    if mode_is_none:
        # mode=none: empty registry/rules are allowed.
        checks.append((True, "registry", "mode=none (file-backed checks waived)"))
        checks.append((True, "rules", "mode=none (file-backed checks waived)"))
    elif getattr(args, "registry", None) is not None:
        # custom --registry: we don't load it (it's arbitrary code), just report.
        checks.append((True, "registry", f"custom --registry={args.registry}"))
        # Still need to load rules.
        from p3394.security.file_mode import FileModeError as _FMErrDry
        from p3394.security.relationship_rules import (
            FileRelationshipMappingRules as _FRMRDry,
        )
        from p3394.security.relationship_rules import (
            RelationshipRulesError as _RRErrDry,
        )

        rules_path_dry = Path(args.rules_file) if getattr(args, "rules_file", None) else None
        try:
            _dry_rules = _FRMRDry(path=rules_path_dry)
            rules_count = _dry_rules.rule_count
            rules_file_str = str(_dry_rules.source_path)
            if rules_count == 0:
                checks.append((False, "rules", f"BOOT-RULES-EMPTY: 0 rules at {rules_file_str}"))
            else:
                checks.append((True, "rules", f"{rules_count} rules at {rules_file_str}"))
        except (_FMErrDry, _RRErrDry) as exc:
            checks.append((False, "rules", str(exc)))
    else:
        from p3394.security.file_mode import FileModeError as _FMErrDry2
        from p3394.security.principal_store import (
            FilePrincipalMappingRegistry as _FPMRDry,
        )
        from p3394.security.principal_store import (
            PrincipalStoreError as _PSErrDry,
        )
        from p3394.security.relationship_rules import (
            FileRelationshipMappingRules as _FRMRDry2,
        )
        from p3394.security.relationship_rules import (
            RelationshipRulesError as _RRErrDry2,
        )

        principals_path_dry = (
            Path(args.principals_file) if getattr(args, "principals_file", None) else None
        )
        try:
            _dry_reg = _FPMRDry(path=principals_path_dry)
            principals_count = _dry_reg.entry_count
            principals_file_str = str(_dry_reg.source_path)
            if principals_count == 0:
                checks.append(
                    (
                        False,
                        "registry",
                        f"BOOT-PRINCIPALS-EMPTY: 0 principals at {principals_file_str}",
                    )
                )
            else:
                checks.append(
                    (
                        True,
                        "registry",
                        f"{principals_count} principals at {principals_file_str}",
                    )
                )
        except (_FMErrDry2, _PSErrDry) as exc:
            checks.append((False, "registry", str(exc)))

        rules_path_dry2 = Path(args.rules_file) if getattr(args, "rules_file", None) else None
        try:
            _dry_rules2 = _FRMRDry2(path=rules_path_dry2)
            rules_count = _dry_rules2.rule_count
            rules_file_str = str(_dry_rules2.source_path)
            if rules_count == 0:
                checks.append((False, "rules", f"BOOT-RULES-EMPTY: 0 rules at {rules_file_str}"))
            else:
                checks.append((True, "rules", f"{rules_count} rules at {rules_file_str}"))
        except (_FMErrDry2, _RRErrDry2) as exc:
            checks.append((False, "rules", str(exc)))

    # ---- session store + secret -------------------------------------------
    from p3394.session.canonical_id import (
        SERVER_SECRET_ENV_VAR as _SRV_ENV,
    )
    from p3394.session.canonical_id import (
        SessionStoreSecretRequiredError as _SSRE,
    )

    session_store_arg: str | None = getattr(args, "session_store", None)
    server_secret_from_arg: str = getattr(args, "server_secret_from", "env")
    session_store_type: str = (
        "sqlite"
        if (session_store_arg is not None and session_store_arg.startswith("sqlite://"))
        else "memory"
    )
    session_store_secret_resolved: bool = True
    server_secret_source: str = "ephemeral"

    try:
        _store, _secret = _resolve_store_and_secret(session_store_arg, server_secret_from_arg)
        del _store, _secret  # not needed here

        # Determine the human-readable source label.
        import os as _os

        if server_secret_from_arg == "env":
            server_secret_source = f"env:{_SRV_ENV}" if _os.environ.get(_SRV_ENV) else "ephemeral"
        elif server_secret_from_arg.startswith("file:"):
            server_secret_source = server_secret_from_arg  # "file:PATH"
        else:
            server_secret_source = "ephemeral"

        if session_store_type == "sqlite":
            checks.append((True, "session-store", f"sqlite at {session_store_arg}"))
        else:
            checks.append((True, "session-store", "in-memory (ephemeral)"))
    except _SSRE as exc:
        session_store_secret_resolved = False
        server_secret_source = "not-resolved"
        checks.append((False, "session-store", f"STO-100-E: {exc}"))

    # ---- inbound mode -------------------------------------------------------
    checks.append((True, "inbound-mode", inbound_mode))

    # ---- JWKS (oauth2) -------------------------------------------------------
    jwks_url: str | None = None
    jwks_pin: str | None = None
    for _ch in manifest.channels:
        if str(_ch.channel) == "openapi" and _ch.security and _ch.security.inbound:
            _ic = _ch.security.inbound
            jwks_url = _ic.jwks_url
            jwks_pin = _ic.jwks_pin_sha256
            break

    if inbound_mode == "oauth2" and jwks_url is not None:
        checks.append((True, "inbound-jwks", f"url={jwks_url} pin={jwks_pin or '(not pinned)'}"))
    elif inbound_mode == "oauth2":
        checks.append((True, "inbound-jwks", "static-key mode (no JWKS URL)"))
    else:
        checks.append((True, "inbound-jwks", "not applicable"))

    # ---- mTLS fallback -------------------------------------------------------
    cli_accept_mtls: bool = getattr(args, "accept_mtls_header_fallback", False)
    cli_cidr: list[str] | None = getattr(args, "trusted_proxy_cidr", None)
    eff_mtls_fallback = cli_accept_mtls
    eff_mtls_cidr: list[str] = cli_cidr if cli_cidr else []
    eff_mtls_header = "X-Client-Cert-Subject"
    for _ch in manifest.channels:
        if str(_ch.channel) == "openapi" and _ch.security and _ch.security.inbound:
            _ic = _ch.security.inbound
            if not cli_accept_mtls:
                eff_mtls_fallback = _ic.accept_header_fallback
            if not cli_cidr and _ic.trusted_proxy_cidr:
                eff_mtls_cidr = list(_ic.trusted_proxy_cidr)
            eff_mtls_header = _ic.mtls_subject_dn_header
            break

    if eff_mtls_fallback and not eff_mtls_cidr:
        checks.append(
            (
                False,
                "mtls-fallback",
                "MTLS-HEADER-FALLBACK-NEEDS-CIDR: fallback enabled but no CIDR configured",
            )
        )
    elif eff_mtls_fallback:
        checks.append(
            (
                True,
                "mtls-fallback",
                f"enabled: header={eff_mtls_header} cidr={eff_mtls_cidr}",
            )
        )
    else:
        checks.append((True, "mtls-fallback", "disabled"))

    # ---- rate-limit -----------------------------------------------------------
    rl_spec = AuthFailureRateLimitSpec()
    if manifest.constraints and manifest.constraints.rate_limit_unauthenticated:
        m = manifest.constraints.rate_limit_unauthenticated
        rl_spec = AuthFailureRateLimitSpec(
            burst_capacity=m.burst_capacity,
            refill_period_seconds=m.refill_period_seconds,
            max_tracked_ips=m.max_tracked_ips,
            enabled=m.enabled,
        )
    if rl_spec.enabled:
        checks.append(
            (
                True,
                "rate-limit",
                f"{rl_spec.burst_capacity} fails / {rl_spec.refill_period_seconds}s, "
                f"max {rl_spec.max_tracked_ips} IPs",
            )
        )
    else:
        checks.append((True, "rate-limit", "disabled"))

    # ---- allowed algorithms --------------------------------------------------
    allowed_algorithms: list[str] = ["RS256", "ES256"]
    clock_skew: int = 30
    for _ch in manifest.channels:
        if str(_ch.channel) == "openapi" and _ch.security and _ch.security.inbound:
            _ic = _ch.security.inbound
            if _ic.allowed_algorithms:
                allowed_algorithms = list(_ic.allowed_algorithms)
            if _ic.clock_skew_seconds is not None:
                clock_skew = _ic.clock_skew_seconds
            break

    # ---- Phase 13: key-store checks (KEYS-MISSING) -------------------------
    # For every channel with outbound.mode = private_key_jwt, check that the
    # key store has at least one active key. These checks run regardless of
    # mode_is_none (the key store is independent of inbound auth mode).
    from p3394.keys.errors import KeysChannelNotFoundError as _KCNFErr
    from p3394.keys.errors import KeysMissingError as _KMErr
    from p3394.keys.store import active_key_for_channel as _active_key

    channels_missing_keys: list[str] = []
    private_key_jwt_channels: list[tuple[str, str]] = []  # (channel_id, secret_backend)
    for _ch in manifest.channels:
        if str(_ch.channel) != "openapi":
            continue
        _outbound_mode = (
            str(_ch.security.outbound.mode)
            if _ch.security and _ch.security.outbound and _ch.security.outbound.mode
            else None
        )
        if _outbound_mode != "private_key_jwt":
            continue
        _cid = _ch.id
        try:
            _active = _active_key(_cid)
            private_key_jwt_channels.append((_cid, str(_active.secret_backend)))
            checks.append((
                True,
                f"keys[{_cid}]",
                f"active kid={_active.kid[:8]}... backend={_active.secret_backend}",
            ))
        except _KCNFErr:
            channels_missing_keys.append(_cid)
            checks.append((
                False,
                f"keys[{_cid}]",
                f"KEYS-MISSING: no key index for channel '{_cid}' "
                f"— run 'fone keys generate {_cid}'",
            ))
        except _KMErr:
            channels_missing_keys.append(_cid)
            checks.append((
                False,
                f"keys[{_cid}]",
                f"KEYS-MISSING: no active key for channel '{_cid}' "
                f"— run 'fone keys generate {_cid}' or 'fone keys rotate {_cid}'",
            ))

    # ---- Phase 13: federated-peer checks (FEDERATED-NO-PEERS) -------------
    # For every channel with inbound.federated = True, the principal registry
    # MUST have at least one entry with federated_trust set.
    from p3394.security.principal_store import list_entries as _list_principals

    channels_missing_federated_peers: list[str] = []
    federated_trust_list: list[dict[str, object]] = []
    channel_jwks_documents: dict[str, dict[str, object]] = []  # type: ignore[assignment]

    # Load entries once (best-effort — skip if file is absent).
    _principals_path_p13 = (
        Path(args.principals_file) if getattr(args, "principals_file", None) else None
    )
    try:
        _all_entries = _list_principals(path=_principals_path_p13)
    except Exception:  # noqa: BLE001 — file absent or unreadable; non-fatal for Phase 13 checks
        _all_entries = []

    _federated_entries = [e for e in _all_entries if e.federated_trust is not None]

    for _ch in manifest.channels:
        if str(_ch.channel) != "openapi":
            continue
        _inbound_sec = _ch.security.inbound if _ch.security else None
        if _inbound_sec is None or not _inbound_sec.federated:
            continue
        _cid = _ch.id
        # Count federated_trust entries whose accepted_audiences include this channel.
        _ch_peers = [
            e for e in _federated_entries
            if _cid in (e.federated_trust.accepted_audiences if e.federated_trust else [])
        ]
        if not _ch_peers:
            channels_missing_federated_peers.append(_cid)
            checks.append(
                (
                    False,
                    f"federated[{_cid}]",
                    f"FEDERATED-NO-PEERS: channel '{_cid}' has inbound.federated=true "
                    f"but no principal registry entry has federated_trust "
                    f"with accepted_audiences including '{_cid}'",
                )
            )
        else:
            checks.append(
                (
                    True,
                    f"federated[{_cid}]",
                    f"{len(_ch_peers)} federated peer(s) registered for channel '{_cid}'",
                )
            )

    # Build federated trust list for --print-effective-config.
    for _entry in _federated_entries:
        _ft = _entry.federated_trust
        if _ft is None:
            continue
        _pin_prefix = _ft.jwks_pin_sha256[:8] if _ft.jwks_pin_sha256 else "(none)"
        federated_trust_list.append({
            "issuer": _ft.effective_issuer(_entry.channel_unique_id),
            "jwks_url": _ft.jwks_url,
            "jwks_pin_sha256_prefix": f"{_pin_prefix}...",
            "accepted_audiences": list(_ft.accepted_audiences),
        })

    # ---- Phase 13: JWKS documents for --print-effective-config -------------
    from p3394.keys.store import export_jwks as _export_jwks

    _channel_jwks: dict[str, dict[str, object]] = {}
    for _ch in manifest.channels:
        if str(_ch.channel) != "openapi":
            continue
        _outbound = _ch.security.outbound if _ch.security else None
        if _outbound is None:
            continue
        _pub = _outbound.jwks_publish
        _mode_str = str(_outbound.mode) if _outbound.mode else None
        # Include JWKS when jwks_publish=True or when mode=private_key_jwt.
        if not _pub and _mode_str != "private_key_jwt":
            continue
        _cid = _ch.id
        try:
            _jwks = _export_jwks(_cid, include_retiring=True)
            if _jwks.get("keys"):
                _channel_jwks[_cid] = _jwks
        except Exception:  # noqa: BLE001 — key store absent; skip gracefully
            pass
    channel_jwks_documents = _channel_jwks

    # ---- build result --------------------------------------------------------
    bind_port: int = getattr(args, "port", 8000)
    config = _ResolvedServeConfig(
        manifest_path=manifest_path,
        inbound_config_path=inbound_config_path,
        principals_file=principals_file_str,
        rules_file=rules_file_str,
        server_secret_source=server_secret_source,
        principals_count=principals_count,
        rules_count=rules_count,
        session_store_type=session_store_type,
        session_store_secret_resolved=session_store_secret_resolved,
        inbound_mode=inbound_mode,
        jwks_url=jwks_url,
        jwks_pin=jwks_pin,
        mtls_fallback_enabled=eff_mtls_fallback,
        mtls_fallback_header=eff_mtls_header,
        mtls_fallback_cidr=eff_mtls_cidr,
        rate_limit_enabled=rl_spec.enabled,
        rate_limit_burst=rl_spec.burst_capacity,
        rate_limit_period_seconds=rl_spec.refill_period_seconds,
        rate_limit_max_ips=rl_spec.max_tracked_ips,
        bind_host=host,
        bind_port=bind_port,
        public_bind_accepted=accept_public,
        allowed_algorithms=allowed_algorithms,
        clock_skew_seconds=clock_skew,
        anonymous_principal_id=anonymous_principal_id,
        channels_missing_keys=channels_missing_keys,
        channels_missing_federated_peers=channels_missing_federated_peers,
        private_key_jwt_channels=private_key_jwt_channels,
        federated_trust_list=federated_trust_list,
        channel_jwks_documents=channel_jwks_documents,
    )
    return config, checks


# ---------------------------------------------------------------------------
# --dry-run (Step 11 Deliverable A)
# ---------------------------------------------------------------------------


async def _serve_dry_run(args: argparse.Namespace) -> int:
    """Run the full config resolution, print one structured check line per test.

    Output goes to stdout (pipeable/greppable). Errors during resolution
    go to stderr.  Exit 0 if all checks PASS, 1 if any FAIL.

    Phase 13 additions (items 12):
      - KEYS-MISSING check (via _resolve_openapi_config).
      - FEDERATED-NO-PEERS check (via _resolve_openapi_config).
      - Per federated_trust.jwks_url: fetch, parse JSON, validate document-hash pin.
        Each peer is reported individually (pass/fail + issuer + status).

    Plan: plan/phase-m-auth-uplift.md §"Server-side uplift" §7 Step 11 Deliverable A.
    Plan: plan/phase-13-asymmetric-keys.md §"Server diagnostics extensions" (item 12).
    """
    manifest_path = Path(args.manifest)

    try:
        _config, checks = await _resolve_openapi_config(args, manifest_path)
    except (ManifestLoadError, ValueError) as exc:
        print(f"[FAIL] manifest: {exc}", file=sys.stderr)
        print("1/1 checks passed (0 failed) — error loading manifest", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"fone serve --dry-run: resolution error: {exc}", file=sys.stderr)
        return 1

    # ---- Phase 13: per-peer JWKS URL fetch + pin validation ----------------
    # Fetch each federated_trust.jwks_url synchronously (5s timeout per peer).
    # This validates reachability, valid JSON, and document-hash pin match.
    # Failure is reported but does NOT prevent the other checks from running.
    if _config.federated_trust_list:
        import hashlib as _hashlib
        import json as _json

        import httpx as _httpx

        from p3394.security.principal_store import list_entries as _list_peers_dry

        _principals_path_dry = (
            Path(args.principals_file) if getattr(args, "principals_file", None) else None
        )
        try:
            _all_entries_dry = _list_peers_dry(path=_principals_path_dry)
        except Exception:  # noqa: BLE001
            _all_entries_dry = []

        _PEER_TIMEOUT = 5.0  # seconds; short per-peer timeout for dry-run

        for _entry_dry in _all_entries_dry:
            _ft_dry = _entry_dry.federated_trust
            if _ft_dry is None:
                continue
            _iss_dry = _ft_dry.effective_issuer(_entry_dry.channel_unique_id)
            _url_dry = _ft_dry.jwks_url
            _pin_dry = _ft_dry.jwks_pin_sha256

            _label_dry = f"federated-peer[{_iss_dry}]"
            try:
                async with _httpx.AsyncClient(verify=True, timeout=_PEER_TIMEOUT) as _hc:
                    _resp_dry = await _hc.get(_url_dry)
                if _resp_dry.status_code != 200:
                    checks.append(
                        (
                            False,
                            _label_dry,
                            f"JWKS-FETCH-FAIL: {_url_dry} returned HTTP {_resp_dry.status_code}",
                        )
                    )
                    continue

                _body_dry = _resp_dry.content
                # Validate JSON parse.
                try:
                    _json.loads(_body_dry)
                except Exception as _je:
                    checks.append(
                        (
                            False,
                            _label_dry,
                            f"JWKS-PARSE-FAIL: {_url_dry} returned invalid JSON: {_je}",
                        )
                    )
                    continue

                # Validate document-hash pin.
                _served_hash = _hashlib.sha256(_body_dry).hexdigest().lower()
                _expected_pin = _pin_dry.lower() if _pin_dry else None
                if _expected_pin and _served_hash != _expected_pin:
                    # Per logging hygiene: served hash is DEBUG-only; only prefix in output.
                    checks.append(
                        (
                            False,
                            _label_dry,
                            f"PIN-MISMATCH: {_url_dry} document hash does not match pin "
                            f"(expected prefix={_expected_pin[:8]}...)",
                        )
                    )
                    continue

                checks.append(
                    (
                        True,
                        _label_dry,
                        f"jwks_url={_url_dry} reachable, JSON valid, pin OK",
                    )
                )
            except Exception as _fetch_exc:  # noqa: BLE001
                checks.append(
                    (
                        False,
                        _label_dry,
                        f"JWKS-FETCH-FAIL: {_url_dry} — {_fetch_exc}",
                    )
                )

    pass_count = sum(1 for ok, _, _ in checks if ok)
    fail_count = len(checks) - pass_count

    for ok, label, detail in checks:
        tag = "[PASS]" if ok else "[FAIL]"
        print(f"{tag} {label}: {detail}")

    total = len(checks)
    if fail_count == 0:
        print(f"{total}/{total} checks passed")
    else:
        print(f"{pass_count}/{total} checks passed ({fail_count} failed)")

    return 0 if fail_count == 0 else 1


# ---------------------------------------------------------------------------
# --print-effective-config (Step 11 Deliverable B)
# ---------------------------------------------------------------------------


async def _serve_print_effective_config(args: argparse.Namespace) -> int:
    """Run the full config resolution and dump as YAML to stdout.

    Secret values are NEVER included — only secret_ref strings (e.g.
    ``env:P3394_SERVER_SECRET``) are emitted.  Exit 0 unless the config
    cannot be resolved (then 1 with error on stderr).

    Plan: plan/phase-m-auth-uplift.md §"Server-side uplift" §7 Step 11 Deliverable B.
    """
    import yaml as _yaml

    manifest_path = Path(args.manifest)

    try:
        config, _checks = await _resolve_openapi_config(args, manifest_path)
    except (ManifestLoadError, ValueError) as exc:
        print(f"fone serve --print-effective-config: cannot load manifest: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"fone serve --print-effective-config: resolution error: {exc}", file=sys.stderr)
        return 1

    doc: dict[str, object] = {
        "sources": {
            "manifest": str(config.manifest_path.resolve()),
            "inbound_config": config.inbound_config_path,
            "principals_file": config.principals_file,
            "rules_file": config.rules_file,
            # server_secret_source is a ref string (env:VAR, file:PATH, ephemeral).
            # It never contains the resolved secret value.
            "server_secret_source": config.server_secret_source,
        },
        "resolved": {
            "security": {
                "inbound": {
                    "mode": config.inbound_mode,
                    "jwks_url": config.jwks_url,
                    "jwks_pin_sha256": config.jwks_pin,
                    "allowed_algorithms": config.allowed_algorithms,
                    "clock_skew_seconds": config.clock_skew_seconds,
                    "mtls_header_fallback": {
                        "enabled": config.mtls_fallback_enabled,
                        "header": config.mtls_fallback_header,
                        "trusted_proxy_cidr": config.mtls_fallback_cidr,
                    },
                    **(
                        {"anonymous_principal": config.anonymous_principal_id}
                        if config.anonymous_principal_id
                        else {}
                    ),
                    # Phase 13: federated trust list.
                    # pin hashes are redacted to first-8-chars per §"Logging hygiene"
                    # precedent (public keys and kids are loggable; full pins are not).
                    **(
                        {"federated_trust": config.federated_trust_list}
                        if config.federated_trust_list
                        else {}
                    ),
                },
                # Phase 13: outbound JWKS documents per channel.
                # Only included for channels with jwks_publish=True or active/retiring keys.
                "outbound": {
                    "channels": [
                        {
                            "channel_id": _cid,
                            "jwks": _jwks_doc,
                        }
                        for _cid, _jwks_doc in (config.channel_jwks_documents or {}).items()
                    ],
                },
            },
            "constraints": {
                "rate_limit_unauthenticated": {
                    "enabled": config.rate_limit_enabled,
                    "burst_capacity": config.rate_limit_burst,
                    "refill_period_seconds": config.rate_limit_period_seconds,
                    "max_tracked_ips": config.rate_limit_max_ips,
                },
            },
            "session": {
                "store": config.session_store_type,
                "secret_resolved": config.session_store_secret_resolved,
            },
            "bind": {
                "host": config.bind_host,
                "port": config.bind_port,
                "public_bind_accepted": config.public_bind_accepted,
            },
        },
    }

    print(_yaml.dump(doc, default_flow_style=False, sort_keys=False), end="")
    return 0


# ---------------------------------------------------------------------------
# serve()
# ---------------------------------------------------------------------------


async def serve(args: argparse.Namespace) -> int:
    """Load a manifest, build the CLI adapter, drive one inbound, exit.

    When ``args.openapi`` is True, builds the OpenAPI FastAPI app and runs
    it under uvicorn instead of the CLI single-shot loop.

    Returns:
        0 on delivered / clean shutdown, 1 on errored, 2 on I/O failure.
    """
    manifest_path = Path(args.manifest)

    # --openapi mode: dispatched synchronously by _dispatch (uvicorn
    # manages its own event loop). Defensive branch in case a custom
    # caller invokes serve() directly with args.openapi == True.
    if getattr(args, "openapi", False):  # pragma: no cover — _dispatch routes around
        return _serve_openapi(args, manifest_path)

    # Load manifest (I/O / parse failure → exit 2).
    try:
        manifest = load_manifest(manifest_path)
    except (ManifestLoadError, ValidationError) as exc:
        print(f"fone serve: cannot load manifest: {exc}", file=sys.stderr)
        return 2

    # Resolve the principal-mapping-registry. Lazy import of cli_adapter
    # so a Phase 4.2-not-yet-landed build still parses serve_cmd.
    try:
        from p3394.adapters.cli_adapter import CliChannelAdapter
    except ImportError as exc:  # pragma: no cover — gated by 4.2 landing
        print(
            f"fone serve: CliChannelAdapter not yet available: {exc}",
            file=sys.stderr,
        )
        return 2

    from p3394.adapters.router import HandleMessageRouter
    from p3394.session.bootstrap import RealSessionBootstrap
    from p3394.session.budget import BudgetInheritanceResolverImpl
    from p3394.session.canonical_id import derive_canonical_session_id
    from p3394.session.cascade import LifecycleCascadeOrchestrator
    from p3394.session.dispatcher import RealSessionManagementHandler
    from p3394.session.elevation import ElevationRuntime
    from p3394.session.lifecycle import LifecycleStateMachine
    from p3394.session.passed_variables import PassedVariablesMaterializer

    # --- Mode=none detection (Step 6a) ---
    # CLI channel does not support mode=none (it uses implicit OS-user trust).
    # Boot-abort and mode=none logic apply only to the OpenAPI path.
    # The CLI serve path always uses the file-backed registry/rules and aborts
    # on empty when not in mode=none (mode=none is not applicable to CLI channel).

    # Build the principal registry.
    # Priority: --registry (dotted-path escape hatch) > file-backed default.
    if args.registry is not None:
        try:
            registry = _load_registry_factory(args.registry)
        except (ValueError, ImportError, AttributeError) as exc:
            print(f"fone serve: --registry resolution failed: {exc}", file=sys.stderr)
            return 2
        # Log a banner so operators can spot unexpected dotted-path loads.
        print(
            f"fone serve: principals: loaded from custom registry "
            f"'{args.registry}' (dotted-path escape hatch).",
            file=sys.stderr,
        )
    else:
        from p3394.security.file_mode import FileModeError
        from p3394.security.principal_store import FilePrincipalMappingRegistry, PrincipalStoreError

        principals_path = (
            Path(args.principals_file) if getattr(args, "principals_file", None) else None
        )
        try:
            file_registry = FilePrincipalMappingRegistry(path=principals_path)
        except (FileModeError, PrincipalStoreError) as exc:
            print(f"fone serve: {exc}", file=sys.stderr)
            return 2
        if not args.quiet:
            print(
                f"principals: file={file_registry.source_path} "
                f"entries={file_registry.entry_count}",
                file=sys.stderr,
            )
        # Step 6: Boot-abort on empty registry (CLI channel — no mode=none escape).
        if file_registry.entry_count == 0 and args.registry is None:
            print(
                f"BOOT-PRINCIPALS-EMPTY: principal registry at "
                f"{file_registry.source_path} has 0 entries. "
                "fone serve refuses to start with an empty principal registry. "
                "Run 'fone principals add ...' to populate it.",
                file=sys.stderr,
            )
            return 2
        registry = file_registry

    # Build the relationship-mapping rules.
    from p3394.security.file_mode import FileModeError as _FileModeError
    from p3394.security.relationship_rules import (
        FileRelationshipMappingRules,
        RelationshipRulesError,
    )

    rules_path = Path(args.rules_file) if getattr(args, "rules_file", None) else None
    try:
        file_rules = FileRelationshipMappingRules(path=rules_path)
    except (_FileModeError, RelationshipRulesError) as exc:
        print(f"fone serve: {exc}", file=sys.stderr)
        return 2
    if not args.quiet:
        print(
            f"relationships: file={file_rules.source_path} " f"rules={file_rules.rule_count}",
            file=sys.stderr,
        )
    # Step 6: Boot-abort on empty rules (CLI channel — no mode=none escape).
    if file_rules.rule_count == 0 and args.registry is None:
        print(
            f"BOOT-RULES-EMPTY: relationship rules file at "
            f"{file_rules.source_path} has 0 rules. "
            "fone serve refuses to start with an empty relationship-rules file. "
            "Run 'fone relationships add ...' to populate it, "
            "or set security.inbound.mode = none in your manifest for unauthenticated mode.",
            file=sys.stderr,
        )
        return 2
    relationship_rules = file_rules

    # Wire the real session_management handler (plan A9 / A14 / A18 + Phase 7 §6).
    # Resolve --session-store and --server-secret-from flags.
    from p3394.session.canonical_id import SessionStoreSecretRequiredError

    session_store_arg: str | None = getattr(args, "session_store", None)
    server_secret_from_arg: str = getattr(args, "server_secret_from", "env")
    try:
        store, server_secret = _resolve_store_and_secret(session_store_arg, server_secret_from_arg)
    except SessionStoreSecretRequiredError as exc:
        print(f"fone serve: {exc}", file=sys.stderr)
        return 2
    lifecycle_machine = LifecycleStateMachine()

    def _canonical_id_factory(principal_id: str, channel_sig: str, nonce: str) -> str:
        return derive_canonical_session_id(
            server_secret=server_secret,
            principal_id=principal_id,
            channel_signature=channel_sig,
            nonce=nonce,
        )

    # Phase 7 dependencies (plan §6 post-merge item #2).
    # 1. cascade_orchestrator: best-effort lifecycle cascade to child sessions.
    #    Uses _NullOutboundDispatcher — returns None for all dispatches so the
    #    orchestrator records aborted_on_loss audit entries (plan A19).
    cascade_orchestrator = LifecycleCascadeOrchestrator(
        store=store,
        outbound_dispatcher=_NullOutboundDispatcher(),
    )
    # 2. budget_resolver: stateless; resolves per-call effective budget ceilings.
    budget_resolver = BudgetInheritanceResolverImpl()
    # 3. passed_variables_materializer: stateless; materializes passed_variables
    #    blocks into child context overlays at bootstrap time.
    passed_variables_materializer = PassedVariablesMaterializer()
    # 4. elevation_runtime: gated by --enable-elevation (plan A18).
    #    When flag is absent, elevation verbs return a SEC-002 error (already
    #    implemented in the dispatcher's _handle_elevation_* methods).
    elevation_runtime: ElevationRuntime | None = None
    if getattr(args, "enable_elevation", False):
        elevation_runtime = ElevationRuntime(store=store)

    bootstrap = RealSessionBootstrap(
        store=store,
        canonical_id_factory=_canonical_id_factory,
        lifecycle_machine=lifecycle_machine,
        resource_resolver=_NullResourceResolver(),
        passed_variables_materializer=passed_variables_materializer,
        budget_resolver=budget_resolver,
    )

    session_handler = RealSessionManagementHandler(
        store=store,
        bootstrap=bootstrap,
        lifecycle_machine=lifecycle_machine,
        principal_extractor=_NullPrincipalExtractor(),
        cascade_orchestrator=cascade_orchestrator,
        budget_resolver=budget_resolver,
        elevation_runtime=elevation_runtime,
    )

    class _PlaceholderHandleMessage:
        """Phase 4 placeholder — emits agent.error for any non-session inbound."""

        async def handle(
            self,
            envelope: UmfEnvelope,
            *,
            manifest: object,
        ) -> UmfEnvelope:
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

            del manifest
            violation = _SV(
                code="CLI-100-W",
                severity=_Sev.ERROR,
                message=(
                    "Phase 4 serve has no real handle_message handler wired; "
                    "use --registry plus a handler injection in Phase 6+."
                ),
                spec_citation="plan/phase-04-adapters-cli.md §5.2",
                json_pointer="/handle_message",
                reason_code=_RC.INTERNAL_ERROR,
            )
            return _vae(
                violation,
                message_id=f"serve-error:{envelope.message_id}",
                sender=envelope.recipient,
                recipient=envelope.sender,
                correlation_id=envelope.message_id,
            )

    router = HandleMessageRouter(
        session_management=session_handler,
        handle_message=_PlaceholderHandleMessage(),
        manifest=manifest,
    )

    # Construct the adapter. CLI-001 / CLI-002 surface as ValueError.
    # ``registry`` is typed as ``object`` because it may come from
    # ``_load_registry_factory`` (user-supplied dotted path); the adapter
    # accepts any structurally compatible PrincipalMappingRegistry.
    from typing import cast

    from p3394.adapters.protocols import PrincipalMappingRegistry

    try:
        adapter = CliChannelAdapter(
            manifest,
            principal_mapping_registry=cast(PrincipalMappingRegistry, registry),
            relationship_mapping_rules=relationship_rules,
            router=router,
        )
    except ValueError as exc:
        print(f"fone serve: adapter construction failed: {exc}", file=sys.stderr)
        return 1

    # Drive one inbound: read stdin, normalize, process.
    try:
        raw_input = await adapter.listen()
    except Exception as exc:  # pragma: no cover — I/O failure
        print(f"fone serve: stdin read failed: {exc}", file=sys.stderr)
        return 2

    result = await adapter.process_inbound(raw_input)

    if not args.quiet:
        if result.kind == "delivered":
            sys.stdout.write(
                f"DELIVERED message_type={result.envelope.message_type} "
                f"sender={result.envelope.sender} "
                f"canonical_session_id={result.envelope.canonical_session_id}\n"
            )
        else:
            sys.stdout.write(
                f"ERRORED violation={result.violation.code if result.violation else '<unknown>'} "
                f"message={result.violation.message if result.violation else '<unknown>'}\n"
            )

    return 0 if result.kind == "delivered" else 1


# ---------------------------------------------------------------------------
# OpenAPI serve mode (Phase 5 addition)
# ---------------------------------------------------------------------------


def _serve_openapi(args: argparse.Namespace, manifest_path: Path) -> int:
    """Build the OpenAPI FastAPI app and run it under uvicorn.

    Synchronous: uvicorn.run manages its own asyncio event loop;
    wrapping this in ``asyncio.run`` would nest two loops and crash
    on Python 3.13. ``_dispatch`` routes the ``--openapi`` branch
    here directly, bypassing the async ``serve()`` driver.

    Returns 0 on clean exit, 2 on construction failure.
    Plan: plan/phase-05-openapi.md §5.2, §3 A18.
    """
    # Late imports keep Phase 4 CLI functional even if Phase 5 deps aren't installed.
    try:
        from typing import cast

        from pydantic import ValidationError
        from starlette.requests import Request as _Request

        from p3394.adapters.openapi.app import OpenApiUvicornRunner, build_openapi_app
        from p3394.adapters.openapi.types import OpenApiAdapterConfig, TokenExtractionResult
        from p3394.adapters.protocols import PrincipalMappingRegistry
        from p3394.adapters.router import HandleMessageRouter
        from p3394.manifest import ManifestLoadError, load_manifest
        from p3394.security import (
            SecurityViolation as _SV,
        )
        from p3394.security import (
            ViolationSeverity as _Sev,
        )
        from p3394.security import (
            violation_to_agent_error as _vae,
        )
        from p3394.security.tokens import OAuth2Token
        from p3394.session.bootstrap import RealSessionBootstrap
        from p3394.session.budget import BudgetInheritanceResolverImpl
        from p3394.session.canonical_id import derive_canonical_session_id
        from p3394.session.cascade import LifecycleCascadeOrchestrator
        from p3394.session.dispatcher import RealSessionManagementHandler
        from p3394.session.elevation import ElevationRuntime
        from p3394.session.lifecycle import LifecycleStateMachine
        from p3394.session.passed_variables import PassedVariablesMaterializer
        from p3394.umf import ReasonCode as _RC

    except ImportError as exc:  # pragma: no cover — gated by Phase 5 landing
        print(
            f"fone serve --openapi: OpenAPI adapter not available: {exc}",
            file=sys.stderr,
        )
        return 2

    try:
        manifest = load_manifest(manifest_path)
    except (ManifestLoadError, ValidationError) as exc:
        print(f"fone serve --openapi: cannot load manifest: {exc}", file=sys.stderr)
        return 2

    # Detect inbound mode from manifest (Step 6a).
    inbound_mode = _get_openapi_inbound_mode(manifest)
    mode_is_none = inbound_mode == "none"

    # Step 6a: Public-bind guard for mode=none.
    host = getattr(args, "host", "127.0.0.1")
    accept_public = getattr(args, "i_accept_unauthenticated_public_bind", False)
    if mode_is_none and not _is_loopback_or_unix(host):
        if not accept_public:
            print(
                f"AUTH-NONE-PUBLIC-BIND: security.inbound.mode = none and "
                f"--host {host!r} is not a loopback address. "
                "Binding an unauthenticated server to a public interface is a "
                "security risk. Pass --i-accept-unauthenticated-public-bind to "
                "acknowledge this and proceed.",
                file=sys.stderr,
            )
            return 2
        # Accept flag supplied — log at WARNING (unsuppressable via sys.stderr).
        sys.stderr.write(
            f"AUTH-NONE-PUBLIC-BIND-ACCEPTED: binding unauthenticated server "
            f"to host {host!r}. All requests will be accepted without authentication.\n"
        )
        sys.stderr.flush()

    # Build the principal registry.
    # Priority (Step 6a): mode=none → anonymous registry (bypass file-backed).
    #                     --registry escape hatch > file-backed.
    # registry / relationship_rules are typed as object because the three branches
    # assign incompatible concrete types (anonymous, custom, file-backed).
    registry: object = None
    relationship_rules: object = None
    registry_loaded: bool = False
    oa_principals_count: int | None = None
    oa_rules_count: int | None = None
    if mode_is_none:
        # Step 6a: Retrieve anonymous_principal from manifest.
        anon_spec = _get_anonymous_principal_spec(manifest)
        if anon_spec is None:
            # Should not happen — manifest validation enforces this; defensive.
            print(
                "AUTH-NONE-MISSING-PRINCIPAL: security.inbound.mode = none but "
                "security.inbound.anonymous_principal is not set. "
                "Set person, org, and role in the manifest.",
                file=sys.stderr,
            )
            return 2
        anon_principal = ServicePrincipal(
            person=anon_spec.person, org=anon_spec.org, role=anon_spec.role
        )
        registry = _AnonymousPrincipalMappingRegistry(anon_principal)
        relationship_rules = _AnonymousRelationshipMappingRules()
        registry_loaded = True
        # Step 6a: Emit the unsuppressable startup banner.
        _emit_unsuppressable_banner(anon_spec.principal_id())
    elif args.registry is not None:
        try:
            registry = _load_registry_factory(args.registry)
            registry_loaded = True
        except (ValueError, ImportError, AttributeError) as exc:
            print(
                f"fone serve --openapi: --registry resolution failed: {exc}",
                file=sys.stderr,
            )
            return 2
        print(
            f"fone serve --openapi: principals: loaded from custom registry "
            f"'{args.registry}' (dotted-path escape hatch).",
            file=sys.stderr,
        )
        # Build relationship rules normally for custom registry.
        from p3394.security.file_mode import FileModeError as _FMErrOACustom
        from p3394.security.relationship_rules import (
            FileRelationshipMappingRules as _FRMROaCustom,
        )
        from p3394.security.relationship_rules import (
            RelationshipRulesError as _RRErrOACustom,
        )

        rules_path_custom = Path(args.rules_file) if getattr(args, "rules_file", None) else None
        try:
            file_rules_custom = _FRMROaCustom(path=rules_path_custom)
        except (_FMErrOACustom, _RRErrOACustom) as exc:
            print(f"fone serve --openapi: {exc}", file=sys.stderr)
            return 2
        relationship_rules = file_rules_custom
    else:
        from p3394.security.file_mode import FileModeError as _FileModeErrorOA
        from p3394.security.principal_store import (
            FilePrincipalMappingRegistry,
        )
        from p3394.security.principal_store import (
            PrincipalStoreError as _PSErrOA,
        )

        principals_path_oa = (
            Path(args.principals_file) if getattr(args, "principals_file", None) else None
        )
        try:
            file_registry_oa = FilePrincipalMappingRegistry(path=principals_path_oa)
        except (_FileModeErrorOA, _PSErrOA) as exc:
            print(f"fone serve --openapi: {exc}", file=sys.stderr)
            return 2
        if not args.quiet:
            print(
                f"principals: file={file_registry_oa.source_path} "
                f"entries={file_registry_oa.entry_count}",
                file=sys.stderr,
            )
        # Step 6: Boot-abort on empty registry (non-mode=none).
        if file_registry_oa.entry_count == 0:
            print(
                f"BOOT-PRINCIPALS-EMPTY: principal registry at "
                f"{file_registry_oa.source_path} has 0 entries. "
                "fone serve --openapi refuses to start with an empty principal registry. "
                "Run 'fone principals add ...' to populate it, "
                "or set security.inbound.mode = none in your manifest for "
                "unauthenticated mode.",
                file=sys.stderr,
            )
            return 2
        registry = file_registry_oa
        registry_loaded = True
        oa_principals_count = file_registry_oa.entry_count

        # Build the relationship-mapping rules (file-backed path).
        from p3394.security.file_mode import FileModeError as _FMErrOA
        from p3394.security.relationship_rules import (
            FileRelationshipMappingRules as _FRMROa,
        )
        from p3394.security.relationship_rules import (
            RelationshipRulesError as _RRErrOA,
        )

        rules_path_oa = Path(args.rules_file) if getattr(args, "rules_file", None) else None
        try:
            file_rules_oa = _FRMROa(path=rules_path_oa)
        except (_FMErrOA, _RRErrOA) as exc:
            print(f"fone serve --openapi: {exc}", file=sys.stderr)
            return 2
        if not args.quiet:
            print(
                f"relationships: file={file_rules_oa.source_path} "
                f"rules={file_rules_oa.rule_count}",
                file=sys.stderr,
            )
        # Step 6: Boot-abort on empty rules (non-mode=none).
        if file_rules_oa.rule_count == 0:
            print(
                f"BOOT-RULES-EMPTY: relationship rules file at "
                f"{file_rules_oa.source_path} has 0 rules. "
                "fone serve --openapi refuses to start with an empty rules file. "
                "Run 'fone relationships add ...' to populate it, "
                "or set security.inbound.mode = none in your manifest for "
                "unauthenticated mode.",
                file=sys.stderr,
            )
            return 2
        relationship_rules = file_rules_oa
        oa_rules_count = file_rules_oa.rule_count

    class _PlaceholderHandleMessageOpenapi:
        async def handle(
            self,
            envelope: UmfEnvelope,
            *,
            manifest: object,
        ) -> UmfEnvelope:
            del manifest
            violation = _SV(
                code="CLI-100-W",
                severity=_Sev.ERROR,
                message=(
                    "Phase 5 serve --openapi has no real handle_message handler; "
                    "Phase 6+ will inject a real handler."
                ),
                spec_citation="plan/phase-05-openapi.md §5.2",
                json_pointer="/handle_message",
                reason_code=_RC.INTERNAL_ERROR,
            )
            return _vae(
                violation,
                message_id=f"serve-openapi-error:{envelope.message_id}",
                sender=envelope.recipient,
                recipient=envelope.sender,
                correlation_id=envelope.message_id,
            )

    # Wire the real session_management handler (plan A9 / A14 / A18 + Phase 7 §6).
    # Resolve --session-store and --server-secret-from flags.
    from p3394.session.canonical_id import SessionStoreSecretRequiredError

    session_store_arg_oa: str | None = getattr(args, "session_store", None)
    server_secret_from_arg_oa: str = getattr(args, "server_secret_from", "env")
    oa_session_store_type: str = (
        "sqlite"
        if (session_store_arg_oa is not None and session_store_arg_oa.startswith("sqlite://"))
        else "memory"
    )
    oa_secret_resolved: bool = True
    try:
        openapi_store, openapi_server_secret = _resolve_store_and_secret(
            session_store_arg_oa, server_secret_from_arg_oa
        )
    except SessionStoreSecretRequiredError as exc:
        print(f"fone serve: {exc}", file=sys.stderr)
        return 2
    openapi_lifecycle = LifecycleStateMachine()

    def _openapi_canonical_id_factory(p_id: str, ch_sig: str, nonce: str) -> str:
        return derive_canonical_session_id(
            server_secret=openapi_server_secret,
            principal_id=p_id,
            channel_signature=ch_sig,
            nonce=nonce,
        )

    # Phase 7 dependencies for OpenAPI construction site (plan §6 post-merge item #2).
    openapi_cascade_orchestrator = LifecycleCascadeOrchestrator(
        store=openapi_store,
        outbound_dispatcher=_NullOutboundDispatcher(),
    )
    openapi_budget_resolver = BudgetInheritanceResolverImpl()
    openapi_passed_variables_materializer = PassedVariablesMaterializer()
    openapi_elevation_runtime: ElevationRuntime | None = None
    if getattr(args, "enable_elevation", False):
        openapi_elevation_runtime = ElevationRuntime(store=openapi_store)

    openapi_bootstrap = RealSessionBootstrap(
        store=openapi_store,
        canonical_id_factory=_openapi_canonical_id_factory,
        lifecycle_machine=openapi_lifecycle,
        resource_resolver=_NullResourceResolver(),
        passed_variables_materializer=openapi_passed_variables_materializer,
        budget_resolver=openapi_budget_resolver,
    )

    session_handler = RealSessionManagementHandler(
        store=openapi_store,
        bootstrap=openapi_bootstrap,
        lifecycle_machine=openapi_lifecycle,
        principal_extractor=_NullPrincipalExtractor(),
        cascade_orchestrator=openapi_cascade_orchestrator,
        budget_resolver=openapi_budget_resolver,
        elevation_runtime=openapi_elevation_runtime,
    )
    router = HandleMessageRouter(
        session_management=session_handler,
        handle_message=_PlaceholderHandleMessageOpenapi(),
        manifest=manifest,
    )

    class _DevTokenExtractor:
        """Development-mode token extractor.

        In mode=none: no Authorization header is required; uses a fixed
        anonymous sub so the _AnonymousPrincipalMappingRegistry resolves.
        In authenticated modes: reads Bearer token value as sub.
        """

        def __init__(self, *, auth_mode_none: bool = False) -> None:
            self._auth_mode_none = auth_mode_none

        async def extract(self, request: _Request, *, channel_kind: str) -> TokenExtractionResult:
            del channel_kind
            if self._auth_mode_none:
                # mode=none: any channel_unique_id resolves to the anonymous principal.
                # Use a fixed constant so the lookup is always the same key.
                token = OAuth2Token(sub="anonymous", iss="none", aud="none")
                return TokenExtractionResult(token=token, violation=None)
            auth = request.headers.get("authorization", "")
            sub = auth.removeprefix("Bearer ").strip() or "dev-user"
            token = OAuth2Token(sub=sub, iss="dev-issuer", aud="dev-aud")
            return TokenExtractionResult(token=token, violation=None)

    # ---- Phase 13: boot abort — KEYS-MISSING --------------------------------
    # For every openapi channel with outbound.mode = private_key_jwt, the key
    # store MUST have at least one active key. Abort with exit code 2 if any
    # such channel lacks an active key. Emit on p3394.auth logger per plan §14.
    from p3394.keys.errors import KeysChannelNotFoundError as _KCNFErrOA
    from p3394.keys.errors import KeysMissingError as _KMErrOA
    from p3394.keys.store import active_key_for_channel as _active_key_oa

    for _ch_oa in manifest.channels:
        if str(_ch_oa.channel) != "openapi":
            continue
        _oa_outbound_mode = (
            str(_ch_oa.security.outbound.mode)
            if _ch_oa.security and _ch_oa.security.outbound and _ch_oa.security.outbound.mode
            else None
        )
        if _oa_outbound_mode != "private_key_jwt":
            continue
        _oa_cid = _ch_oa.id
        try:
            _active_key_oa(_oa_cid)
        except (_KCNFErrOA, _KMErrOA):
            _LOG.error(
                "KEYS-MISSING: channel=%r declares outbound.mode=private_key_jwt "
                "but has no active signing key. "
                "Run 'fone keys generate %s' to create one.",
                _oa_cid,
                _oa_cid,
            )
            print(
                f"KEYS-MISSING: channel '{_oa_cid}' declares outbound.mode=private_key_jwt "
                f"but has no active signing key in the key store. "
                f"Run 'fone keys generate {_oa_cid}' to create one.",
                file=sys.stderr,
            )
            return 2

    # ---- Phase 13: boot abort — FEDERATED-NO-PEERS -------------------------
    # For every openapi channel with inbound.federated = True, the principal
    # registry MUST have at least one entry with federated_trust whose
    # accepted_audiences includes this channel. Abort if any such channel has
    # zero registered federated peers.
    from p3394.security.principal_store import list_entries as _list_entries_oa

    _oa_principals_path = (
        Path(args.principals_file) if getattr(args, "principals_file", None) else None
    )
    try:
        _oa_all_entries = _list_entries_oa(path=_oa_principals_path)
    except Exception:  # noqa: BLE001 — file absent / unreadable; entries treated as empty
        _oa_all_entries = []

    _oa_federated_entries = [e for e in _oa_all_entries if e.federated_trust is not None]

    for _ch_oa in manifest.channels:
        if str(_ch_oa.channel) != "openapi":
            continue
        _oa_inbound = _ch_oa.security.inbound if _ch_oa.security else None
        if _oa_inbound is None or not _oa_inbound.federated:
            continue
        _oa_cid = _ch_oa.id
        _oa_peers = [
            e for e in _oa_federated_entries
            if _oa_cid in (e.federated_trust.accepted_audiences if e.federated_trust else [])
        ]
        if not _oa_peers:
            _LOG.error(
                "FEDERATED-NO-PEERS: channel=%r has inbound.federated=true "
                "but no principal registry entry has federated_trust with "
                "accepted_audiences including this channel.",
                _oa_cid,
            )
            print(
                f"FEDERATED-NO-PEERS: channel '{_oa_cid}' has inbound.federated=true "
                f"but no principal registry entry has federated_trust with "
                f"accepted_audiences including '{_oa_cid}'. "
                f"Run 'fone principals add --federated ...' to register a peer.",
                file=sys.stderr,
            )
            return 2

    # ---- Phase 13: boot banner — secret backend per private_key_jwt channel -
    # Print one line per channel: channel=<id> mode=private_key_jwt secret_backend=<backend>.
    # Per §X agent-isolation tightening: operator always sees which backend holds each key.
    from p3394.keys.store import active_key_for_channel as _active_key_banner

    for _ch_oa in manifest.channels:
        if str(_ch_oa.channel) != "openapi":
            continue
        _oa_outbound_mode2 = (
            str(_ch_oa.security.outbound.mode)
            if _ch_oa.security and _ch_oa.security.outbound and _ch_oa.security.outbound.mode
            else None
        )
        if _oa_outbound_mode2 != "private_key_jwt":
            continue
        _oa_cid2 = _ch_oa.id
        try:
            _oa_active = _active_key_banner(_oa_cid2)
            sys.stderr.write(
                f"channel={_oa_cid2} mode=private_key_jwt "
                f"secret_backend={_oa_active.secret_backend}\n"
            )
            sys.stderr.flush()
        except Exception:  # noqa: BLE001 — defensive; boot abort above already caught missing-key
            pass

    # Step 6a: build anon principal id for /readyz posture line (if mode=none).
    anon_principal_id_for_readyz: str | None = None
    if mode_is_none:
        anon_spec_rz = _get_anonymous_principal_spec(manifest)
        if anon_spec_rz is not None:
            anon_principal_id_for_readyz = anon_spec_rz.principal_id()

    # Step 7: Load inbound config from --inbound-config or manifest (file-first).
    # The flag path overrides specific fields (a YAML with the same shape as
    # security.inbound); manifest is the primary source per the plan's "file first"
    # stance.
    inbound_config_path: str | None = getattr(args, "inbound_config", None)
    inbound_config_source: str = "manifest"
    if inbound_config_path is not None:
        try:
            import yaml as _yaml

            from p3394.manifest.models import ChannelSecurityInbound as _CSI

            with open(inbound_config_path, encoding="utf-8") as _fh:
                _raw_inbound = _yaml.safe_load(_fh)
            if not isinstance(_raw_inbound, dict):
                print(
                    f"fone serve --openapi: --inbound-config {inbound_config_path!r}: "
                    "file must contain a YAML mapping (not a list or scalar).",
                    file=sys.stderr,
                )
                return 2
            _override_inbound = _CSI(**_raw_inbound)
        except Exception as exc:  # noqa: BLE001
            print(
                f"fone serve --openapi: --inbound-config {inbound_config_path!r}: "
                f"failed to load: {exc}",
                file=sys.stderr,
            )
            return 2
        # Merge: override replaces the manifest's inbound block for the openapi channel.
        for ch in manifest.channels:
            if str(ch.channel) == "openapi":
                if ch.security is None:
                    from p3394.manifest.models import ChannelSecurity as _CS

                    object.__setattr__(ch, "security", _CS(inbound=_override_inbound))
                else:
                    object.__setattr__(ch.security, "inbound", _override_inbound)
                break
        inbound_config_source = inbound_config_path
    sys.stderr.write(f"inbound-config: source={inbound_config_source}\n")
    sys.stderr.flush()

    # Step 8: Resolve mTLS CLI flags and banner emission.
    # CLI flags override manifest values; emit unsuppressable banner when
    # accept_header_fallback is enabled (from either source).
    #
    # Precedence for each setting:
    #   CLI flag (if set) > manifest inbound_config > defaults.
    # "CLI wins" means: when --accept-mtls-header-fallback is passed, it
    # overrides the manifest value.  When --trusted-proxy-cidr is passed,
    # it replaces (not appends to) the manifest CIDR list.
    cli_accept_mtls_fallback: bool = getattr(args, "accept_mtls_header_fallback", False)
    cli_trusted_proxy_cidr: list[str] | None = getattr(args, "trusted_proxy_cidr", None)

    # Resolve the effective mTLS inbound settings (post manifest-load and
    # post --inbound-config override).
    effective_mtls_accept_fallback: bool = cli_accept_mtls_fallback
    effective_mtls_cidr: list[str] = cli_trusted_proxy_cidr if cli_trusted_proxy_cidr else []
    effective_mtls_header: str = "X-Client-Cert-Subject"

    # If CLI flags are not set, fall back to manifest inbound_config values.
    for _ch in manifest.channels:
        if str(_ch.channel) == "openapi" and _ch.security and _ch.security.inbound:
            _ic = _ch.security.inbound
            if not cli_accept_mtls_fallback:
                effective_mtls_accept_fallback = _ic.accept_header_fallback
            if not cli_trusted_proxy_cidr and _ic.trusted_proxy_cidr:
                effective_mtls_cidr = list(_ic.trusted_proxy_cidr)
            effective_mtls_header = _ic.mtls_subject_dn_header
            break

    # Step 8: Abort if accept_header_fallback=true but no CIDR configured
    # (from either CLI flag or manifest).
    if effective_mtls_accept_fallback and not effective_mtls_cidr:
        print(
            "MTLS-HEADER-FALLBACK-NEEDS-CIDR: --accept-mtls-header-fallback is set "
            "but no trusted-proxy CIDR is configured. "
            "Pass --trusted-proxy-cidr CIDR (repeatable) or set "
            "security.inbound.trusted_proxy_cidr in the manifest.",
            file=sys.stderr,
        )
        return 2

    # Step 8: Emit the unsuppressable startup banner when fallback is enabled.
    if effective_mtls_accept_fallback:
        _emit_mtls_header_fallback_banner(effective_mtls_header, effective_mtls_cidr)

    config = OpenApiAdapterConfig(require_https=False)

    # Build the token extractor for use and lifecycle tracking.
    from p3394.adapters.openapi.types import TokenExtractor as _TokenExtractor

    token_extractor: _TokenExtractor = _DevTokenExtractor(auth_mode_none=mode_is_none)

    try:
        app = build_openapi_app(
            manifest,
            principal_mapping_registry=cast(PrincipalMappingRegistry, registry),
            relationship_mapping_rules=relationship_rules,
            router=router,
            token_extractor=token_extractor,
            config=config,
            registry_loaded=registry_loaded,
            auth_mode_none=mode_is_none,
            anonymous_principal_id=anon_principal_id_for_readyz,
            principals_count=oa_principals_count,
            rules_count=oa_rules_count,
            session_store_type=oa_session_store_type,
            session_store_secret_resolved=oa_secret_resolved,
        )
    except ValueError as exc:
        print(
            f"fone serve --openapi: adapter construction failed: {exc}",
            file=sys.stderr,
        )
        return 2

    port = getattr(args, "port", 8000)
    workers = getattr(args, "workers", 1)

    if not args.quiet:
        print(
            f"fone serve --openapi: starting uvicorn on {host}:{port}",
            file=sys.stderr,
        )

    # Pass token_extractor to the runner for lifecycle management (Step 7 Deliverable E).
    runner = OpenApiUvicornRunner(
        app, host=host, port=port, workers=workers, token_extractor=token_extractor
    )
    return runner.run()  # pragma: no cover — uvicorn.run blocks the process


# ---------------------------------------------------------------------------
# --registry resolution
# ---------------------------------------------------------------------------


def _load_registry_factory(spec: str) -> object:
    """Resolve a ``module.path:callable`` to a callable, then call it.

    The spec accepts both ``module:callable`` and ``module.callable``
    forms; the colon form is preferred (matches setuptools entry-points
    convention).
    """
    if ":" in spec:
        module_name, callable_name = spec.split(":", 1)
    else:
        module_name, _, callable_name = spec.rpartition(".")
        if not module_name:
            raise ValueError(f"--registry {spec!r}: cannot resolve, expected MODULE:CALLABLE.")

    module = importlib.import_module(module_name)
    factory = getattr(module, callable_name)
    return factory()
