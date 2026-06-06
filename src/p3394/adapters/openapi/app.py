"""FastAPI application factory for the OpenAPI channel adapter (Phase 5).

Sub-agent 5.2 deliverable per plan/phase-05-openapi.md §5.2.

``build_openapi_app`` wraps an ``OpenApiChannelAdapter`` inside a FastAPI
application exposing the canonical UMF I/O routes:
  POST /m                         — canonical UMF JSON form (HTTP-004/005/006)
  POST /p                         — plain prompt shorthand
  POST /z                         — multipart / zip package
  POST /session/create            — bootstrap session.create (A11)
  POST /session/use/{session_id}  — request.handle_message scoped to session
  POST /session/fetch/{session_id}— session.context.fetch
  POST /session/close/{session_id}— session.lifecycle.transition → CLOSED
  GET  /healthz                   — A20 unauthenticated 200
  GET  /readyz                    — A20 unauthenticated 200/503
  GET  /.well-known/p3394-manifest— A21 unauthenticated, cached 5 min
  GET  /.well-known/jwks.json     — Phase 13 item 5: JWKS publishing (conditional)

HTTP error cleavage (A19):
  Pre-Pydantic failures (missing body, wrong content-type, oversize body,
  missing/malformed Authorization header) → 4xx with JSON body
  ``{"error": "<short>", "reason_code": "<code>"}``.
  Post-Pydantic failures (UMF parse failure, semantic block violation,
  unknown capability, session id not resolved) → HTTP 200 with
  ``agent.error`` UMF envelope as JSON body.

Spec: specs/02-channel-and-channel-adapter.md.
Plan: plan/phase-05-openapi.md §3 A4/A11/A19/A20/A21, §5.2.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import TYPE_CHECKING

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request as StarletteRequest
from starlette.types import ASGIApp

from p3394.adapters.cli_input_forms import CliSessionVerb, normalize_p, normalize_s, normalize_z
from p3394.adapters.openapi.auth_rate_limit import AuthFailureRateLimiter, AuthFailureRateLimitSpec
from p3394.adapters.openapi.base import OpenApiChannelAdapter
from p3394.adapters.openapi.jwks_publish import jwks_route_handler, should_mount_jwks_route
from p3394.adapters.openapi.types import (
    DiscoveryResponse,
    OpenApiAdapterConfig,
    TokenExtractor,
)
from p3394.audit.log import get_inbound_audit_writer, utc_now_iso
from p3394.logging import ADAPTER_OPENAPI, get_logger
from p3394.security import SecurityViolation, ViolationSeverity, violation_to_agent_error
from p3394.umf import ReasonCode, UmfEnvelope

if TYPE_CHECKING:
    from p3394.adapters.protocols import PrincipalMappingRegistry, RelationshipMappingRules
    from p3394.manifest import AgentManifest

__all__ = [
    "OpenApiUvicornRunner",
    "build_openapi_app",
]

logger = get_logger(ADAPTER_OPENAPI)

_CITATION_S2 = "specs/02-channel-and-channel-adapter.md"

# ---------------------------------------------------------------------------
# Content-type allowlists per route (HTTP-005)
# ---------------------------------------------------------------------------

_ALLOWED_M_TYPES = frozenset({"application/json", "application/umf+json"})
_ALLOWED_P_TYPES = frozenset({"text/plain"})
_ALLOWED_Z_TYPES = frozenset(
    {"multipart/form-data", "application/zip", "application/x-zip-compressed"}
)


def _base_content_type(ct: str | None) -> str:
    """Strip parameters (e.g. '; charset=utf-8') from a Content-Type header."""
    if ct is None:
        return ""
    return ct.split(";", 1)[0].strip().lower()


# ---------------------------------------------------------------------------
# Pre-Pydantic error helpers (A19 cleavage — 4xx responses)
# ---------------------------------------------------------------------------


def _error_response(error: str, reason_code: str, status: int) -> JSONResponse:
    """Return a pre-Pydantic JSON error response per A19."""
    return JSONResponse(
        content={"error": error, "reason_code": reason_code},
        status_code=status,
    )


# ---------------------------------------------------------------------------
# BodySizeMiddleware (HTTP-006)
# ---------------------------------------------------------------------------


class _BodySizeMiddleware(BaseHTTPMiddleware):
    """Reject POST bodies exceeding the configured size cap (HTTP-006).

    Pre-Pydantic check: the middleware reads the Content-Length header.
    When Content-Length is absent (chunked transfer-encoding), the body
    is read and the check is enforced on the actual byte count. Either
    way the response is 413 before any Pydantic parsing occurs — satisfying
    the A19 pre-Pydantic cleavage.
    """

    def __init__(self, app: ASGIApp, *, cap: int) -> None:
        super().__init__(app)
        self.cap = cap

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.method.upper() == "POST":
            cl = request.headers.get("content-length")
            if cl is not None:
                try:
                    if int(cl) > self.cap:
                        return _error_response(
                            "Request body exceeds the maximum allowed size.",
                            "HTTP-006",
                            413,
                        )
                except ValueError:
                    pass  # invalid content-length — let the route handle
            # If no Content-Length (chunked), the route handler checks size
            # after reading body (see the per-route size guard below).
        return await call_next(request)


# ---------------------------------------------------------------------------
# AuthRateLimitMiddleware (Phase M §6, Step 10)
# ---------------------------------------------------------------------------


class _AuthRateLimitMiddleware(BaseHTTPMiddleware):
    """Per-source-IP token-bucket rate limiter on the auth failure path.

    Fires ONLY on auth failures (HTTP 401 responses from inbound routes).
    Successful auths pass through without consuming a token.

    Before any auth work the middleware calls ``should_allow(source_ip)``; if
    the source IP has exhausted its bucket, HTTP 429 is returned immediately
    with an ``AUTH-RATE-LIMITED`` body and a ``Retry-After`` header, so the
    expensive JWT/JWKS/API-key verification is never reached.

    After the inner handler runs, if the response status is 401, one token is
    consumed from the bucket via ``record_failure(source_ip)``.  This preserves
    the existing 401 contract: callers still receive 401 unless the bucket is
    already empty (in which case they receive 429 on the pre-check).

    The middleware is mounted as the outermost wrapper so it runs before the
    body-size middleware — this keeps the work done under attack to a minimum.

    Skipped entirely when ``auth_mode_none=True`` (unauthenticated mode has no
    auth path and never returns 401 for auth reasons).

    Plan: plan/phase-m-auth-uplift.md §6 Step 10 Deliverable B.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        limiter: AuthFailureRateLimiter,
    ) -> None:
        super().__init__(app)
        self._limiter = limiter

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        source_ip = self._limiter.resolve_source_ip(request)

        # Pre-check: deny immediately if the bucket is empty.
        if not await self._limiter.should_allow(source_ip):
            retry_after = self._limiter.retry_after_seconds(source_ip)
            return JSONResponse(
                content={
                    "error": (
                        "Auth failure rate limit exceeded for this source IP. "
                        "Too many failed authentication attempts. "
                        "Reduce request rate or contact the operator."
                    ),
                    "reason_code": "AUTH-RATE-LIMITED",
                },
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )

        response = await call_next(request)

        # Post-check: if auth failed, consume a token.
        if response.status_code == 401:
            await self._limiter.record_failure(source_ip)

        return response


# ---------------------------------------------------------------------------
# InboundAuditMiddleware (Phase M Step 12)
# ---------------------------------------------------------------------------


class _InboundAuditMiddleware(BaseHTTPMiddleware):
    """Middleware that appends one JSON line per inbound request to the audit log.

    Covers ALL routes including unauthenticated probes (/healthz, /readyz),
    auth-failure 401 responses, rate-limited 429 responses, and 5xx errors.
    The audit record is emitted AFTER the inner handler returns so the final
    HTTP status code is available.

    ``x-p3394-request-id`` propagation (Step 12 Deliverable D):
      - If the inbound request includes ``x-p3394-request-id``, that value is
        used as-is for the audit record.  This enables A↔B log correlation.
      - Otherwise a UUIDv4 is generated server-side.
      - The request_id is attached to ``request.state.p3394_request_id`` so
        route handlers can reference it.
      - The response always includes ``x-p3394-request-id`` so the client can
        confirm which UUID was used.

    Only authenticated routes (POST /m, /p, /z, session/*) emit meaningful
    principal data; unauthenticated endpoints (GET /healthz, /readyz, etc.)
    record ``principal=null``.

    Skipped for the ``/healthz`` endpoint (high-frequency probes that produce
    no useful audit signal; excluding them keeps log files manageable).

    Plan: plan/phase-m-auth-uplift.md §X Step 12 Deliverable C.
    """

    _SKIP_AUDIT_PATHS = frozenset({"/healthz"})

    def __init__(
        self,
        app: ASGIApp,
        *,
        auth_mode: str,
    ) -> None:
        super().__init__(app)
        self._auth_mode = auth_mode

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        # Propagate or generate the request-id.
        inbound_id = request.headers.get("x-p3394-request-id") or str(uuid.uuid4())
        request.state.p3394_request_id = inbound_id

        start = time.monotonic()
        response = await call_next(request)
        duration_ms = int((time.monotonic() - start) * 1000)

        # Echo the request-id on the response regardless of audit skip.
        response.headers["x-p3394-request-id"] = inbound_id

        # Skip logging for frequent liveness probes.
        if request.url.path in self._SKIP_AUDIT_PATHS:
            return response

        # Resolve outcome from status code.
        status = response.status_code
        if status == 401:
            outcome = "auth-fail"
            principal_str = None
        elif status == 429:
            outcome = "rate-limited"
            principal_str = None
        elif status >= 500:
            outcome = "server-error"
            principal_str = None
        else:
            outcome = "delivered"
            principal_str = None  # enriched by routes via request.state below

        # Routes may stash the resolved principal on request.state.
        resolved_principal = getattr(request.state, "p3394_principal", None)
        if resolved_principal is not None and outcome == "delivered":
            principal_str = resolved_principal

        # Source IP for rate-limit / abuse-investigation correlation.
        client_info = request.client
        source_ip = client_info.host if client_info else "unknown"

        record: dict[str, object] = {
            "ts": utc_now_iso(),
            "request_id": inbound_id,
            "method": request.method,
            "path": request.url.path,
            "auth_mode": self._auth_mode,
            "principal": principal_str,
            "outcome": outcome,
            "status": status,
            "duration_ms": duration_ms,
            "source_ip": source_ip,
        }
        # Phase 13 item 14: enrich with actor_chain + original_principal when
        # FederatedJwtExtractor has verified a delegation chain.
        # These fields are absent (not null) when auth is not federated.
        _chain_result = getattr(request.state, "p3394_chain_result", None)
        if _chain_result is not None:
            try:
                from p3394.adapters.openapi.chain_verify import ChainVerificationResult

                if isinstance(_chain_result, ChainVerificationResult):
                    # actor_chain: ordered list of iss values outermost -> innermost.
                    record["actor_chain"] = [h.iss for h in _chain_result.actor_chain]
                    # original_principal: iss/sub from the innermost hop.
                    if _chain_result.actor_chain:
                        _innermost = _chain_result.actor_chain[-1]
                        record["original_principal"] = (
                            f"{_innermost.iss}/{_innermost.sub}"
                        )
            except Exception:  # noqa: BLE001 -- audit enrichment; never break request path
                pass
        await get_inbound_audit_writer().emit(record)

        return response


# ---------------------------------------------------------------------------
# Helpers shared across session routes
# ---------------------------------------------------------------------------


def _make_fake_request(original: Request, envelope: UmfEnvelope) -> StarletteRequest:
    """Clone a request with a pre-built envelope attached (for session route injection).

    The Authorization header stays in the original request scope so the
    adapter's token extractor can read it (``extract_channel_unique_id``
    receives the ``Request`` object).  The pre-built ``UmfEnvelope`` is
    stashed on ``_p3394_envelope`` so ``_coerce_to_envelope`` can recover
    it without a JSON serialisation round-trip.

    Avoids the Pydantic v2 body-union serialisation issue where a
    ``BaseModel`` stored as ``body: str | dict | BaseModel`` is serialised as
    ``{}`` by the generic base serialiser.  See envelope.py
    ``serialize_body`` docstring for details.
    """
    new_scope = dict(original.scope)
    fake = StarletteRequest(new_scope, original._receive)
    # Stash a minimal serialised body so request.body() never blocks.
    fake._body = envelope.model_dump_json(exclude_none=True).encode()
    # Primary path: the envelope object itself, bypassing re-parsing.
    fake._p3394_envelope = envelope  # type: ignore[attr-defined]
    return fake


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------


def _resolve_rate_limit_spec(
    manifest: AgentManifest,
    override: AuthFailureRateLimitSpec | None,
) -> AuthFailureRateLimitSpec:
    """Return the effective rate-limit spec.

    Priority order (highest first):
      1. Caller-supplied ``override`` (e.g. from a CLI flag or test fixture).
      2. ``manifest.constraints.rate_limit_unauthenticated`` Pydantic model.
      3. Safe defaults (50 failures / 10 s, 10 000-IP cap, enabled=True).

    Args:
        manifest: The agent manifest (read for constraints block).
        override: Optional caller-supplied spec that takes top priority.

    Returns:
        A resolved ``AuthFailureRateLimitSpec`` dataclass instance.
    """
    if override is not None:
        return override

    # Read from manifest constraints block (Pydantic model → dataclass).
    constraints = manifest.constraints
    if constraints is not None and constraints.rate_limit_unauthenticated is not None:
        m = constraints.rate_limit_unauthenticated
        return AuthFailureRateLimitSpec(
            burst_capacity=m.burst_capacity,
            refill_period_seconds=m.refill_period_seconds,
            max_tracked_ips=m.max_tracked_ips,
            enabled=m.enabled,
        )

    # Fall through to safe defaults.
    return AuthFailureRateLimitSpec()


def build_openapi_app(
    manifest: AgentManifest,
    *,
    principal_mapping_registry: PrincipalMappingRegistry,
    relationship_mapping_rules: RelationshipMappingRules,
    router: object,
    token_extractor: TokenExtractor,
    config: OpenApiAdapterConfig | None = None,
    registry_loaded: bool = True,
    auth_mode_none: bool = False,
    anonymous_principal_id: str | None = None,
    rate_limit_spec: AuthFailureRateLimitSpec | None = None,
    principals_count: int | None = None,
    rules_count: int | None = None,
    session_store_type: str = "memory",
    session_store_secret_resolved: bool = True,
    check_keys_on_readyz: bool = True,
) -> FastAPI:
    """Construct a FastAPI app exposing the canonical UMF routes.

    Routes:
      POST /m                             — canonical UMF JSON form
      POST /p                             — plain prompt shorthand
      POST /z                             — multipart package
      POST /session/create                — bootstrap session.create
      POST /session/use/{session_id}      — request.handle_message scoped to session
      POST /session/fetch/{session_id}    — session.context.fetch
      POST /session/close/{session_id}    — session.lifecycle.transition (CLOSED)
      GET  /healthz                       — A20 unauthenticated 200
      GET  /readyz                        — A20 unauthenticated 200/503
      GET  /.well-known/p3394-manifest    — A21 unauthenticated, cached 5 min
      GET  /.well-known/jwks.json         — Phase 13 item 5: JWKS publishing (conditional)
      GET  /openapi.json                  — FastAPI auto (overlaps emit_openapi_document; A12)

    Args:
        manifest: The agent manifest.
        principal_mapping_registry: Principal resolution registry.
        relationship_mapping_rules: Relationship resolution rules.
        router: HandleMessageRouter instance.
        token_extractor: TokenExtractor for inbound authentication.
        config: Optional adapter configuration (defaults used when None).
        registry_loaded: Whether the principal registry was successfully loaded.
            Exposed as a mutable flag on the returned app's ``state`` for
            readiness probe (A20).
        auth_mode_none: True when ``security.inbound.mode = none`` (Step 6a).
            When True the Authorization header check is skipped on all routes
            and ``/readyz`` returns posture info.
        anonymous_principal_id: The ``person/org/role`` id string of the
            anonymous principal (only meaningful when ``auth_mode_none=True``).
        rate_limit_spec: Optional per-source-IP auth-failure rate limit config
            (Step 10).  When ``None``, the spec is read from
            ``manifest.constraints.rate_limit_unauthenticated``; if that is
            also absent, safe defaults are applied.  The middleware is skipped
            entirely when ``auth_mode_none=True`` (unauthenticated mode never
            produces 401 auth failures).
        principals_count: Number of principals loaded from the registry (Step 11
            readyz extension).  ``None`` means unknown (legacy callers).
        rules_count: Number of relationship rules loaded (Step 11 readyz
            extension).  ``None`` means unknown (legacy callers).
        session_store_type: ``"sqlite"`` or ``"memory"`` (Step 11 readyz).
        session_store_secret_resolved: False when the session store is SQLite
            and no server secret resolved (STO-100-E scenario for /readyz).
        check_keys_on_readyz: When True (default), /readyz checks the live key
            store for every channel that declares ``outbound.mode=private_key_jwt``
            and returns 503 with ``KEYS-MISSING`` when any such channel lacks an
            active key.  Set False to disable this check (e.g. in tests that
            deliberately skip key generation).
            Phase 13 item 13: plan/phase-13-asymmetric-keys.md §"Implementation".

    Returns:
        A configured FastAPI application.

    Raises:
        ValueError: OAS-001, OAS-002, HTTP-001, HTTP-002, HTTP-003 construction
            invariants from OpenApiChannelAdapter.__init__.
    """
    resolved_config = config if config is not None else OpenApiAdapterConfig()

    # Construct the adapter (raises on OAS-/HTTP- invariant violations).
    adapter = OpenApiChannelAdapter(
        manifest,
        principal_mapping_registry=principal_mapping_registry,
        relationship_mapping_rules=relationship_mapping_rules,
        router=router,
        token_extractor=token_extractor,
        config=resolved_config,
    )

    app = FastAPI(
        title="P3394 Agent",
        description="IEEE P3394 v0.9.0 OpenAPI channel endpoint.",
        version="0.9.0",
    )

    # Mutable state for readiness probe (A20) and mode=none posture (Step 6a).
    # Step 11: extended readyz state fields.
    # Phase 13 item 13: key-store check flag + manifest snapshot for live key lookup.
    app.state.registry_loaded = registry_loaded
    app.state.adapter = adapter
    app.state.auth_mode_none = auth_mode_none
    app.state.anonymous_principal_id = anonymous_principal_id
    app.state.principals_count = principals_count
    app.state.rules_count = rules_count
    app.state.session_store_type = session_store_type
    app.state.session_store_secret_resolved = session_store_secret_resolved
    # Phase 13: live key-store readiness check.
    app.state.check_keys_on_readyz = check_keys_on_readyz
    # Collect channel-ids that declare outbound.mode=private_key_jwt so /readyz
    # can check them without re-parsing the manifest on every request.
    _private_key_jwt_channel_ids: list[str] = [
        ch.id
        for ch in manifest.channels
        if (
            str(ch.channel) == "openapi"
            and ch.security is not None
            and ch.security.outbound is not None
            and ch.security.outbound.mode is not None
            and str(ch.security.outbound.mode) == "private_key_jwt"
        )
    ]
    app.state.private_key_jwt_channel_ids = _private_key_jwt_channel_ids

    # Body-size middleware (HTTP-006 pre-Pydantic).
    app.add_middleware(_BodySizeMiddleware, cap=resolved_config.request_size_cap_bytes)

    # Auth-failure rate-limit middleware (Phase M §6, Step 10).
    # Skipped in unauthenticated mode (auth_mode_none=True) because there is no
    # auth path that produces 401 failures to track.
    # Middleware is added AFTER body-size so it wraps around it and runs first,
    # before any body is read — minimising work under attack.
    if not auth_mode_none:
        _rl_spec = _resolve_rate_limit_spec(manifest, rate_limit_spec)
        if _rl_spec.enabled:
            _rl_limiter = AuthFailureRateLimiter(_rl_spec)
            app.add_middleware(_AuthRateLimitMiddleware, limiter=_rl_limiter)

    # Inbound audit middleware (Phase M Step 12).
    # Added outermost so it wraps all other middleware and captures the
    # final HTTP status code (including 429 from rate-limiter and 413 from
    # body-size middleware).  auth_mode is determined from the manifest's
    # security.inbound.mode; defaults to "none" when auth_mode_none=True.
    _inbound_auth_mode: str = "none"
    if not auth_mode_none:
        for _ch in manifest.channels:
            if str(_ch.channel) == "openapi" and _ch.security and _ch.security.inbound:
                _mode_val = _ch.security.inbound.mode
                if _mode_val is not None:
                    _inbound_auth_mode = str(_mode_val)
                break
        else:
            _inbound_auth_mode = "authenticated"
    app.add_middleware(_InboundAuditMiddleware, auth_mode=_inbound_auth_mode)

    # ------------------------------------------------------------------
    # POST /m — canonical UMF JSON form
    # ------------------------------------------------------------------

    @app.post("/m", response_class=Response)
    async def post_m(request: Request) -> Response:
        """POST /m — canonical UMF JSON body.

        Pre-Pydantic checks (A19 → 4xx):
          - Authorization header MUST be present (HTTP-004 / EXT-001..007)
          - Content-Type MUST be application/json or application/umf+json (HTTP-005)
          - Body MUST be non-empty (HTTP-004)
          - Body MUST not exceed size cap (HTTP-006, enforced by middleware)

        Post-Pydantic: passes to adapter.process_inbound → returns 200 with
        the AdapterPipelineResult envelope (delivered or agent.error).
        """
        # Pre-Pydantic: Authorization header check.
        # Skipped in mode=none (Step 6a) — all requests are unauthenticated.
        auth = request.headers.get("authorization")
        if not auth and not auth_mode_none:
            return _error_response(
                "Missing Authorization header.",
                "HTTP-004",
                401,
            )

        # Pre-Pydantic: Content-Type check (HTTP-005).
        ct = _base_content_type(request.headers.get("content-type"))
        if ct not in _ALLOWED_M_TYPES:
            return _error_response(
                f"Content-Type must be application/json or application/umf+json; got {ct!r}.",
                "HTTP-005",
                415,
            )

        # Pre-Pydantic: body presence check (HTTP-004).
        body = await request.body()
        if not body:
            return _error_response(
                "POST /m body MUST be a non-empty JSON UMF envelope.",
                "HTTP-004",
                400,
            )

        # Check size after reading (when Content-Length was absent — chunked).
        if len(body) > resolved_config.request_size_cap_bytes:
            return _error_response(
                "Request body exceeds the maximum allowed size.",
                "HTTP-006",
                413,
            )

        # Post-Pydantic: run adapter pipeline (A4 per-request listen).
        request_obj = await adapter.listen(request)
        result = await adapter.process_inbound(request_obj)

        # Step 12: stash the resolved principal on request.state so the
        # _InboundAuditMiddleware can pick it up for the audit record.
        sp = result.envelope.metadata.service_principal if result.envelope.metadata else None
        if sp is not None:
            request.state.p3394_principal = f"{sp.person}/{sp.org}/{sp.role}"

        content = result.envelope.model_dump(mode="json", exclude_none=True)
        return JSONResponse(content=content, status_code=200)

    # ------------------------------------------------------------------
    # POST /p — plain prompt shorthand
    # ------------------------------------------------------------------

    @app.post("/p", response_class=Response)
    async def post_p(request: Request) -> Response:
        """POST /p — text/plain prompt body.

        Lifted to a UMF envelope via Phase 4 normalize_p before feeding
        to adapter.process_inbound.
        """
        # Pre-Pydantic: Authorization header check.
        # Skipped in mode=none (Step 6a) — all requests are unauthenticated.
        auth = request.headers.get("authorization")
        if not auth and not auth_mode_none:
            return _error_response(
                "Missing Authorization header.",
                "HTTP-004",
                401,
            )

        # Pre-Pydantic: Content-Type check (HTTP-005).
        ct = _base_content_type(request.headers.get("content-type"))
        if ct not in _ALLOWED_P_TYPES:
            return _error_response(
                f"Content-Type must be text/plain for POST /p; got {ct!r}.",
                "HTTP-005",
                415,
            )

        body = await request.body()
        if not body:
            return _error_response(
                "POST /p body MUST be a non-empty text prompt.",
                "HTTP-004",
                400,
            )

        if len(body) > resolved_config.request_size_cap_bytes:
            return _error_response(
                "Request body exceeds the maximum allowed size.",
                "HTTP-006",
                413,
            )

        prompt = body.decode("utf-8", errors="replace")

        # Determine sender/recipient from manifest channels (best-effort).
        # The real principal is resolved inside the adapter pipeline and stamped
        # into metadata; the values here are placeholders passed to normalize_p
        # which requires them as non-empty strings.
        sender_hint = auth or "anonymous"  # mode=none: auth is empty, use fallback
        recipient_hint = manifest.channels[0].id if manifest.channels else "agent"
        default_cap = adapter._default_capability_name()

        envelope = normalize_p(
            prompt,
            sender=sender_hint,
            recipient=recipient_hint,
            invoked_capability=default_cap,
        )

        # Inject the pre-built envelope directly so normalize_to_umf can
        # recover the typed body without a JSON round-trip (which would lose
        # the SessionCreateBody fields via Pydantic v2 base-union serialisation).
        # The Authorization header stays in the original request scope for
        # token extraction.
        fake_request = _make_fake_request(request, envelope)

        request_obj = await adapter.listen(fake_request)
        result = await adapter.process_inbound(request_obj)

        sp = result.envelope.metadata.service_principal if result.envelope.metadata else None
        if sp is not None:
            request.state.p3394_principal = f"{sp.person}/{sp.org}/{sp.role}"

        content = result.envelope.model_dump(mode="json", exclude_none=True)
        return JSONResponse(content=content, status_code=200)

    # ------------------------------------------------------------------
    # POST /z — multipart / zip package
    # ------------------------------------------------------------------

    @app.post("/z", response_class=Response)
    async def post_z(request: Request) -> Response:
        """POST /z — multipart or zip package body.

        Reads raw body bytes and passes to Phase 4 normalize_z (which
        accepts bytes and handles zip-in-memory without disk I/O). Per the
        plan's note on python-multipart: we read raw body bytes (option b)
        rather than using FastAPI's UploadFile form, which avoids the
        python-multipart dependency entirely and matches Phase 4's normalize_z
        API (expects bytes).
        """
        # Pre-Pydantic: Authorization header check.
        # Skipped in mode=none (Step 6a) — all requests are unauthenticated.
        auth = request.headers.get("authorization")
        if not auth and not auth_mode_none:
            return _error_response(
                "Missing Authorization header.",
                "HTTP-004",
                401,
            )

        # Pre-Pydantic: Content-Type check (HTTP-005).
        ct = _base_content_type(request.headers.get("content-type"))
        if ct not in _ALLOWED_Z_TYPES:
            return _error_response(
                f"Content-Type must be multipart/form-data or application/zip "
                f"for POST /z; got {ct!r}.",
                "HTTP-005",
                415,
            )

        body = await request.body()
        if not body:
            return _error_response(
                "POST /z body MUST be a non-empty zip archive.",
                "HTTP-004",
                400,
            )

        if len(body) > resolved_config.request_size_cap_bytes:
            return _error_response(
                "Request body exceeds the maximum allowed size.",
                "HTTP-006",
                413,
            )

        sender_hint = auth or "anonymous"  # mode=none: auth is empty, use fallback
        recipient_hint = manifest.channels[0].id if manifest.channels else "agent"
        default_cap = adapter._default_capability_name()

        # normalize_z raises ValueError on bad zip (post-Pydantic per A19 —
        # the zip-unpack failure IS a normalize_to_umf failure, so HTTP 200 +
        # agent.error applies: the adapter pipeline's normalize step catches it.
        try:
            envelope, _attachments = normalize_z(
                body,
                sender=sender_hint,
                recipient=recipient_hint,
                invoked_capability=default_cap,
            )
        except (ValueError, Exception) as exc:  # noqa: BLE001
            # HTTP-007: bad zip → 200 + agent.error (post-Pydantic per A19).
            violation = SecurityViolation(
                code="HTTP-007",
                severity=ViolationSeverity.ERROR,
                message=f"POST /z body could not be opened as a zip archive: {exc}",
                spec_citation=_CITATION_S2,
                json_pointer="/body",
                reason_code=ReasonCode.MALFORMED_INPUT,
            )
            error_env = violation_to_agent_error(
                violation,
                message_id="agent.error:http-007",
                sender="adapter:openapi",
                recipient="adapter:openapi",
                correlation_id=None,
            )
            content = error_env.model_dump(mode="json", exclude_none=True)
            return JSONResponse(content=content, status_code=200)

        fake_request = _make_fake_request(request, envelope)

        request_obj = await adapter.listen(fake_request)
        result = await adapter.process_inbound(request_obj)

        sp = result.envelope.metadata.service_principal if result.envelope.metadata else None
        if sp is not None:
            request.state.p3394_principal = f"{sp.person}/{sp.org}/{sp.role}"

        content = result.envelope.model_dump(mode="json", exclude_none=True)
        return JSONResponse(content=content, status_code=200)

    # ------------------------------------------------------------------
    # POST /session/create — bootstrap session.create (A11)
    # ------------------------------------------------------------------

    @app.post("/session/create", response_class=Response)
    async def post_session_create(request: Request) -> Response:
        """POST /session/create — bootstrap session.create via Phase 4 normalize_s.

        A11: uses the same SessionManagementBootstrapStub Phase 4 ships,
        via the same HandleMessageRouter. No second stub.
        """
        auth = request.headers.get("authorization")
        if not auth and not auth_mode_none:
            return _error_response(
                "Missing Authorization header.",
                "HTTP-004",
                401,
            )

        sender_hint = auth or "anonymous"  # mode=none fallback
        recipient_hint = manifest.channels[0].id if manifest.channels else "agent"

        try:
            envelope = normalize_s(
                CliSessionVerb.CREATE,
                sender=sender_hint,
                recipient=recipient_hint,
                session_id=None,
            )
        except ValueError as exc:
            return _error_response(str(exc), "HTTP-004", 400)

        fake_request = _make_fake_request(request, envelope)

        request_obj = await adapter.listen(fake_request)
        result = await adapter.process_inbound(request_obj)

        sp = result.envelope.metadata.service_principal if result.envelope.metadata else None
        if sp is not None:
            request.state.p3394_principal = f"{sp.person}/{sp.org}/{sp.role}"

        content = result.envelope.model_dump(mode="json", exclude_none=True)
        return JSONResponse(content=content, status_code=200)

    # ------------------------------------------------------------------
    # POST /session/use/{session_id}
    # ------------------------------------------------------------------

    @app.post("/session/use/{session_id}", response_class=Response)
    async def post_session_use(session_id: str, request: Request) -> Response:
        """POST /session/use/{session_id} — request.handle_message scoped to session."""
        auth = request.headers.get("authorization")
        if not auth and not auth_mode_none:
            return _error_response("Missing Authorization header.", "HTTP-004", 401)

        sender_hint = auth or "anonymous"  # mode=none fallback
        recipient_hint = manifest.channels[0].id if manifest.channels else "agent"

        envelope = normalize_s(
            CliSessionVerb.USE,
            sender=sender_hint,
            recipient=recipient_hint,
            session_id=session_id,
        )

        fake_request = _make_fake_request(request, envelope)

        request_obj = await adapter.listen(fake_request)
        result = await adapter.process_inbound(request_obj)

        sp = result.envelope.metadata.service_principal if result.envelope.metadata else None
        if sp is not None:
            request.state.p3394_principal = f"{sp.person}/{sp.org}/{sp.role}"

        content = result.envelope.model_dump(mode="json", exclude_none=True)
        return JSONResponse(content=content, status_code=200)

    # ------------------------------------------------------------------
    # POST /session/fetch/{session_id}
    # ------------------------------------------------------------------

    @app.post("/session/fetch/{session_id}", response_class=Response)
    async def post_session_fetch(session_id: str, request: Request) -> Response:
        """POST /session/fetch/{session_id} — session.context.fetch."""
        auth = request.headers.get("authorization")
        if not auth and not auth_mode_none:
            return _error_response("Missing Authorization header.", "HTTP-004", 401)

        sender_hint = auth or "anonymous"  # mode=none fallback
        recipient_hint = manifest.channels[0].id if manifest.channels else "agent"

        envelope = normalize_s(
            CliSessionVerb.FETCH,
            sender=sender_hint,
            recipient=recipient_hint,
            session_id=session_id,
        )

        fake_request = _make_fake_request(request, envelope)

        request_obj = await adapter.listen(fake_request)
        result = await adapter.process_inbound(request_obj)

        sp = result.envelope.metadata.service_principal if result.envelope.metadata else None
        if sp is not None:
            request.state.p3394_principal = f"{sp.person}/{sp.org}/{sp.role}"

        content = result.envelope.model_dump(mode="json", exclude_none=True)
        return JSONResponse(content=content, status_code=200)

    # ------------------------------------------------------------------
    # POST /session/close/{session_id}
    # ------------------------------------------------------------------

    @app.post("/session/close/{session_id}", response_class=Response)
    async def post_session_close(session_id: str, request: Request) -> Response:
        """POST /session/close/{session_id} — session.lifecycle.transition → CLOSED."""
        auth = request.headers.get("authorization")
        if not auth and not auth_mode_none:
            return _error_response("Missing Authorization header.", "HTTP-004", 401)

        sender_hint = auth or "anonymous"  # mode=none fallback
        recipient_hint = manifest.channels[0].id if manifest.channels else "agent"

        envelope = normalize_s(
            CliSessionVerb.CLOSE,
            sender=sender_hint,
            recipient=recipient_hint,
            session_id=session_id,
        )

        fake_request = _make_fake_request(request, envelope)

        request_obj = await adapter.listen(fake_request)
        result = await adapter.process_inbound(request_obj)

        sp = result.envelope.metadata.service_principal if result.envelope.metadata else None
        if sp is not None:
            request.state.p3394_principal = f"{sp.person}/{sp.org}/{sp.role}"

        content = result.envelope.model_dump(mode="json", exclude_none=True)
        return JSONResponse(content=content, status_code=200)

    # ------------------------------------------------------------------
    # GET /healthz — A20 unauthenticated 200
    # ------------------------------------------------------------------

    @app.get(resolved_config.health_endpoint_path)
    async def healthz() -> dict[str, str]:
        """GET /healthz — unconditional 200 (A20).

        Returns 200 unconditionally. No authentication required. Does NOT
        expose manifest internals, principal data, or session state.

        # pragma: security-review — unauthenticated by design (A20); auth on
        # health probes defeats the purpose (liveness check must work before
        # any service principal is established).
        """
        return {"status": "ok"}

    # ------------------------------------------------------------------
    # GET /readyz — A20 unauthenticated 200/503
    # ------------------------------------------------------------------

    @app.get(resolved_config.readiness_endpoint_path, response_class=Response)
    async def readyz(request: Request) -> Response:
        """GET /readyz — 200 when all checks pass; 503 when any check fails (A20).

        Step 6a: when mode=none, always returns 200 with posture info so
        monitoring can alert on the unauthenticated posture immediately.

        Step 11: extended readiness checks:
          - principals_count == 0 → not ready (BOOT-PRINCIPALS-EMPTY)
          - rules_count == 0 → not ready (BOOT-RULES-EMPTY)
          - session_store_type == "sqlite" and not session_store_secret_resolved
            → not ready (STO-100-E)

        Phase 13 item 13: live key-store check:
          - For each channel with outbound.mode=private_key_jwt, the key store
            MUST have at least one active key. This is checked against the LIVE
            key store so a key generated mid-runtime flips readiness without
            a restart.

        # pragma: security-review — unauthenticated by design (A20).
        """
        state = request.app.state

        # Step 6a: mode=none always reports ready (empty registry/rules are
        # allowed in this mode), and includes the auth posture for monitoring.
        if state.auth_mode_none:
            anon_id = state.anonymous_principal_id or "unknown"
            return JSONResponse(
                content={
                    "ready": True,
                    "auth_mode": "none",
                    "anonymous_principal": anon_id,
                },
                status_code=200,
            )

        # Step 11: accumulate all failing checks so the response body is
        # exhaustive — operators can fix all problems in one pass.
        reasons: list[dict[str, str]] = []

        # Check 1: principal registry loaded and non-empty.
        principals_count: int | None = getattr(state, "principals_count", None)
        if principals_count is not None and principals_count == 0:
            reasons.append(
                {
                    "code": "BOOT-PRINCIPALS-EMPTY",
                    "detail": "Principal registry is empty; no principals loaded.",
                }
            )
        elif not getattr(state, "registry_loaded", True):
            reasons.append(
                {
                    "code": "BOOT-PRINCIPALS-EMPTY",
                    "detail": "Principal registry was not loaded.",
                }
            )

        # Check 2: relationship rules non-empty.
        rules_count: int | None = getattr(state, "rules_count", None)
        if rules_count is not None and rules_count == 0:
            reasons.append(
                {
                    "code": "BOOT-RULES-EMPTY",
                    "detail": "Relationship rules file is empty; no rules loaded.",
                }
            )

        # Check 3: SQLite store requires a resolved server secret.
        store_type: str = getattr(state, "session_store_type", "memory")
        secret_resolved: bool = getattr(state, "session_store_secret_resolved", True)
        if store_type == "sqlite" and not secret_resolved:
            reasons.append(
                {
                    "code": "STO-100-E",
                    "detail": (
                        "SQLite session store is configured but no server secret resolved. "
                        "Set P3394_SERVER_SECRET or use --server-secret-from file:PATH."
                    ),
                }
            )

        # Phase 13 item 13: live key-store check (KEYS-MISSING).
        # Reads the key store on every /readyz call so key generation mid-runtime
        # flips the status without a restart. The try/except on the audit writer
        # pattern (Phase 12 convention) applies here: never propagate key-store
        # errors to the response path; they manifest as a KEYS-MISSING reason
        # instead (the same outcome as a missing key, which is conservative).
        if getattr(state, "check_keys_on_readyz", True):
            from p3394.keys.errors import KeysChannelNotFoundError as _KCNFRdy
            from p3394.keys.errors import KeysMissingError as _KMRdy
            from p3394.keys.store import active_key_for_channel as _active_key_rdy

            _channel_ids_rdy: list[str] = getattr(state, "private_key_jwt_channel_ids", [])
            for _cid_rdy in _channel_ids_rdy:
                try:
                    _active_key_rdy(_cid_rdy)
                except (_KCNFRdy, _KMRdy):
                    reasons.append(
                        {
                            "code": "KEYS-MISSING",
                            "detail": (
                                f"Channel '{_cid_rdy}' declares outbound.mode=private_key_jwt "
                                f"but has no active signing key. "
                                f"Run 'fone keys generate {_cid_rdy}' to create one."
                            ),
                        }
                    )
                except Exception:  # noqa: BLE001
                    # Unexpected key-store error: treat as missing key (fail-closed).
                    reasons.append(
                        {
                            "code": "KEYS-MISSING",
                            "detail": (
                                f"Channel '{_cid_rdy}': key-store check failed unexpectedly. "
                                "Check key store integrity."
                            ),
                        }
                    )

        if reasons:
            return JSONResponse(
                content={"ready": False, "reasons": reasons},
                status_code=503,
            )

        # All checks passed.
        auth_mode = "authenticated"
        for ch in manifest.channels:
            if str(ch.channel) == "openapi" and ch.security and ch.security.inbound:
                mode = ch.security.inbound.mode
                if mode is not None:
                    auth_mode = str(mode)
                break

        return JSONResponse(
            content={
                "ready": True,
                "principals_loaded": principals_count if principals_count is not None else -1,
                "rules_loaded": rules_count if rules_count is not None else -1,
                "session_store": store_type,
                "auth_mode": auth_mode,
            },
            status_code=200,
        )

    # ------------------------------------------------------------------
    # GET /.well-known/p3394-manifest — A21
    # ------------------------------------------------------------------

    @app.get(resolved_config.discovery_endpoint_path, response_class=Response)
    async def discovery() -> Response:
        """GET /.well-known/p3394-manifest — unauthenticated, cached 5 min (A21).

        Returns the manifest verbatim as JSON. MUST set
        ``Cache-Control: public, max-age=<discovery_cache_max_age_seconds>``.

        # pragma: security-review — DOC-100-W: unauthenticated by design (A21).
        # The manifest is by definition the public contract (§2 Public/Private
        # Split); exposing it is intentional. The Cache-Control header allows
        # downstream caches and registry crawlers to cache without overloading
        # the agent.
        """
        manifest_dict = json.loads(manifest.model_dump_json())
        response_body = DiscoveryResponse(manifest=manifest_dict)
        ttl = resolved_config.discovery_cache_max_age_seconds
        return JSONResponse(
            content=response_body.model_dump(mode="json"),
            status_code=200,
            headers={"Cache-Control": f"public, max-age={ttl}"},
        )

    # ------------------------------------------------------------------
    # GET /.well-known/jwks.json — Phase 13 JWKS publishing (item 5)
    # ------------------------------------------------------------------
    #
    # Mounted only when:
    #   - outbound.jwks_publish is True (operator declaration), OR
    #   - the key store already has active/retiring keys for the channel.
    #
    # Independence from inbound auth mode: the route is added regardless of
    # security.inbound.mode — a mode=none server still publishes its own keys
    # so peers can verify its outbound signed assertions.
    #
    # Rate-limit coverage: _AuthRateLimitMiddleware wraps all routes (when
    # auth_mode_none=False).  Because the JWKS endpoint never returns 401,
    # it does not consume tokens on its own, but an IP that has exhausted its
    # bucket from prior auth failures will be blocked at the pre-check before
    # any key-store I/O occurs — satisfying the Phase 12 per-IP protection.
    # Plan: plan/phase-13-asymmetric-keys.md §"Implementation" item 5.
    if should_mount_jwks_route(manifest):
        _jwks_handler = jwks_route_handler(manifest)
        app.get(
            "/.well-known/jwks.json",
            response_class=Response,
            # pragma: security-review — unauthenticated by design (Phase 13 §5).
            # Only Ed25519 public keys are served; no private material escapes.
        )(_jwks_handler)
        logger.debug(
            "JWKS publish route mounted at /.well-known/jwks.json for manifest %r",
            [ch.id for ch in manifest.channels if str(ch.channel) == "openapi"],
        )

    return app


# ---------------------------------------------------------------------------
# OpenApiUvicornRunner — helper for ``fone serve --openapi``
# ---------------------------------------------------------------------------


class OpenApiUvicornRunner:
    """Helper for ``fone serve --openapi``.

    Wraps ``uvicorn.run`` with the FastAPI app ``build_openapi_app`` produced.

    Lifecycle: uvicorn handles SIGTERM / SIGINT; on shutdown the runner
    closes any in-flight connections. ``run`` blocks until uvicorn exits and
    returns uvicorn's exit code.

    Step 7 (Phase M §7 Deliverable E): when a ``token_extractor`` that owns
    a ``JwksKeyResolver`` (i.e. an ``OAuth2TokenExtractor``) is supplied, the
    runner tracks it and calls ``aclose()`` after uvicorn exits.  This cancels
    the background JWKS refresh task and releases the HTTP client, preventing
    task leaks across test runs.

    Plan: plan/phase-05-openapi.md §5.2 Public API.
    Plan: plan/phase-m-auth-uplift.md §7 (Step 7 Deliverable E — JWKS lifecycle).
    """

    def __init__(
        self,
        app: FastAPI,
        *,
        host: str = "127.0.0.1",
        port: int = 8000,
        workers: int = 1,
        token_extractor: object | None = None,
    ) -> None:
        """Initialise the runner.

        Args:
            app: The FastAPI application to run under uvicorn.
            host: Uvicorn bind host.
            port: Uvicorn bind port.
            workers: Uvicorn worker count.
            token_extractor: Optional token extractor to close on shutdown.
                When the extractor has an ``aclose()`` coroutine method (e.g.
                ``OAuth2TokenExtractor``), it is awaited after uvicorn exits.
                This releases the JWKS resolver background task and HTTP client.
        """
        self._app = app
        self._host = host
        self._port = port
        self._workers = workers
        self._token_extractor = token_extractor

    def run(self) -> int:  # pragma: no cover — uvicorn.run blocks the process
        """Start the uvicorn server. Blocks until shutdown. Returns exit code."""
        uvicorn.run(
            self._app,
            host=self._host,
            port=self._port,
            workers=self._workers,
        )
        # Teardown: close the token extractor (releases JWKS background task).
        self._close_extractor_sync()
        return 0

    def _close_extractor_sync(self) -> None:  # pragma: no cover
        """Call aclose() on the token extractor synchronously after uvicorn exits.

        Creates a minimal event loop if needed (uvicorn may have closed its loop).
        Safe to call from a synchronous context after uvicorn.run() returns.
        """
        import asyncio
        import inspect

        extractor = self._token_extractor
        if extractor is None:
            return
        aclose = getattr(extractor, "aclose", None)
        if aclose is None or not callable(aclose):
            return

        coro = aclose()
        if not inspect.isawaitable(coro):
            return

        try:
            loop = asyncio.get_event_loop()
            if loop.is_closed():
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

        try:
            loop.run_until_complete(coro)
        except Exception:  # noqa: BLE001
            logger.debug(
                "OpenApiUvicornRunner: token_extractor.aclose() raised during shutdown",
                exc_info=True,
            )

    async def stop(self) -> None:
        """Async teardown: close the token extractor.

        Call this when the runner is used in an async context (e.g. integration
        tests that spin up the server in-process via ``asyncio.to_thread``).
        Not called during normal ``run()`` (uvicorn.run is synchronous);
        ``run()`` calls ``_close_extractor_sync()`` instead.
        """
        extractor = self._token_extractor
        if extractor is None:
            return
        aclose = getattr(extractor, "aclose", None)
        if aclose is not None and callable(aclose):
            try:
                await aclose()
            except Exception:  # noqa: BLE001
                logger.debug(
                    "OpenApiUvicornRunner.stop: token_extractor.aclose() raised",
                    exc_info=True,
                )
