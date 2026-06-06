"""OpenAPI 3.1 document emitter for the P3394 agent manifest (Phase 5).

Sub-agent 5.5 deliverable per plan/phase-05-openapi.md §5.5.

``emit_openapi_document`` walks ``manifest.capability.declarations`` and
``manifest.capability.bindings``, materialises each capability as an
OpenAPI 3.1 operation, and serialises the result to JSON (stdout or a
file).

Offline-first (A12): the emitter does NOT instantiate the FastAPI app.
Tests assert that the canonical routes in the offline document match the
live ``/openapi.json`` produced by 5.2's ``build_openapi_app``, modulo
the ``servers`` field.

New OQ (OQ-26): A12 asserts byte-level parity between offline emission
and the live ``/openapi.json``. However, DOC-003 requires the offline
emitter to add per-capability paths (e.g. ``POST /echo``) that the live
FastAPI app does NOT add — so byte-level parity across the full path set
is currently impossible. The parity test compares only the canonical
routes that both outputs share; any per-capability routes appear only in
the offline document. The orchestrator should resolve OQ-26 in a
post-Phase-5 amendment (either add per-capability routes to the FastAPI
app or relax the parity invariant for those paths).

DOC-001: every capability MUST have ``input_schema`` and
             ``output_schema``.
DOC-002: ``output`` path MUST be writable (or None for stdout).
DOC-003: emitted ``paths`` MUST include ``/m``, ``/p``, ``/z``,
         ``/healthz``, ``/readyz``, ``/.well-known/p3394-manifest``,
         plus one ``POST /<name>`` per declared capability.
DOC-100-W: ``/.well-known/p3394-manifest`` is unauthenticated by design
           (A21); the path is annotated with ``x-p3394-unauthenticated``.

Spec: specs/02-channel-and-channel-adapter.md.
Plan: plan/phase-05-openapi.md §3 A12, §5.5.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from p3394.manifest import AgentManifest, InlineJsonSchema
from p3394.manifest.models import SchemaDefinition

__all__ = [
    "OpenApiDocument",
    "emit_openapi_document",
]

_CITATION = "plan/phase-05-openapi.md §5.5"

# ---------------------------------------------------------------------------
# OpenApiDocument — Pydantic model for the emitted OpenAPI 3.1 document
# ---------------------------------------------------------------------------

# The model uses extra="allow" so the live-parity test can validate either
# the offline document (which has extra per-capability paths) or the live
# document (which has HTTPValidationError components) without raising.


class OpenApiDocument(BaseModel):
    """OpenAPI 3.1 document shape (subset Phase 5 cares about).

    Pydantic model rather than a free-form dict so tests can
    ``model_validate_json`` round-trip and assert structural properties.
    ``extra="allow"`` means unknown top-level keys (e.g. ``servers``,
    ``x-*`` extensions) pass through without error.

    Plan: plan/phase-05-openapi.md §5.5.
    """

    model_config = ConfigDict(extra="allow")

    openapi: Literal["3.1.0"] = "3.1.0"
    info: dict[str, object]
    servers: list[dict[str, str]] = []
    paths: dict[str, dict[str, object]]
    components: dict[str, object] = {}


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _schema_to_dict(schema: SchemaDefinition) -> dict[str, Any]:
    """Convert a ``SchemaDefinition`` to a plain JSON-compatible dict."""
    if isinstance(schema, InlineJsonSchema):
        return dict(schema.root)
    # SchemaRef: emit as {"$ref": "..."}
    return {"$ref": schema.ref}


def _capability_schema_to_request_body(schema: SchemaDefinition) -> dict[str, Any]:
    """Wrap a JSON Schema as an OpenAPI requestBody object."""
    return {
        "required": True,
        "content": {
            "application/json": {
                "schema": _schema_to_dict(schema),
            }
        },
    }


def _capability_schema_to_response(schema: SchemaDefinition) -> dict[str, Any]:
    """Wrap a JSON Schema as an OpenAPI 200-response object."""
    return {
        "200": {
            "description": "Successful Response",
            "content": {
                "application/json": {
                    "schema": _schema_to_dict(schema),
                }
            },
        }
    }


# ---------------------------------------------------------------------------
# Canonical path templates (shared between offline emitter and the live app)
# ---------------------------------------------------------------------------

# The descriptions below match the docstrings in app.py verbatim so that
# the parity test can diff route descriptions without needing to normalise.

_CANONICAL_PATHS: dict[str, dict[str, Any]] = {
    "/m": {
        "post": {
            "summary": "Post M",
            "description": (
                "POST /m — canonical UMF JSON body.\n\n"
                "Pre-Pydantic checks (A19 → 4xx):\n"
                "  - Authorization header MUST be present (HTTP-004 / EXT-001..007)\n"
                "  - Content-Type MUST be application/json or application/umf+json (HTTP-005)\n"
                "  - Body MUST be non-empty (HTTP-004)\n"
                "  - Body MUST not exceed size cap (HTTP-006, enforced by middleware)\n\n"
                "Post-Pydantic: passes to adapter.process_inbound → returns 200 with\n"
                "the AdapterPipelineResult envelope (delivered or agent.error)."
            ),
            "operationId": "post_m_m_post",
            "responses": {
                "200": {
                    "description": "Successful Response",
                }
            },
        }
    },
    "/p": {
        "post": {
            "summary": "Post P",
            "description": (
                "POST /p — text/plain prompt body.\n\n"
                "Lifted to a UMF envelope via Phase 4 normalize_p before feeding\n"
                "to adapter.process_inbound."
            ),
            "operationId": "post_p_p_post",
            "responses": {
                "200": {
                    "description": "Successful Response",
                }
            },
        }
    },
    "/z": {
        "post": {
            "summary": "Post Z",
            "description": (
                "POST /z — multipart or zip package body.\n\n"
                "Reads raw body bytes and passes to Phase 4 normalize_z (which\n"
                "accepts bytes and handles zip-in-memory without disk I/O). Per the\n"
                "plan's note on python-multipart: we read raw body bytes (option b)\n"
                "rather than using FastAPI's UploadFile form, which avoids the\n"
                "python-multipart dependency entirely and matches Phase 4's normalize_z\n"
                "API (expects bytes)."
            ),
            "operationId": "post_z_z_post",
            "responses": {
                "200": {
                    "description": "Successful Response",
                }
            },
        }
    },
    "/session/create": {
        "post": {
            "summary": "Post Session Create",
            "description": (
                "POST /session/create — bootstrap session.create via Phase 4 normalize_s.\n\n"
                "A11: uses the same SessionManagementBootstrapStub Phase 4 ships,\n"
                "via the same HandleMessageRouter. No second stub."
            ),
            "operationId": "post_session_create_session_create_post",
            "responses": {
                "200": {
                    "description": "Successful Response",
                }
            },
        }
    },
    "/session/use/{session_id}": {
        "post": {
            "summary": "Post Session Use",
            "description": (
                "POST /session/use/{session_id} — request.handle_message scoped to session."
            ),
            "operationId": "post_session_use_session_use__session_id__post",
            "parameters": [
                {
                    "name": "session_id",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string", "title": "Session Id"},
                }
            ],
            "responses": {
                "200": {
                    "description": "Successful Response",
                },
                "422": {
                    "description": "Validation Error",
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/HTTPValidationError"}
                        }
                    },
                },
            },
        }
    },
    "/session/fetch/{session_id}": {
        "post": {
            "summary": "Post Session Fetch",
            "description": "POST /session/fetch/{session_id} — session.context.fetch.",
            "operationId": "post_session_fetch_session_fetch__session_id__post",
            "parameters": [
                {
                    "name": "session_id",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string", "title": "Session Id"},
                }
            ],
            "responses": {
                "200": {
                    "description": "Successful Response",
                },
                "422": {
                    "description": "Validation Error",
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/HTTPValidationError"}
                        }
                    },
                },
            },
        }
    },
    "/session/close/{session_id}": {
        "post": {
            "summary": "Post Session Close",
            "description": (
                "POST /session/close/{session_id} — session.lifecycle.transition → CLOSED."
            ),
            "operationId": "post_session_close_session_close__session_id__post",
            "parameters": [
                {
                    "name": "session_id",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string", "title": "Session Id"},
                }
            ],
            "responses": {
                "200": {
                    "description": "Successful Response",
                },
                "422": {
                    "description": "Validation Error",
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/HTTPValidationError"}
                        }
                    },
                },
            },
        }
    },
    "/healthz": {
        "get": {
            "summary": "Healthz",
            "description": (
                "GET /healthz — unconditional 200 (A20).\n\n"
                "Returns 200 unconditionally. No authentication required. Does NOT\n"
                "expose manifest internals, principal data, or session state.\n\n"
                "# pragma: security-review — unauthenticated by design (A20); auth on\n"
                "# health probes defeats the purpose (liveness check must work before\n"
                "# any service principal is established)."
            ),
            "operationId": "healthz_healthz_get",
            "responses": {
                "200": {
                    "description": "Successful Response",
                    "content": {
                        "application/json": {
                            "schema": {
                                "additionalProperties": {"type": "string"},
                                "type": "object",
                                "title": "Response Healthz Healthz Get",
                            }
                        }
                    },
                }
            },
        }
    },
    "/readyz": {
        "get": {
            "summary": "Readyz",
            "description": (
                "GET /readyz — 200 when registry loaded; 503 when unloaded (A20).\n\n"
                "# pragma: security-review — unauthenticated by design (A20)."
            ),
            "operationId": "readyz_readyz_get",
            "responses": {
                "200": {
                    "description": "Successful Response",
                }
            },
        }
    },
    "/.well-known/p3394-manifest": {
        "get": {
            "summary": "Discovery",
            "description": (
                "GET /.well-known/p3394-manifest — unauthenticated, cached 5 min (A21).\n\n"
                "Returns the manifest verbatim as JSON. MUST set\n"
                "``Cache-Control: public, max-age=<discovery_cache_max_age_seconds>``.\n\n"
                "# pragma: security-review — DOC-100-W: unauthenticated by design (A21).\n"
                "# The manifest is by definition the public contract (§2 Public/Private\n"
                "# Split); exposing it is intentional. The Cache-Control header allows\n"
                "# downstream caches and registry crawlers to cache without overloading\n"
                "# the agent."
            ),
            "operationId": "discovery__well_known_p3394_manifest_get",
            # DOC-100-W: mark as unauthenticated for human-reviewer clarity (A21).
            "x-p3394-unauthenticated": True,
            "responses": {
                "200": {
                    "description": "Successful Response",
                }
            },
        }
    },
}

# HTTPValidationError components — emitted for routes with path parameters
# (mirrors the live FastAPI output so the parity test can compare the
# components section verbatim).
_COMPONENTS: dict[str, Any] = {
    "schemas": {
        "HTTPValidationError": {
            "properties": {
                "detail": {
                    "items": {"$ref": "#/components/schemas/ValidationError"},
                    "type": "array",
                    "title": "Detail",
                }
            },
            "type": "object",
            "title": "HTTPValidationError",
        },
        "ValidationError": {
            "properties": {
                "loc": {
                    "items": {"anyOf": [{"type": "string"}, {"type": "integer"}]},
                    "type": "array",
                    "title": "Location",
                },
                "msg": {"type": "string", "title": "Message"},
                "type": {"type": "string", "title": "Error Type"},
                "input": {"title": "Input"},
                "ctx": {"type": "object", "title": "Context"},
            },
            "type": "object",
            "required": ["loc", "msg", "type"],
            "title": "ValidationError",
        },
    }
}


# ---------------------------------------------------------------------------
# DOC-001 check
# ---------------------------------------------------------------------------


def _check_doc001(manifest: AgentManifest) -> None:
    """DOC-001: every declared capability MUST have input_schema + output_schema.

    Phase 2 already enforces input_schema at load time; this restates the
    invariant at emission time and adds the output_schema precondition.

    Raises:
        ValueError: with code DOC-001 when the invariant is violated.
    """
    if manifest.capability is None:
        return
    for decl in manifest.capability.declarations:
        if decl.output_schema is None:
            raise ValueError(
                f"DOC-001: capability '{decl.name}' is missing output_schema. "
                "Every declared capability MUST have both input_schema and "
                "output_schema for OpenAPI document emission. "
                f"Spec: {_CITATION}"
            )
        # input_schema is validated at parse time by Phase 2 (M-001-like
        # invariant); we re-check defensively here.
        if decl.input_schema is None:  # pragma: no cover — Phase 2 enforces
            raise ValueError(
                f"DOC-001: capability '{decl.name}' is missing input_schema. "
                "Every declared capability MUST have both input_schema and "
                "output_schema for OpenAPI document emission. "
                f"Spec: {_CITATION}"
            )


# ---------------------------------------------------------------------------
# Per-capability path builder (DOC-003)
# ---------------------------------------------------------------------------


def _build_capability_paths(manifest: AgentManifest) -> dict[str, dict[str, Any]]:
    """Build one POST /<name> path per declared capability (DOC-003).

    Each path uses the capability's input_schema as the requestBody and
    output_schema as the 200-response schema. The paths are sorted by
    capability name to ensure idempotent output.

    Note (OQ-26): the live FastAPI app does NOT add per-capability paths;
    the offline emitter adds them per DOC-003. The parity test compares
    only the canonical routes that both outputs share.
    """
    if manifest.capability is None:
        return {}

    paths: dict[str, dict[str, Any]] = {}
    for decl in sorted(manifest.capability.declarations, key=lambda d: d.name):
        path_key = f"/{decl.name}"
        operation: dict[str, Any] = {
            "summary": decl.name,
            "operationId": f"{decl.name}_post",
            "responses": _capability_schema_to_response(decl.output_schema),
        }
        operation["requestBody"] = _capability_schema_to_request_body(decl.input_schema)
        if decl.description:
            operation["description"] = decl.description
        paths[path_key] = {"post": operation}
    return paths


# ---------------------------------------------------------------------------
# Server URL derivation
# ---------------------------------------------------------------------------


def _derive_server_url(manifest: AgentManifest) -> str:
    """Derive a server URL from the first openapi channel tuple in the manifest.

    Falls back to an empty string if no openapi channel is found — the
    caller (or the ``--server`` CLI flag) can override.
    """
    for ch in manifest.channels:
        if ch.channel == "openapi":
            # scope ends with "/" per HTTP-001; id must not start with "/" per HTTP-002.
            base = ch.scope.rstrip("/")
            return base
    return ""


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def emit_openapi_document(
    manifest: AgentManifest,
    *,
    output: Path | None = None,
    server_url: str | None = None,
    pretty: bool = True,
) -> str:
    """Walk the manifest and emit an OpenAPI 3.1 JSON document.

    Idempotent: the same manifest + kwargs always produce byte-identical
    output (``sort_keys=True``, deterministic list ordering).

    Args:
        manifest: The agent manifest to walk.
        output: Write the document to this path. ``None`` means stdout
            (the function still returns the string; the CLI wrapper
            prints it).
        server_url: Override the ``servers[0].url`` field. Defaults to the
            ``scope`` of the first ``openapi`` channel tuple in the manifest.
        pretty: Indent with 2 spaces when ``True``; no whitespace when
            ``False``.

    Returns:
        The serialised JSON string.

    Raises:
        ValueError: DOC-001 — a declared capability is missing a schema.
        ValueError: DOC-002 — the output path is not writable.
    """
    # DOC-001 guard.
    _check_doc001(manifest)

    # Build the server block.
    resolved_server_url = server_url if server_url is not None else _derive_server_url(manifest)
    servers: list[dict[str, str]] = [{"url": resolved_server_url}] if resolved_server_url else []

    # Build canonical paths (copy deeply to avoid mutating the module-level const).
    paths: dict[str, dict[str, Any]] = {}
    for key in sorted(_CANONICAL_PATHS):
        paths[key] = json.loads(json.dumps(_CANONICAL_PATHS[key], sort_keys=True))

    # DOC-003: add per-capability paths.
    capability_paths = _build_capability_paths(manifest)
    for key in sorted(capability_paths):
        paths[key] = capability_paths[key]

    doc: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {
            "description": "IEEE P3394 v0.9.0 OpenAPI channel endpoint.",
            "title": "P3394 Agent",
            "version": "0.9.0",
        },
        "servers": servers,
        "paths": paths,
        "components": json.loads(json.dumps(_COMPONENTS, sort_keys=True)),
    }

    indent: int | None = 2 if pretty else None
    serialised = json.dumps(doc, indent=indent, sort_keys=True)

    if output is not None:
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(serialised, encoding="utf-8")
        except OSError as exc:
            raise ValueError(
                f"DOC-002: cannot write OpenAPI document to {output!r}: {exc}. Spec: {_CITATION}"
            ) from exc

    return serialised
