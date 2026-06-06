"""JSON Schema export for all P3394 UMF Pydantic models.

Spec: plan/phase-01-umf.md §3 A9 and §5.5.

Exports every public UMF model as a JSON Schema file (draft 2020-12) into
a configurable output directory (default: ``schemas/`` at the repo root).

Design decisions:
  A1: Pydantic v2 is the single source of truth — schemas are emitted from
      Pydantic, never hand-written.
  A9: ``model_json_schema(mode="validation")`` with ``$defs`` for shared
      sub-models.  ``TypeAdapter`` is used for the ``SessionBody``
      discriminated union which is not itself a BaseModel subclass.

Idempotence guarantee:
  Running ``dump_all()`` twice produces byte-identical files.  This relies on
  ``sort_keys=True`` and a fixed 2-space indent in ``json.dumps``.

Usage:
  python -m p3394.umf.schema_export            # writes to schemas/
  python -m p3394.umf.schema_export <dir>      # writes to <dir>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter
from pydantic import __version__ as _pydantic_version

from p3394.umf.envelope import EnvelopeMetadata, UmfEnvelope
from p3394.umf.errors import AgentErrorBody
from p3394.umf.semantic_blocks import SemanticBlock
from p3394.umf.session_bodies import (
    SessionBody,
    SessionBudgetsUpdateBody,
    SessionChildrenUpdateBody,
    SessionContextFetchBody,
    SessionContextVariablesUpdateBody,
    SessionCreateBody,
    SessionElevationGrantBody,
    SessionElevationRequestBody,
    SessionLifecycleTransitionBody,
    SessionMemoryPointersUpdateBody,
    SessionParticipantsUpdateBody,
)

__all__ = ["SCHEMAS", "dump_all", "main"]

# ---------------------------------------------------------------------------
# Schema registry
# ---------------------------------------------------------------------------

# Map from output file stem to the model whose schema we emit.
# BaseModel subclasses are keyed directly; the SessionBody discriminated union
# (an Annotated alias, not a BaseModel) is handled separately — see dump_all().
SCHEMAS: dict[str, Any] = {
    "envelope": UmfEnvelope,
    "envelope_metadata": EnvelopeMetadata,
    "session_create": SessionCreateBody,
    "session_context_variables_update": SessionContextVariablesUpdateBody,
    "session_participants_update": SessionParticipantsUpdateBody,
    "session_budgets_update": SessionBudgetsUpdateBody,
    "session_memory_pointers_update": SessionMemoryPointersUpdateBody,
    "session_children_update": SessionChildrenUpdateBody,
    "session_lifecycle_transition": SessionLifecycleTransitionBody,
    "session_context_fetch": SessionContextFetchBody,
    # Phase 7 elevation bodies (plan A21 / A22)
    "session_elevation_request": SessionElevationRequestBody,
    "session_elevation_grant": SessionElevationGrantBody,
    # SessionBody is added via TypeAdapter below — not a BaseModel subclass
    "session_body": SessionBody,
    "semantic_block": SemanticBlock,
    "agent_error": AgentErrorBody,
}

_PYDANTIC_MAJOR = int(_pydantic_version.split(".")[0])


def _emit_schema(model_or_type: object) -> dict[str, Any]:
    """Generate the JSON Schema dict for a model or annotated type alias.

    Uses ``model_json_schema(mode="validation")`` for BaseModel subclasses and
    ``TypeAdapter(...).json_schema(mode="validation")`` for annotated aliases
    (e.g. the ``SessionBody`` discriminated union).

    Args:
        model_or_type: A Pydantic BaseModel class or an annotated type alias.
            BaseModel subclasses expose ``model_json_schema`` directly;
            annotated aliases (like the ``SessionBody`` discriminated union)
            go through ``TypeAdapter``.

    Returns:
        The schema as a plain Python dict.
    """
    schema: dict[str, Any]
    if hasattr(model_or_type, "model_json_schema"):
        # BaseModel subclasses expose model_json_schema() directly.
        # The hasattr check satisfies mypy; the attr-defined type is safe here.
        schema = model_or_type.model_json_schema(mode="validation")
    else:
        # Annotated aliases (like SessionBody) need TypeAdapter.
        adapter: TypeAdapter[Any] = TypeAdapter(model_or_type)
        schema = adapter.json_schema(mode="validation")

    # Pydantic v2 emits "$schema" by default in some versions; ensure it's
    # always present.  The draft URI is fixed at draft 2020-12 which Pydantic
    # v2 targets.
    schema.setdefault("$schema", "https://json-schema.org/draft/2020-12/schema")
    return schema


def dump_all(output_dir: Path = Path("schemas")) -> None:
    """Write all UMF model schemas to ``<output_dir>/<name>.schema.json``.

    Each file is pretty-printed JSON with 2-space indentation and stable
    (``sort_keys=True``) key ordering so that re-running is byte-identical.

    Args:
        output_dir: Directory to write schema files into.  Created if absent.

    Raises:
        OSError: If a schema file cannot be written.
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    for name, model_or_type in SCHEMAS.items():
        schema = _emit_schema(model_or_type)
        dest = output_dir / f"{name}.schema.json"
        content = json.dumps(schema, indent=2, sort_keys=True) + "\n"
        dest.write_text(content, encoding="utf-8")


def main() -> None:  # pragma: no cover — CLI entry point, exercised by integration test
    """CLI entry point: ``python -m p3394.umf.schema_export [output_dir]``.

    Exits 0 on success, 1 on any write failure.

    The ``# pragma: no cover`` comment is attached to the function def line
    only; the actual logic inside is covered by test_schema_export.py through
    the ``dump_all`` path.  ``main()`` is a thin wrapper whose only untestable
    line is the ``sys.exit(0)`` success path — any failure raises before it.
    """
    output_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("schemas")
    try:
        dump_all(output_dir)
    except OSError as exc:
        print(f"schema_export: error writing schemas: {exc}", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":  # pragma: no cover
    main()
