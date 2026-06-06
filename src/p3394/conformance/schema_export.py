"""JSON Schema export for the P3394 conformance declaration model.

Spec: specs/06-conformance-levels.md — Conformance Declaration.
Plan: plan/phase-02-manifest.md §5.3 (sub-agent 2.3).

Exports the ConformanceDeclaration model as a JSON Schema file (draft 2020-12)
into a configurable output directory (default: ``schemas/`` at the repo root).

Design decisions (from plan/phase-02-manifest.md §3):
  A1: Pydantic v2 is the single source of truth — schema emitted from
      Pydantic, never hand-written.
  A6: conformance_declaration.schema.json is a first-class artefact, separable
      from the full manifest schema, so Phase 9 can consume it without
      importing Python.

Idempotence guarantee:
  Running ``dump_all()`` twice produces byte-identical files.  This relies on
  ``sort_keys=True`` and a fixed 2-space indent in ``json.dumps``.

Mirrors ``src/p3394/umf/schema_export.py`` exactly in structure and formatting.

Usage:
  python -m p3394.conformance.schema_export            # writes to schemas/
  python -m p3394.conformance.schema_export <dir>      # writes to <dir>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from p3394.conformance.declaration import ConformanceDeclaration
from p3394.conformance.harness.report import ConformanceReport

__all__ = ["SCHEMAS", "dump_all", "main"]

# ---------------------------------------------------------------------------
# Schema registry
# ---------------------------------------------------------------------------

# Map from output file stem to the model whose schema we emit.
SCHEMAS: dict[str, type[BaseModel]] = {
    "conformance_declaration": ConformanceDeclaration,
    # Phase 9 (A22): the harness's report shape is a public artefact;
    # downstream tooling validates against this schema.
    "conformance_report": ConformanceReport,
}


def _emit_schema(model: type[BaseModel]) -> dict[str, Any]:
    """Generate the JSON Schema dict for a Pydantic BaseModel subclass.

    Args:
        model: A Pydantic BaseModel subclass.

    Returns:
        The schema as a plain Python dict, guaranteed to include ``"$schema"``.
    """
    schema: dict[str, Any] = model.model_json_schema(mode="validation")
    # Pydantic v2 emits "$schema" by default in some versions; ensure it's
    # always present.  The draft URI is fixed at draft 2020-12 which Pydantic
    # v2 targets.
    schema.setdefault("$schema", "https://json-schema.org/draft/2020-12/schema")
    return schema


def dump_all(output_dir: Path = Path("schemas")) -> None:
    """Write the conformance declaration schema to ``<output_dir>/<name>.schema.json``.

    Each file is pretty-printed JSON with 2-space indentation and stable
    (``sort_keys=True``) key ordering so that re-running is byte-identical.

    Args:
        output_dir: Directory to write schema files into.  Created if absent.

    Raises:
        OSError: If a schema file cannot be written.
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    for name, model in SCHEMAS.items():
        schema = _emit_schema(model)
        dest = output_dir / f"{name}.schema.json"
        content = json.dumps(schema, indent=2, sort_keys=True) + "\n"
        dest.write_text(content, encoding="utf-8")


def main() -> None:  # pragma: no cover — CLI entry point, exercised by integration test
    """CLI entry point: ``python -m p3394.conformance.schema_export [output_dir]``.

    Exits 0 on success, 1 on any write failure.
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
