"""JSON Schema export for the P3394 agent manifest Pydantic model.

# Spec: specs/01-agent-manifest.md
# Plan: plan/phase-02-manifest.md §5.1

Mirrors the Phase 1 pattern in src/p3394/umf/schema_export.py:
  - model_json_schema(mode="validation")
  - JSON formatted with sorted keys, 2-space indent, trailing newline
  - Idempotent: running dump_all() twice produces byte-identical files

Usage:
  python -m p3394.manifest.schema_export            # writes to schemas/
  python -m p3394.manifest.schema_export <dir>      # writes to <dir>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from p3394.manifest.models import AgentManifest

__all__ = ["SCHEMAS", "dump_all", "main"]

# ---------------------------------------------------------------------------
# Schema registry
# ---------------------------------------------------------------------------

#: Map from output file stem to the model whose schema is emitted.
SCHEMAS: dict[str, type[BaseModel]] = {
    "manifest": AgentManifest,
}


def _emit_schema(model: type[BaseModel]) -> dict[str, Any]:
    """Generate the JSON Schema dict for a BaseModel subclass.

    Args:
        model: A Pydantic BaseModel class.

    Returns:
        The schema as a plain Python dict with a ``$schema`` key guaranteed.
    """
    schema: dict[str, Any] = model.model_json_schema(mode="validation")
    # Ensure $schema is always present (Pydantic v2 may or may not include it
    # depending on the version).
    schema.setdefault("$schema", "https://json-schema.org/draft/2020-12/schema")
    return schema


def dump_all(output_dir: Path = Path("schemas")) -> None:
    """Write all manifest model schemas to ``<output_dir>/<name>.schema.json``.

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
    """CLI entry point: ``python -m p3394.manifest.schema_export [output_dir]``.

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
