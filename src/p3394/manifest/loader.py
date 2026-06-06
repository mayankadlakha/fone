"""YAML/JSON loader for P3394 agent manifests.

# Spec: specs/01-agent-manifest.md
# Plan: plan/phase-02-manifest.md §5.1

Design decisions (from plan/phase-02-manifest.md §3):
  A2: YAML primary / JSON accepted. pyyaml's yaml.safe_load only.
      Format sniff by extension with format= override.
      ManifestLoadError(path, reason, line, column) on I/O or parse failure.
  A5: Declaration-time validation only; no runtime state.
  A8: Loader is synchronous — pure file read + parse, no async.
  A10: Imports only from stdlib, pydantic, pyyaml, p3394.umf, p3394.manifest.models.

Notes:
- yaml.safe_load only — no custom tags, no yaml.load (injection surface).
- pyyaml line/column are 0-indexed; the loader converts to 1-indexed for the report.
- The loader accepts both wrapped (agent_manifest: {...}) and unwrapped documents.
  If the top-level document has exactly one key "agent_manifest", the value is
  unwrapped before binding; otherwise the document is treated as the root directly.
"""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml

from p3394.logging import MANIFEST, get_logger
from p3394.manifest.models import AgentManifest

__all__ = [
    "ManifestLoadError",
    "ManifestFormat",
    "load_manifest",
    "load_manifest_from_string",
]

_log = get_logger(MANIFEST)


# ---------------------------------------------------------------------------
# Public error type
# ---------------------------------------------------------------------------


class ManifestLoadError(ValueError):
    """Raised when a manifest file cannot be read or parsed before binding.

    Attributes:
        path: The file path being loaded.
        reason: Human-readable description of the failure.
        line: 1-indexed line number (when available from the parser).
        column: 1-indexed column number (when available from the parser).
    """

    def __init__(
        self,
        path: Path,
        reason: str,
        line: int | None = None,
        column: int | None = None,
    ) -> None:
        self.path = path
        self.reason = reason
        self.line = line
        self.column = column
        location = ""
        if line is not None:
            location = f" (line {line}"
            if column is not None:
                location += f", column {column}"
            location += ")"
        super().__init__(f"{path}: {reason}{location}")


# ---------------------------------------------------------------------------
# Format enumeration
# ---------------------------------------------------------------------------


class ManifestFormat(StrEnum):
    """Supported manifest file formats."""

    YAML = "yaml"
    JSON = "json"


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

_YAML_EXTENSIONS = frozenset({".yaml", ".yml"})
_JSON_EXTENSIONS = frozenset({".json"})


def _sniff_format(path: Path) -> ManifestFormat:
    """Determine the format from the file extension.

    Args:
        path: Path to the manifest file.

    Returns:
        ManifestFormat.YAML or ManifestFormat.JSON.

    Raises:
        ManifestLoadError: If the extension is not recognised.
    """
    suffix = path.suffix.lower()
    if suffix in _YAML_EXTENSIONS:
        return ManifestFormat.YAML
    if suffix in _JSON_EXTENSIONS:
        return ManifestFormat.JSON
    raise ManifestLoadError(
        path,
        f"Cannot sniff format from extension {path.suffix!r}. "
        "Use the format= parameter to specify 'yaml' or 'json' explicitly.",
    )


def _unwrap_if_needed(data: Any, path: Path) -> Any:  # noqa: ANN401 — parsed YAML/JSON is genuinely dynamic
    """Unwrap agent_manifest: wrapper if present.

    Section 6 exemplar instances wrap the manifest under ``agent_manifest:``.
    Section 1 exemplar instance does not. The loader accepts both.

    Args:
        data: Parsed document (dict or other).
        path: Path used for error reporting.

    Returns:
        The (possibly unwrapped) dict.
    """
    if isinstance(data, dict) and list(data.keys()) == ["agent_manifest"]:
        wrapped = data["agent_manifest"]
        _log.debug("%s: unwrapped agent_manifest: wrapper", path)
        return wrapped
    return data


def _parse_yaml(source: str, path: Path) -> Any:  # noqa: ANN401 — parsed YAML is genuinely dynamic
    """Parse YAML source, converting errors to ManifestLoadError.

    Args:
        source: YAML text to parse.
        path: Path for error reporting.

    Returns:
        Parsed Python object.

    Raises:
        ManifestLoadError: On YAML parse failure or empty document.
    """
    try:
        data = yaml.safe_load(source)
    except yaml.YAMLError as exc:
        line: int | None = None
        column: int | None = None
        # pyyaml provides a problem_mark attribute when available; it is 0-indexed
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            line = mark.line + 1  # convert 0-indexed to 1-indexed
            column = mark.column + 1
        problem = getattr(exc, "problem", str(exc))
        raise ManifestLoadError(path, f"YAML parse error: {problem}", line, column) from exc
    if data is None:
        raise ManifestLoadError(path, "Manifest file is empty or contains only null.")
    return data


def _parse_json(source: str, path: Path) -> Any:  # noqa: ANN401 — parsed JSON is genuinely dynamic
    """Parse JSON source, converting errors to ManifestLoadError.

    Args:
        source: JSON text to parse.
        path: Path for error reporting.

    Returns:
        Parsed Python object.

    Raises:
        ManifestLoadError: On JSON parse failure or empty document.
    """
    if not source.strip():
        raise ManifestLoadError(path, "Manifest file is empty.")
    try:
        return json.loads(source)
    except json.JSONDecodeError as exc:
        raise ManifestLoadError(
            path,
            f"JSON parse error: {exc.msg}",
            exc.lineno,
            exc.colno,
        ) from exc


def _bind(data: Any, path: Path) -> AgentManifest:  # noqa: ANN401 — model_validate accepts Any
    """Bind a parsed dict to AgentManifest, re-raising ValidationError as-is.

    Args:
        data: Parsed and (possibly unwrapped) dict.
        path: Path for error reporting (not used here; ValidationError propagates).

    Returns:
        A fully validated AgentManifest instance.

    Raises:
        pydantic.ValidationError: On binding failure.
    """
    return AgentManifest.model_validate(data)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def load_manifest(
    path: Path,
    *,
    format: ManifestFormat | None = None,
) -> AgentManifest:
    """Load and bind a manifest from a file on disk.

    Reads the file, dispatches to yaml.safe_load / json.loads based on the
    file extension (or the explicit ``format`` override), unwraps the
    ``agent_manifest:`` wrapper if present, and returns a validated
    ``AgentManifest``.

    Args:
        path: Path to the manifest file (.yaml, .yml, or .json).
        format: Explicit format override. When ``None``, the format is inferred
            from the file extension. Pass ``ManifestFormat.YAML`` or
            ``ManifestFormat.JSON`` to force a specific parser.

    Returns:
        A fully validated ``AgentManifest`` instance.

    Raises:
        ManifestLoadError: If the file cannot be read, the extension is
            unrecognised (when format is None), or the YAML/JSON cannot be
            parsed. Line and column information is included when the underlying
            parser provides it.
        pydantic.ValidationError: If the parsed document fails Pydantic binding.
            The caller (e.g. the CLI subcommand) converts this to a structured
            report.
    """
    resolved = format if format is not None else _sniff_format(path)

    try:
        source = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ManifestLoadError(path, f"Cannot read file: {exc}") from exc

    if resolved == ManifestFormat.YAML:
        data = _parse_yaml(source, path)
    else:
        data = _parse_json(source, path)

    data = _unwrap_if_needed(data, path)
    return _bind(data, path)


def load_manifest_from_string(
    source: str,
    *,
    format: ManifestFormat,
) -> AgentManifest:
    """Load and bind a manifest from an in-memory string.

    Used by tests and the CLI ``--stdin`` flag (Phase 4). The ``format``
    parameter is required because there is no filename to sniff.

    Args:
        source: The manifest text (YAML or JSON).
        format: The format of ``source``; MUST be supplied explicitly.

    Returns:
        A fully validated ``AgentManifest`` instance.

    Raises:
        ManifestLoadError: If the source cannot be parsed. Line and column
            information is included when the underlying parser provides it.
            The ``path`` in the error is ``Path("<string>")``.
        pydantic.ValidationError: If the parsed document fails Pydantic binding.
    """
    _path = Path("<string>")
    if format == ManifestFormat.YAML:
        data = _parse_yaml(source, _path)
    else:
        data = _parse_json(source, _path)

    data = _unwrap_if_needed(data, _path)
    return _bind(data, _path)
