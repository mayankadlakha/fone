"""Workspace-root constrained file tools."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Final

from p3394_ws_agent.config import WsAgentFilesConfig
from p3394_ws_agent.llm.base import ToolExecutionError, ToolPolicyViolation, ToolSpec, redact
from p3394_ws_agent.tools.base import Tool, ToolResult, build_observation, required_str

__all__ = [
    "FileToolContext",
    "build_file_tools",
]


_SECRET_FILENAMES: Final[frozenset[str]] = frozenset({".env"})
_SECRET_SUFFIXES: Final[tuple[str, ...]] = (".pem", ".key", ".p12", ".pfx")
_BINARY_PROBE_BYTES: Final[int] = 1024


@dataclass(frozen=True)
class FileToolContext:
    """Resolved project and file-root policy for file tools."""

    project_root: Path
    config: WsAgentFilesConfig

    @property
    def roots(self) -> tuple[Path, ...]:
        """Allowed roots as resolved absolute paths."""
        return tuple(_resolve_inside(self.project_root, root) for root in self.config.roots)

    def resolve(self, path: str) -> Path:
        """Resolve a model path and require that it stays inside configured roots."""
        candidate = _resolve_inside(self.project_root, Path(path))
        if not any(_is_relative_to(candidate, root) for root in self.roots):
            raise ToolPolicyViolation(f"path is outside allowed file roots: {path}")
        _reject_secret_path(candidate, self.project_root)
        return candidate


def build_file_tools(context: FileToolContext) -> dict[str, Tool]:
    """Build read, write, edit, and list tools for the resolved file policy."""
    return {
        "read_file": Tool(
            spec=ToolSpec(
                name="read_file",
                description="Read a bounded UTF-8 text file from the allowed workspace roots.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "start_line": {"type": "integer"},
                        "max_lines": {"type": "integer"},
                    },
                    "required": ["path"],
                    "additionalProperties": False,
                },
            ),
            handler=lambda arguments: read_file(arguments, context=context),
        ),
        "write_file": Tool(
            spec=ToolSpec(
                name="write_file",
                description=(
                    "Create or replace a UTF-8 text file under the allowed workspace roots."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "content": {"type": "string"},
                        "create_dirs": {"type": "boolean"},
                    },
                    "required": ["path", "content"],
                    "additionalProperties": False,
                },
            ),
            handler=lambda arguments: write_file(arguments, context=context),
        ),
        "edit_file": Tool(
            spec=ToolSpec(
                name="edit_file",
                description="Replace exact text in a UTF-8 file under the allowed workspace roots.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "old_text": {"type": "string"},
                        "new_text": {"type": "string"},
                        "expected_replacements": {"type": "integer"},
                    },
                    "required": ["path", "old_text", "new_text"],
                    "additionalProperties": False,
                },
            ),
            handler=lambda arguments: edit_file(arguments, context=context),
        ),
        "list_dir": Tool(
            spec=ToolSpec(
                name="list_dir",
                description="List files and directories under the allowed workspace roots.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "recursive": {"type": "boolean"},
                        "max_entries": {"type": "integer"},
                    },
                    "required": ["path"],
                    "additionalProperties": False,
                },
            ),
            handler=lambda arguments: list_dir(arguments, context=context),
        ),
    }


def read_file(arguments: object, *, context: FileToolContext) -> ToolResult:
    """Read a bounded slice of a text file."""
    if not isinstance(arguments, dict):
        raise ToolExecutionError("read_file arguments must be an object")
    path = context.resolve(required_str(arguments, "path"))
    start_line = _optional_positive_int(arguments, "start_line", default=1)
    assert start_line is not None
    max_lines = _optional_positive_int(arguments, "max_lines", default=None)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ToolExecutionError(f"failed to read {path}: {exc}") from exc
    _reject_binary(raw, path)
    truncated_bytes = len(raw) > context.config.max_read_bytes
    text = raw[: context.config.max_read_bytes].decode("utf-8", errors="replace")
    lines = text.splitlines(keepends=True)
    selected = lines[start_line - 1 :]
    truncated_lines = False
    if max_lines is not None and len(selected) > max_lines:
        selected = selected[:max_lines]
        truncated_lines = True
    content = "".join(selected)
    if truncated_bytes:
        content += "\n[truncated: max_read_bytes reached]"
    if truncated_lines:
        content += "\n[truncated: max_lines reached]"
    return ToolResult(
        content=build_observation(
            tool="read_file",
            source_type="file",
            source=_display_path(path, context.project_root),
            content=redact(content),
            metadata={
                "start_line": start_line,
                "max_lines": max_lines,
                "max_read_bytes": context.config.max_read_bytes,
            },
        )
    )


def write_file(arguments: object, *, context: FileToolContext) -> ToolResult:
    """Create or replace a UTF-8 text file."""
    if not isinstance(arguments, dict):
        raise ToolExecutionError("write_file arguments must be an object")
    path = context.resolve(required_str(arguments, "path"))
    content = _required_text(arguments, "content")
    _reject_binary_text(content, path)
    create_dirs = _optional_bool(arguments, "create_dirs", default=False)
    if not path.parent.exists():
        if not create_dirs:
            raise ToolExecutionError(f"parent directory does not exist: {path.parent}")
        path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise ToolExecutionError(f"failed to write {path}: {exc}") from exc
    return ToolResult(
        content=build_observation(
            tool="write_file",
            source_type="file",
            source=_display_path(path, context.project_root),
            content="wrote file",
            metadata={"bytes": len(content.encode("utf-8"))},
        )
    )


def edit_file(arguments: object, *, context: FileToolContext) -> ToolResult:
    """Perform an exact text replacement."""
    if not isinstance(arguments, dict):
        raise ToolExecutionError("edit_file arguments must be an object")
    path = context.resolve(required_str(arguments, "path"))
    old_text = required_str(arguments, "old_text")
    new_text = _required_text(arguments, "new_text")
    _reject_binary_text(new_text, path)
    expected = _optional_positive_int(arguments, "expected_replacements", default=None)
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ToolExecutionError(f"refusing to edit non-UTF-8 file: {path}") from exc
    except OSError as exc:
        raise ToolExecutionError(f"failed to read {path}: {exc}") from exc
    replacements = text.count(old_text)
    if replacements == 0:
        raise ToolExecutionError("old_text was not found")
    if expected is not None and replacements != expected:
        raise ToolExecutionError(
            f"expected {expected} replacement(s), found {replacements}"
        )
    try:
        path.write_text(text.replace(old_text, new_text), encoding="utf-8")
    except OSError as exc:
        raise ToolExecutionError(f"failed to write {path}: {exc}") from exc
    return ToolResult(
        content=build_observation(
            tool="edit_file",
            source_type="file",
            source=_display_path(path, context.project_root),
            content="edited file",
            metadata={"replacements": replacements},
        )
    )


def list_dir(arguments: object, *, context: FileToolContext) -> ToolResult:
    """List a directory without dumping hidden secret-bearing paths."""
    if not isinstance(arguments, dict):
        raise ToolExecutionError("list_dir arguments must be an object")
    path = context.resolve(required_str(arguments, "path"))
    recursive = _optional_bool(arguments, "recursive", default=False)
    max_entries = _optional_positive_int(arguments, "max_entries", default=200)
    assert max_entries is not None
    if not path.is_dir():
        raise ToolExecutionError(f"not a directory: {path}")
    iterator = path.rglob("*") if recursive else path.iterdir()
    entries: list[str] = []
    truncated = False
    for child in sorted(iterator):
        if _is_secret_path(child, context.project_root):
            continue
        marker = "/" if child.is_dir() else ""
        entries.append(f"{_display_path(child, context.project_root)}{marker}")
        if len(entries) >= max_entries:
            truncated = True
            break
    content = "\n".join(entries) if entries else "<empty>"
    if truncated:
        content += "\n[truncated: max_entries reached]"
    return ToolResult(
        content=build_observation(
            tool="list_dir",
            source_type="directory",
            source=_display_path(path, context.project_root),
            content=content,
            metadata={"recursive": recursive, "max_entries": max_entries},
        )
    )


def _resolve_inside(project_root: Path, path: Path) -> Path:
    base = path if path.is_absolute() else project_root / path
    return base.resolve(strict=False)


def _reject_secret_path(path: Path, project_root: Path) -> None:
    if _is_secret_path(path, project_root):
        display = _display_path(path, project_root)
        raise ToolPolicyViolation(f"path is protected from file tools: {display}")


def _is_secret_path(path: Path, project_root: Path) -> bool:
    display = _display_path(path, project_root)
    parts = Path(display).parts
    if path.name in _SECRET_FILENAMES or path.name.startswith(".env."):
        return True
    if path.suffix.lower() in _SECRET_SUFFIXES:
        return True
    protected_parts = (
        (".p3394", "ws-agent", "keys"),
        (".p3394", "ws-agent", "wallet"),
    )
    return any(_contains_parts(parts, protected) for protected in protected_parts)


def _contains_parts(parts: tuple[str, ...], protected: tuple[str, ...]) -> bool:
    length = len(protected)
    return any(parts[index : index + length] == protected for index in range(len(parts)))


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _display_path(path: Path, project_root: Path) -> str:
    try:
        return str(path.relative_to(project_root))
    except ValueError:
        return str(path)


def _optional_positive_int(
    arguments: dict[str, object],
    key: str,
    *,
    default: int | None,
) -> int | None:
    value = arguments.get(key, default)
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ToolExecutionError(f"{key} must be a positive integer")
    return value


def _optional_bool(arguments: dict[str, object], key: str, *, default: bool) -> bool:
    value = arguments.get(key, default)
    if not isinstance(value, bool):
        raise ToolExecutionError(f"{key} must be a boolean")
    return value


def _required_text(arguments: dict[str, object], key: str) -> str:
    value = arguments.get(key)
    if not isinstance(value, str):
        raise ToolExecutionError(f"{key} must be a string")
    return value


def _reject_binary(raw: bytes, path: Path) -> None:
    if b"\x00" in raw[:_BINARY_PROBE_BYTES]:
        raise ToolExecutionError(f"refusing to read binary-looking file: {path}")


def _reject_binary_text(text: str, path: Path) -> None:
    if "\x00" in text:
        raise ToolExecutionError(f"refusing to write binary-looking content: {path}")
