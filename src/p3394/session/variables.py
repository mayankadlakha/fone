"""@@VarName context-variable resolver for Phase 6 session context.

Phase 6 deliverable per plan/phase-06-session-core.md §5.2.

Implements per-session ``@@VarName`` substitution (spec §4 lines 323–335,
line 752). Phase 6 supports **per-session resolution only** — no ancestor
walk, no cross-session lookup. Phase 7 extends with ``passed_variables``
materialization and parent-session ancestry.

Public API:
  - ``_VAR_PATTERN``: compiled regex for ``@@[A-Za-z_][A-Za-z0-9_]*``.
  - ``ContextVariableNotFound``: error raised on undefined ``@@VarName``
    references (CTX-100).
  - ``resolve_variables(text, context)``: substitute all ``@@Name``
    references; raises on the first undefined name.
  - ``find_variable_references(text)``: return the list of names referenced
    without resolving.

Plan: plan/phase-06-session-core.md §5.2 (CTX-100), A16 (no Phase 7+ deps).
Spec: specs/04-session.md lines 323–335, line 752.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from p3394.session.context import SessionContext

__all__ = [
    "ContextVariableNotFound",
    "find_variable_references",
    "resolve_variables",
]

# ---------------------------------------------------------------------------
# Regex pattern — matches ``@@Name`` where Name is an identifier.
# Groups:
#   group(0): the full match including ``@@``
#   group(1): the name without ``@@``
# ---------------------------------------------------------------------------

_VAR_PATTERN: re.Pattern[str] = re.compile(r"@@([A-Za-z_][A-Za-z0-9_]*)")

# Cap on the ``available`` list in ContextVariableNotFound to prevent
# unbounded error messages for large variable sets (plan §5.2).
_MAX_AVAILABLE_VARS = 50


# ---------------------------------------------------------------------------
# Exception
# ---------------------------------------------------------------------------


class ContextVariableNotFound(Exception):
    """Raised when ``@@VarName`` references an undefined context variable.

    CTX-100: per-session resolution only; no ancestor walk.

    Args:
        name: The undefined variable name (without ``@@``).
        available: The list of currently defined variable names. Truncated
            to ``_MAX_AVAILABLE_VARS`` with an ellipsis marker when the
            session has many variables (prevents oversized error messages).

    Attributes:
        name: The undefined variable name.
        available: The (possibly truncated) list of available names.
    """

    def __init__(self, name: str, available: list[str]) -> None:
        self.name = name
        # Truncate to prevent unbounded error messages (plan §5.2 cap).
        if len(available) > _MAX_AVAILABLE_VARS:
            truncated = available[:_MAX_AVAILABLE_VARS] + ["…"]
        else:
            truncated = list(available)
        self.available = truncated
        super().__init__(
            f"context variable @@{name} is not defined in the current session "
            f"(CTX-100); available variables: {truncated!r}"
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def resolve_variables(text: str, context: SessionContext) -> str:
    """Substitute ``@@VarName`` references against ``context.context_variables``.

    Phase 6 semantics: per-session resolution **only**. No ancestor walk —
    even if a ``parent_session_id`` were present on the session record
    (which Phase 6 rejects at bootstrap), the resolver does NOT traverse it.
    Phase 7 augments this function with ``passed_variables`` materialization.

    Substitution is performed left-to-right in a single pass using
    ``re.sub`` with a replacement function, which handles overlapping and
    adjacent references correctly.

    Args:
        text: The template string to resolve. May contain zero or more
            ``@@Name`` references.
        context: The current ``SessionContext``; ``context_variables`` is
            the sole lookup scope.

    Returns:
        The resolved string with all ``@@Name`` references replaced by
        their ``str()`` values.

    Raises:
        ContextVariableNotFound: on the **first** undefined ``@@Name``
            reference encountered (CTX-100). Resolution stops immediately;
            subsequent references are not checked.
    """
    vars_dict = context.context_variables
    # Collect available names once for the error report.
    available_names = sorted(vars_dict.keys())

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in vars_dict:
            raise ContextVariableNotFound(name, available_names)
        return str(vars_dict[name])

    return _VAR_PATTERN.sub(_replace, text)


def find_variable_references(text: str) -> list[str]:
    """Return the list of ``@@VarName`` names referenced in ``text``.

    Does **not** resolve the variables — purely extracts the names as they
    appear left-to-right. Useful for pre-validating templates before a
    ``SessionContext`` is available.

    Duplicate references are included in the output (once per occurrence,
    preserving order).

    Args:
        text: The template string to scan.

    Returns:
        An ordered list of variable names (without ``@@``). Empty list
        when no references are found.
    """
    return [m.group(1) for m in _VAR_PATTERN.finditer(text)]
