"""Fixture-index loader for the conformance harness.

# Spec: specs/06-conformance-levels.md
# Plan: plan/phase-09-conformance-harness.md §3 (A15)

Phase 9's fixture catalogue is mostly POINTERS into existing per-phase
trees (Phase 1 ``tests/umf/fixtures/``, Phase 2 ``tests/manifest/
fixtures/``, Phase 3 ``tests/security/fixtures/``, Phase 6 + 7
``tests/session/fixtures/negative/``).  ``fixture_index.yaml`` keys
those paths by R-code so checkers can locate positives + negatives
mechanically.

Each sub-agent owns the section of ``fixture_index.yaml`` keyed to its
R-codes.  The orchestrator merges the final document post-merge and
cross-validates that every R-code has at least one positive fixture
(and where applicable, one negative).
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict

__all__ = [
    "FixtureEntry",
    "FixtureIndex",
    "FixtureIndexError",
]


class FixtureIndexError(ValueError):
    """Raised when ``fixture_index.yaml`` is malformed or unreadable."""


class FixtureEntry(BaseModel):
    """One fixture pointer.

    ``path`` is repository-rooted (not absolute) so the index is portable
    across workspaces.  ``expected_status`` is the harness's expected
    finding outcome when the named fixture is fed through the relevant
    checker; ``sub_code`` (when set) is the §-area sub-code (A13) the
    fixture is meant to exercise (e.g. ``SBV-001`` for a depth-exceeding
    semantic-block envelope).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    path: Path
    expected_status: Literal["pass", "fail", "skip"]
    sub_code: str | None = None
    note: str | None = None


class FixtureIndex(BaseModel):
    """Mapping from R-code → list of fixture entries.

    The YAML shape is:

    .. code-block:: yaml

        requirements:
          R1.3:
            - path: tests/manifest/fixtures/manifest_minimal.yaml
              expected_status: pass
            - path: tests/conformance/fixtures/negative/l1_no_channel_tuple.yaml
              expected_status: fail
              note: "manifest declares zero identity tuples"

    Pre-land seeds the document with section-marker comments only;
    sub-agents append their R-code entries in disjoint blocks.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    requirements: dict[str, list[FixtureEntry]]

    @classmethod
    def load(cls, path: Path) -> FixtureIndex:
        """Read ``fixture_index.yaml`` from disk and parse.

        Raises:
            FixtureIndexError: on I/O or YAML failure or schema mismatch.
        """

        try:
            raw = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise FixtureIndexError(f"cannot read fixture index {path!s}: {exc}") from exc

        try:
            doc = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            raise FixtureIndexError(f"malformed YAML in {path!s}: {exc}") from exc

        if doc is None:
            doc = {"requirements": {}}
        if not isinstance(doc, dict):
            raise FixtureIndexError(
                f"fixture index root must be a mapping, got {type(doc).__name__}",
            )
        # Allow an empty document (pre-land seed) without forcing every sub-agent
        # to materialise its key first.
        doc.setdefault("requirements", {})
        if doc["requirements"] is None:
            doc["requirements"] = {}

        try:
            return cls.model_validate(doc)
        except Exception as exc:  # pragma: no cover - re-raised with context
            raise FixtureIndexError(f"schema mismatch in {path!s}: {exc}") from exc

    def for_code(self, code: str) -> list[FixtureEntry]:
        """Return fixtures registered under ``code``; empty list if none."""

        return list(self.requirements.get(code, []))

    def codes(self) -> list[str]:
        """Return every registered R-code, sorted lexicographically."""

        return sorted(self.requirements.keys())
