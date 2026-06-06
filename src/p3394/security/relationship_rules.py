"""File-backed relationship-mapping rules for the OpenAPI server.

# Plan: plan/phase-m-auth-uplift.md §"Server-side uplift" §2

Maps ``ServicePrincipal(person, org, role)`` to a ``Relationship`` using
ordered first-match rules evaluated against glob patterns per field.

## Glob matching

Pattern matching uses ``fnmatch.fnmatch`` from the stdlib. Supported
metachars: ``*`` (any sequence of characters), ``?`` (any single character),
``[seq]`` (character class). Regex is NOT supported — this is documented here
so operators know the exact matching semantics.

## On-disk format

YAML file at ``~/.p3394/relationships.yaml`` (or ``P3394_RELATIONSHIPS_FILE``
env var), mode 0600, structured as:

```yaml
rules:
  - match:
      person: "alice@*"        # fnmatch glob, optional (absent = wildcard)
      org: "acme.example"      # exact or glob, optional
      role: "service"          # exact or glob, optional
    relationship: client
    comment: "all alice@acme service principals are clients"
```

A rule with no ``match`` key at all is an implicit catch-all and is rejected
at load time with ``RULES-CATCH-ALL-FORBIDDEN``.  A rule with an explicit
``match: {}`` (empty dict) is also a catch-all — a WARNING is logged but the
rule is permitted if the operator has written a ``comment``.

The top-level ``rules:`` key allows future top-level fields (e.g.
``version:``) without breaking existing files.

## Error codes

  RULES-FILE-MODE-LOOSE       File permissions are looser than 0600.
  RULES-FILE-PARSE-FAIL       YAML parse error or schema validation failure.
  RULES-CATCH-ALL-FORBIDDEN   A rule has no ``match`` key (implicit catch-all).
  RULES-CATCH-ALL-WARNING     A rule has ``match: {}`` (explicit catch-all) — WARNING only.

## Load strategy

Load-once-at-startup, same reasoning as ``principal_store.py``.
"""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from p3394.logging import AUTH, get_logger
from p3394.security.file_mode import FileModeError, check_file_mode, write_mode_600
from p3394.umf import Relationship, ServicePrincipal

__all__ = [
    "FileRelationshipMappingRules",
    "RelationshipRule",
    "RelationshipRulesError",
    "relationships_file",
]

_LOG = get_logger(AUTH)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class RelationshipRulesError(Exception):
    """Base class for relationship-rules I/O errors.

    ``code`` is the domain-specific error code.
    ``message`` is a self-describing operator-facing string.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


class RelationshipMatchPattern(BaseModel):
    """Optional per-field glob patterns for a relationship rule.

    An absent field acts as a wildcard (matches any value).
    All present fields must match for the rule to fire.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    person: str | None = Field(
        default=None,
        description="fnmatch glob for the principal's person field. Absent = wildcard.",
    )
    org: str | None = Field(
        default=None,
        description="fnmatch glob for the principal's org field. Absent = wildcard.",
    )
    role: str | None = Field(
        default=None,
        description="fnmatch glob for the principal's role field. Absent = wildcard.",
    )


class RelationshipRule(BaseModel):
    """One rule in the ordered first-match list.

    ``match`` is the pattern to test.  An absent ``match`` field (no key in
    the YAML at all) is an implicit catch-all and is rejected at load time.
    ``match: {}`` (explicit empty dict) is an explicit catch-all; it is
    permitted only with a non-empty ``comment`` (WARNING logged).

    ``relationship`` is the ``Relationship`` value to return when the rule
    fires.

    ``comment`` is an optional operator note.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    match: RelationshipMatchPattern = Field(
        default_factory=RelationshipMatchPattern,
        description=(
            "Pattern to match against (person, org, role). "
            "Absent fields are wildcards. "
            "Absent match key (no key in YAML) is rejected; use 'match: {}' for an "
            "explicit catch-all (requires comment)."
        ),
    )
    relationship: Relationship
    comment: str | None = Field(
        default=None,
        description="Optional operator note (required when match is empty/catch-all).",
    )

    def matches(self, principal: ServicePrincipal) -> bool:
        """Return ``True`` if this rule matches *principal*.

        An absent pattern field is a wildcard (matches any value).
        Present pattern fields are evaluated with ``fnmatch.fnmatch``.
        """
        m = self.match
        if m.person is not None and not fnmatch.fnmatch(principal.person, m.person):
            return False
        if m.org is not None and not fnmatch.fnmatch(principal.org, m.org):
            return False
        return m.role is None or fnmatch.fnmatch(principal.role, m.role)

    def is_catch_all(self) -> bool:
        """Return ``True`` if all match fields are absent (catch-all rule)."""
        m = self.match
        return m.person is None and m.org is None and m.role is None


class _RulesFile(BaseModel):
    """Root YAML document shape.

    Wraps the list under a ``rules:`` key so future top-level fields
    (e.g. ``version:``) can be added without breaking existing files.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    rules: list[RelationshipRule] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _check_no_missing_match(cls, data: object) -> object:
        """Reject rules where the ``match`` key is completely absent.

        A YAML entry like::

            rules:
              - relationship: client   # no ``match`` key at all

        is an accidental catch-all and is rejected with
        ``RULES-CATCH-ALL-FORBIDDEN``.  Use ``match: {}`` instead to make
        the intent explicit.
        """
        if not isinstance(data, dict):
            return data
        raw_rules = data.get("rules", [])
        if not isinstance(raw_rules, list):
            return data
        for i, rule in enumerate(raw_rules):
            if isinstance(rule, dict) and "match" not in rule:
                raise ValueError(
                    f"RULES-CATCH-ALL-FORBIDDEN: rule at index {i} has no 'match' key — "
                    "this would silently catch all principals. "
                    "Use 'match: {}' with a 'comment' if you intend a catch-all."
                )
        return data


# ---------------------------------------------------------------------------
# File path resolution
# ---------------------------------------------------------------------------


def relationships_file() -> Path:
    """Return the path to the relationships YAML file.

    Resolution order:
      1. ``P3394_RELATIONSHIPS_FILE`` env var — used by tests and CI.
      2. ``~/.p3394/relationships.yaml`` — user-scoped default.
    """
    env_override = os.environ.get("P3394_RELATIONSHIPS_FILE")
    if env_override:
        return Path(env_override).expanduser().resolve()
    return Path.home() / ".p3394" / "relationships.yaml"


# ---------------------------------------------------------------------------
# Low-level I/O helpers
# ---------------------------------------------------------------------------


def _load_raw(path: Path) -> _RulesFile:
    """Read and validate *path* as a ``_RulesFile``.

    Also logs a WARNING for each explicit catch-all rule (``match: {}``)
    regardless of whether a ``comment`` is present.

    Raises:
        FileModeError:          If permissions are looser than 0600.
        RelationshipRulesError: On YAML parse or schema validation failure.
    """
    check_file_mode(path, error_code="RULES-FILE-MODE-LOOSE")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise RelationshipRulesError(
            "RULES-FILE-PARSE-FAIL",
            f"RULES-FILE-PARSE-FAIL: cannot parse {path}: {exc}. "
            "The file may be corrupted. Check YAML syntax and try again.",
        ) from exc
    if raw is None:
        raw = {}
    try:
        doc = _RulesFile.model_validate(raw)
    except Exception as exc:
        # Preserve RULES-CATCH-ALL-FORBIDDEN codes from the validator.
        msg = str(exc)
        if "RULES-CATCH-ALL-FORBIDDEN" in msg:
            raise RelationshipRulesError("RULES-CATCH-ALL-FORBIDDEN", msg) from exc
        raise RelationshipRulesError(
            "RULES-FILE-PARSE-FAIL",
            f"RULES-FILE-PARSE-FAIL: schema validation failed for {path}: {exc}. "
            "Ensure the file matches the expected relationships YAML structure.",
        ) from exc

    # Warn on explicit catch-alls.
    for i, rule in enumerate(doc.rules):
        if rule.is_catch_all():
            _LOG.warning(
                "RULES-CATCH-ALL-WARNING: rule at index %d in %s matches all principals "
                "(match: {}).%s",
                i,
                path,
                f" Comment: {rule.comment!r}" if rule.comment else "",
            )
    return doc


def _save_raw(path: Path, doc: _RulesFile) -> None:
    """Write *doc* to *path* at mode 0600 atomically."""
    content = yaml.dump(
        doc.model_dump(mode="json", exclude_none=True),
        default_flow_style=False,
        allow_unicode=True,
        sort_keys=True,
    )
    write_mode_600(path, content)


# ---------------------------------------------------------------------------
# Public store helpers (used by the CLI)
# ---------------------------------------------------------------------------


def add_rule(
    rule: RelationshipRule,
    *,
    path: Path | None = None,
    at_position: int | None = None,
) -> None:
    """Append or insert *rule* into the store.

    Args:
        rule:        The rule to add.
        path:        Override the file path.
        at_position: 1-based position at which to insert the rule.  ``None``
                     means append to the end.  Out-of-range values are
                     clamped to ``[1, len(rules)+1]``.
    """
    p = path or relationships_file()
    doc = _load_raw(p) if p.exists() else _RulesFile()
    rules = list(doc.rules)
    if at_position is None:
        rules.append(rule)
    else:
        idx = max(0, at_position - 1)
        rules.insert(idx, rule)
    doc = _RulesFile(rules=rules)
    _save_raw(p, doc)


def update_rule(index_1based: int, rule: RelationshipRule, *, path: Path | None = None) -> None:
    """Replace the rule at 1-based *index_1based*.

    Raises:
        RelationshipRulesError: With ``RULES-INDEX-OUT-OF-RANGE`` if *index_1based*
                                is out of range.

    Args:
        index_1based: 1-based position from ``list`` output.
        rule:         The replacement rule.
        path:         Override the file path.
    """
    p = path or relationships_file()
    doc = _load_raw(p) if p.exists() else _RulesFile()
    rules = list(doc.rules)
    idx = index_1based - 1
    if idx < 0 or idx >= len(rules):
        raise RelationshipRulesError(
            "RULES-INDEX-OUT-OF-RANGE",
            f"RULES-INDEX-OUT-OF-RANGE: index {index_1based} is out of range "
            f"(1..{len(rules)}) in {p}.",
        )
    rules[idx] = rule
    doc = _RulesFile(rules=rules)
    _save_raw(p, doc)


def remove_rule(index_1based: int, *, path: Path | None = None) -> None:
    """Remove the rule at 1-based *index_1based*.

    Raises:
        RelationshipRulesError: With ``RULES-INDEX-OUT-OF-RANGE`` if out of range.

    Args:
        index_1based: 1-based position from ``list`` output.
        path:         Override the file path.
    """
    p = path or relationships_file()
    doc = _load_raw(p) if p.exists() else _RulesFile()
    rules = list(doc.rules)
    idx = index_1based - 1
    if idx < 0 or idx >= len(rules):
        raise RelationshipRulesError(
            "RULES-INDEX-OUT-OF-RANGE",
            f"RULES-INDEX-OUT-OF-RANGE: index {index_1based} is out of range "
            f"(1..{len(rules)}) in {p}.",
        )
    rules.pop(idx)
    doc = _RulesFile(rules=rules)
    _save_raw(p, doc)


def list_rules(*, path: Path | None = None) -> list[RelationshipRule]:
    """Return all rules (empty list if the file is absent).

    Args:
        path: Override the file path.
    """
    p = path or relationships_file()
    if not p.exists():
        return []
    doc = _load_raw(p)
    return list(doc.rules)


# ---------------------------------------------------------------------------
# FileRelationshipMappingRules — runtime class implementing the Protocol
# ---------------------------------------------------------------------------


class FileRelationshipMappingRules:
    """File-backed ``RelationshipMappingRules`` for non-dev server deployments.

    Loads ``~/.p3394/relationships.yaml`` (or ``P3394_RELATIONSHIPS_FILE``)
    at construction time. Serves ``resolve()`` from in-memory rules.

    **Load-once-at-startup** — same reasoning as ``FilePrincipalMappingRegistry``.

    When the file is absent, the instance has zero rules and ``resolve()``
    always returns ``None``. Step 6 will abort startup on empty rules; here
    we only warn.

    Conforms to the ``RelationshipMappingRules`` Protocol defined in
    ``p3394.adapters.protocols``.

    Args:
        path: Override the file path (for tests; default: ``relationships_file()``).
    """

    def __init__(self, *, path: Path | None = None) -> None:
        self._path = path or relationships_file()
        self._rules: list[RelationshipRule] = []
        self._count = 0
        self._source_path = self._path
        self._load()

    def _load(self) -> None:
        """Load the rules file and build the in-memory list."""
        p = self._path
        if not p.exists():
            _LOG.warning(
                "relationships: file=%s is absent — 0 rules loaded. "
                "Run 'fone relationships add' to populate it.",
                p,
            )
            return
        try:
            rules = list_rules(path=p)
        except (FileModeError, RelationshipRulesError) as exc:
            code = getattr(exc, "code", "RULES-LOAD-FAIL")
            _LOG.error("relationships: %s — %s", code, exc)
            raise
        self._rules = rules
        self._count = len(rules)
        _LOG.info(
            "relationships: file=%s rules=%d",
            p,
            self._count,
        )

    @property
    def rule_count(self) -> int:
        """Number of rules loaded from the file."""
        return self._count

    @property
    def source_path(self) -> Path:
        """The file path that was loaded."""
        return self._source_path

    def resolve(self, principal: ServicePrincipal) -> Relationship | None:
        """Return the first matching rule's relationship, or ``None``.

        Walks the in-memory rule list in order. Returns the relationship of
        the first rule whose pattern matches *principal*, or ``None`` if no
        rule matches.

        What to do on ``None`` is a Step 6 policy decision; here we simply
        return ``None`` and let the caller decide.

        Args:
            principal: The ``ServicePrincipal`` to test.

        Returns:
            The matching ``Relationship``, or ``None``.
        """
        for rule in self._rules:
            if rule.matches(principal):
                return rule.relationship
        return None
