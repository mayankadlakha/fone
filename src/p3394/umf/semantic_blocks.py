"""Semantic block model and block-kind taxonomy.

Spec: specs/03-universal-message-format.md §3 "Custom semantic block types",
      specs/05-security.md §5 allowed_formats / allowed_languages /
      allowed_dsls / allow_executable_blocks.

Design decisions (plan/phase-01-umf.md §3):
  A1: Pydantic v2 is the single source of truth.
  A3: Controlled vocabularies are Enum where the spec lists finite values.
  A5: No runtime dependencies on any other phase's module.
  A6: Phase 1 validates SHAPE, not runtime STATE.
  A7: extra="forbid", populate_by_name=True, use_enum_values=False.

Scope clarification (plan §5.3):
  Phase 1 freezes the shape of a semantic block and provides a structural
  validator.  Embedding-depth enforcement and content-vs-format intersection
  are Phase 3 concerns; they are NOT implemented here.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

__all__ = [
    "SemanticBlockKind",
    "SemanticBlock",
    "count_max_embedding_depth",
]


# ---------------------------------------------------------------------------
# Enum
# ---------------------------------------------------------------------------


class SemanticBlockKind(StrEnum):
    """Structural taxonomy of semantic block kinds.

    Spec: §3 "Custom semantic block types" (informative) and §5
    allowed_formats / allowed_languages / allowed_dsls.  Kinds are a
    *structural* category; the concrete format/language/DSL is carried
    in the corresponding string fields of SemanticBlock.
    """

    PROSE = "prose"
    MARKDOWN = "markdown"
    JSON = "json"
    XML = "xml"
    YAML = "yaml"
    CODE = "code"
    DSL = "dsl"
    CITATION = "citation"
    CUSTOM = "custom"


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------


class SemanticBlock(BaseModel):
    """A typed unit of structured content carried in a UMF message body.

    Spec: §3 "Custom semantic block types", §5 semantic block policy.

    Shape-level invariants enforced here (plan §5.3):
      1. kind == CITATION → source_uri MUST be set.
      2. kind == CODE     → language MUST be set.
      3. kind == DSL      → dsl MUST be set.
      4. children is a list (possibly empty); max depth is NOT enforced —
         Phase 3 wires count_max_embedding_depth into the adapter boundary
         validator against EffectiveContract.max_embedding_depth.
      5. No value-level validation of content against format/language/dsl —
         that is Phase 3's validator.
    """

    model_config = ConfigDict(
        extra="forbid",
        populate_by_name=True,
        use_enum_values=False,
    )

    kind: SemanticBlockKind
    content: str | dict[str, Any]  # dict for structured kinds (json/yaml/xml)
    language: str | None = None  # e.g. "en", "python", "sql"
    format: str | None = None  # e.g. "markdown", "text", "application/json"
    dsl: str | None = None  # e.g. "cypher", "datalog"
    executable: bool = False  # Phase 3 intersects with allow_executable_blocks
    children: list[SemanticBlock] = Field(default_factory=list)
    source_uri: str | None = None  # citation-style back-reference

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------

    @model_validator(mode="after")
    def validate_kind_requirements(self) -> SemanticBlock:
        """Enforce per-kind required fields (plan §5.3 invariants 1–3)."""
        if self.kind is SemanticBlockKind.CITATION and self.source_uri is None:
            raise ValueError(
                "SemanticBlock: kind 'citation' requires source_uri to be set "
                "(spec §3 / plan §5.3 invariant 1)"
            )
        if self.kind is SemanticBlockKind.CODE and self.language is None:
            raise ValueError(
                "SemanticBlock: kind 'code' requires language to be set "
                "(spec §3 / plan §5.3 invariant 2)"
            )
        if self.kind is SemanticBlockKind.DSL and self.dsl is None:
            raise ValueError(
                "SemanticBlock: kind 'dsl' requires dsl to be set (spec §3 / plan §5.3 invariant 3)"
            )
        return self


# Wire the self-reference in the recursive children field.
SemanticBlock.model_rebuild()


# ---------------------------------------------------------------------------
# Helper function
# ---------------------------------------------------------------------------


def count_max_embedding_depth(block: SemanticBlock) -> int:
    """Return the maximum nesting depth of *block* (0 for a leaf).

    A leaf block (no children) has depth 0.  A block with one level of
    children has depth 1.  A three-level nest (A → B → C where C is a leaf)
    has depth 2 from B's perspective and depth 3 when measured from A.

    This helper is exported for Phase 3 to consume; it does NOT enforce any
    limit — that is a Phase 3 concern (plan §5.3 invariant 4 / §9 "out of
    scope").

    Args:
        block: The root SemanticBlock to measure.

    Returns:
        The maximum depth of the block tree rooted at *block*,
        where depth 0 means no children.
    """
    if not block.children:
        return 0
    return 1 + max(count_max_embedding_depth(child) for child in block.children)
