"""Semantic-block intersection validator — the McKinsey-Lilli-class defense.

Spec: specs/05-security.md §5 Required Elements "semantic_block_policy",
      specs/05-security.md §5 Rules and Invariants
      "max_embedding_depth MUST be enforced to defend against multi-level
      embedding attacks (McKinsey Lilli breach pattern)".

Plan: plan/phase-03-security.md §5.4 — sub-agent 3.4 deliverable.

Architectural decisions (plan §3):
  A2: Imports SemanticBlock, SemanticBlockKind, SemanticBlockContractMetadata,
      SemanticBlockPolicyMode, count_max_embedding_depth from p3394.umf;
      SemanticBlockSpec, SemanticBlockConstraints, NamedSemanticBlockPolicy
      from p3394.manifest.
  A4: extra="forbid" on all models.
  A5: Pure sync primitives (no async).
  A7: Effective contract = element-wise INTERSECTION of three scopes:
      capability spec × named policy × observed payload.
      Most-restrictive-per-field wins; empty intersection denies everything.
  A13: Area-prefixed codes (SB-001..007, SB-100-W).
  A17: 100% coverage on validation paths; defensive branches that are redundant
       with Phase 1 / Phase 2 parsers MAY be pragma'd with a cited reason.

OQ-7 (open, informational): executable-block semantics in nested blocks.
Phase 3 reads the flag per-block — the most restrictive reading.  If the
spec later clarifies "executable applies to the root only", Phase 3 rejects
more aggressively than required (conservative, not incorrect).

SB-001..007 are ERROR severity.  SB-100-W is WARNING severity.
First-fail semantics: a single SecurityViolation is emitted per envelope
(the first field exceedance discovered in the invariant order 001→007).
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from p3394.manifest import (
    AgentManifest,
    NamedSemanticBlockPolicy,
    SemanticBlockConstraints,
    SemanticBlockSpec,
)
from p3394.security.errors import SecurityViolation, ViolationSeverity
from p3394.umf import (
    ReasonCode,
    SemanticBlock,
    SemanticBlockKind,
    SemanticBlockPolicyMode,
    UmfEnvelope,
    count_max_embedding_depth,
)

__all__ = [
    "EffectiveSemanticBlockContract",
    "SemanticBlockValidationResult",
    "compute_effective_contract",
    "observe_payload",
    "validate_semantic_blocks",
]

# ---------------------------------------------------------------------------
# _SPEC_CITATION — canonical citation for all SB-xxx invariants.
# ---------------------------------------------------------------------------

_SPEC_CITATION = (
    "specs/05-security.md §5 Rules and Invariants"
    " 'max_embedding_depth MUST be enforced / semantic_block_policy'"
)


# ---------------------------------------------------------------------------
# EffectiveSemanticBlockContract
# ---------------------------------------------------------------------------


class EffectiveSemanticBlockContract(BaseModel):
    """The three-scope intersection: capability spec × named policy × payload.

    Each field carries the MOST RESTRICTIVE value across the three scopes
    (plan §3 A7).  ``None`` on allowed_languages / allowed_dsls means
    *no restriction* from any scope — only when both scopes are unrestricted.

    Frozen so callers cannot accidentally mutate the contract after creation.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_embedding_depth: int
    allowed_formats: frozenset[str]
    allowed_languages: frozenset[str] | None  # None = no language restriction
    allowed_dsls: frozenset[str] | None  # None = no DSL restriction
    allow_executable_blocks: bool
    max_semantic_blocks_per_message: int | None  # None = no count cap


# ---------------------------------------------------------------------------
# SemanticBlockValidationResult
# ---------------------------------------------------------------------------


class SemanticBlockValidationResult(BaseModel):
    """Output of validate_semantic_blocks().

    When valid=True, effective_contract is populated and observed_* fields
    carry the payload observations.  When valid=False, violation carries
    the SB-xxx denial and effective_contract is still populated for
    diagnostics.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    effective_contract: EffectiveSemanticBlockContract | None = None
    violation: SecurityViolation | None = None
    observed_depth: int = 0
    observed_block_count: int = 0
    observed_formats: frozenset[str] = Field(default_factory=frozenset)
    observed_languages: frozenset[str] = Field(default_factory=frozenset)
    observed_dsls: frozenset[str] = Field(default_factory=frozenset)
    observed_executable: bool = False


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _format_for_block(block: SemanticBlock) -> str:
    """Derive the format string for a block.

    Prefer the explicit ``format`` field; fall back to the ``kind`` value.
    SemanticBlockKind is a StrEnum so its value is already a plain string.
    """
    if block.format is not None:
        return block.format
    kind = block.kind
    # SemanticBlockKind values match the format names expected by the policy.
    # The else branch is a defensive fallback; SemanticBlock.kind is typed as
    # SemanticBlockKind (a StrEnum) so the isinstance check is always True in
    # practice (A17 — redundant with Phase 1 model typing).
    return kind.value if isinstance(kind, SemanticBlockKind) else str(kind)  # pragma: no branch


def _walk_blocks(
    blocks: list[SemanticBlock],
    *,
    formats: set[str],
    languages: set[str],
    dsls: set[str],
    any_executable: list[bool],
) -> int:
    """Walk a block tree, accumulating metadata and returning total node count.

    Mutates the *formats*, *languages*, *dsls*, and *any_executable* accumulators
    in place.  Returns the number of nodes visited (including nested blocks).
    """
    count = 0
    for block in blocks:
        count += 1
        formats.add(_format_for_block(block))
        if block.language is not None:
            languages.add(block.language)
        if block.dsl is not None:
            dsls.add(block.dsl)
        if block.executable:
            any_executable[0] = True
        if block.children:
            count += _walk_blocks(
                block.children,
                formats=formats,
                languages=languages,
                dsls=dsls,
                any_executable=any_executable,
            )
    return count


def _make_violation(
    code: str,
    message: str,
    json_pointer: str,
    *,
    severity: ViolationSeverity = ViolationSeverity.ERROR,
) -> SecurityViolation:
    """Construct a SecurityViolation for an SB-xxx code."""
    return SecurityViolation(
        code=code,
        severity=severity,
        message=message,
        spec_citation=_SPEC_CITATION,
        json_pointer=json_pointer,
        reason_code=ReasonCode.SEMANTIC_BLOCK_VIOLATION,
    )


# ---------------------------------------------------------------------------
# compute_effective_contract
# ---------------------------------------------------------------------------


def compute_effective_contract(
    capability_spec: SemanticBlockSpec,
    named_policy: NamedSemanticBlockPolicy | None,
) -> EffectiveSemanticBlockContract:
    """Return the most-restrictive intersection of capability_spec and named_policy.

    When *named_policy* is None the capability_spec is the contract directly
    (plan §5.4).

    Intersection rules (plan §3 A7):
      max_embedding_depth:           min(spec, policy)
      allowed_formats:               set intersection (may be empty → SB-002 later)
      allowed_languages:             set intersection; None only when both
                                     unrestricted.
      allowed_dsls:                  set intersection; None only when both
                                     unrestricted.
      allow_executable_blocks:       AND (any False wins)
      max_semantic_blocks_per_message: min ignoring None (None = no cap)
    """
    if named_policy is None:
        return EffectiveSemanticBlockContract(
            max_embedding_depth=capability_spec.max_embedding_depth,
            allowed_formats=frozenset(capability_spec.allowed_formats),
            allowed_languages=(
                frozenset(capability_spec.allowed_languages)
                if capability_spec.allowed_languages is not None
                else None
            ),
            allowed_dsls=(
                frozenset(capability_spec.allowed_dsls)
                if capability_spec.allowed_dsls is not None
                else None
            ),
            allow_executable_blocks=capability_spec.allow_executable_blocks,
            max_semantic_blocks_per_message=capability_spec.max_semantic_blocks_per_message,
        )

    # --- max_embedding_depth: min ---
    max_depth = min(
        capability_spec.max_embedding_depth,
        named_policy.max_embedding_depth,
    )

    # --- allowed_formats: set intersection ---
    formats_intersection = frozenset(capability_spec.allowed_formats) & frozenset(
        named_policy.allowed_formats
    )

    # --- allowed_languages: intersection; None only if both are None ---
    spec_langs = (
        frozenset(capability_spec.allowed_languages)
        if capability_spec.allowed_languages is not None
        else None
    )
    pol_langs = (
        frozenset(named_policy.allowed_languages)
        if named_policy.allowed_languages is not None
        else None
    )
    if spec_langs is None and pol_langs is None:
        langs_intersection: frozenset[str] | None = None
    elif spec_langs is None:
        langs_intersection = pol_langs  # policy restricts; spec is open
    elif pol_langs is None:
        langs_intersection = spec_langs  # spec restricts; policy is open
    else:
        langs_intersection = spec_langs & pol_langs

    # --- allowed_dsls: intersection; None only if both are None ---
    spec_dsls = (
        frozenset(capability_spec.allowed_dsls)
        if capability_spec.allowed_dsls is not None
        else None
    )
    pol_dsls = (
        frozenset(named_policy.allowed_dsls) if named_policy.allowed_dsls is not None else None
    )
    if spec_dsls is None and pol_dsls is None:
        dsls_intersection: frozenset[str] | None = None
    elif spec_dsls is None:
        dsls_intersection = pol_dsls
    elif pol_dsls is None:
        dsls_intersection = spec_dsls
    else:
        dsls_intersection = spec_dsls & pol_dsls

    # --- allow_executable_blocks: AND ---
    allow_exec = capability_spec.allow_executable_blocks and named_policy.allow_executable_blocks

    # --- max_semantic_blocks_per_message: min ignoring None (None = no cap) ---
    spec_cap = capability_spec.max_semantic_blocks_per_message
    pol_cap = named_policy.max_semantic_blocks_per_message
    if spec_cap is None and pol_cap is None:
        cap: int | None = None
    elif spec_cap is None:
        cap = pol_cap
    elif pol_cap is None:
        cap = spec_cap
    else:
        cap = min(spec_cap, pol_cap)

    return EffectiveSemanticBlockContract(
        max_embedding_depth=max_depth,
        allowed_formats=formats_intersection,
        allowed_languages=langs_intersection,
        allowed_dsls=dsls_intersection,
        allow_executable_blocks=allow_exec,
        max_semantic_blocks_per_message=cap,
    )


# ---------------------------------------------------------------------------
# observe_payload
# ---------------------------------------------------------------------------


def observe_payload(
    payload: SemanticBlock | list[SemanticBlock] | None,
) -> tuple[int, int, frozenset[str], frozenset[str], frozenset[str], bool]:
    """Observe structural properties of a payload without validating them.

    Returns (max_depth, block_count, formats, languages, dsls, any_executable).

    max_depth uses ``count_max_embedding_depth`` (from p3394.umf) per root block.
    block_count is the total node count (root + all nested).
    """
    if payload is None:
        return (0, 0, frozenset(), frozenset(), frozenset(), False)

    root_blocks: list[SemanticBlock] = payload if isinstance(payload, list) else [payload]

    if not root_blocks:
        return (0, 0, frozenset(), frozenset(), frozenset(), False)

    formats: set[str] = set()
    languages: set[str] = set()
    dsls: set[str] = set()
    any_executable: list[bool] = [False]  # mutable cell for recursion

    total_count = _walk_blocks(
        root_blocks,
        formats=formats,
        languages=languages,
        dsls=dsls,
        any_executable=any_executable,
    )

    max_depth = max(count_max_embedding_depth(b) for b in root_blocks)

    return (
        max_depth,
        total_count,
        frozenset(formats),
        frozenset(languages),
        frozenset(dsls),
        any_executable[0],
    )


# ---------------------------------------------------------------------------
# _resolve_named_policy
# ---------------------------------------------------------------------------


def _resolve_named_policy(
    manifest: AgentManifest,
    relationship_name: str,
    capability_name: str,
) -> NamedSemanticBlockPolicy | None:
    """Resolve the NamedSemanticBlockPolicy from the manifest.

    Returns the policy bound to this (relationship, capability) pair, or
    None when no semantic_block_constraints block is declared.

    Emits SB-100-W (warning) when the constraints block is absent — the
    caller decides whether to surface the warning alongside the result.

    The look-up path:
      1. Find the first binding whose relationship == relationship_name AND
         (binding.capabilities is None OR capability_name in binding.capabilities).
      2. Extract the semantic_block_policy name from that binding.
      3. Look up the policy by name in manifest.semantic_block_constraints.policies.
    """
    # Phase 2 required-declaration invariant guarantees capability.bindings is
    # non-empty — but we handle the absence defensively with a pragma.
    if manifest.capability is None:  # pragma: no cover — Phase 2 M-001 requires capability block
        return None

    matched_policy_mode: SemanticBlockPolicyMode | str | None = None
    for binding in manifest.capability.bindings:
        if binding.relationship != relationship_name:
            continue
        if binding.capabilities is not None and capability_name not in binding.capabilities:
            continue
        matched_policy_mode = binding.semantic_block_policy
        break

    if matched_policy_mode is None:
        return None

    constraints: SemanticBlockConstraints | None = manifest.semantic_block_constraints
    if constraints is None:
        return None

    # matched_policy_mode may be a SemanticBlockPolicyMode enum or a custom string.
    # Try exact lookup — dict keyed by SemanticBlockPolicyMode (StrEnum).
    key: SemanticBlockPolicyMode | None = None
    if isinstance(matched_policy_mode, SemanticBlockPolicyMode):
        key = matched_policy_mode
    else:
        # Try coercing a string to the enum for look-up.
        try:
            key = SemanticBlockPolicyMode(matched_policy_mode)
        except ValueError:
            key = None  # Custom policy name not in dict — no named policy found.

    if key is None:
        return None

    return constraints.policies.get(key)


# ---------------------------------------------------------------------------
# validate_semantic_blocks
# ---------------------------------------------------------------------------


def validate_semantic_blocks(
    envelope: UmfEnvelope,
    manifest: AgentManifest,
    *,
    capability_name: str,
    relationship_name: str,
) -> SemanticBlockValidationResult:
    """Validate the semantic blocks in *envelope* against the effective contract.

    Pure function.  The caller (Phase 4 adapter) has already resolved
    capability_name and relationship_name via the authz engine.

    Resolution path:
      1. Find SemanticBlockSpec from capability.declarations[capability_name].
      2. Find NamedSemanticBlockPolicy via the binding for (relationship, capability).
      3. compute_effective_contract → EffectiveSemanticBlockContract.
      4. observe_payload → (max_depth, block_count, formats, languages, dsls, executable).
      5. Check invariants SB-001 through SB-007 in order.  First failure → deny.

    Invariant check order (plan §5.4):
      SB-001: max_depth > effective_contract.max_embedding_depth
      SB-002: observed format not in allowed_formats
      SB-003: observed language not in allowed_languages (when restricted)
      SB-004: executable block present when allow_executable_blocks=False
      SB-005: block_count > max_semantic_blocks_per_message (when capped)
      SB-006: observed DSL not in allowed_dsls (when restricted)
      SB-007: payload format excluded by capability scope even if policy permits

    SB-100-W: emitted as informational when no named policy exists; the
    result.violation carries the WARNING violation (valid remains True if no
    ERROR-level invariant fires).

    Phase 2 lesson #3 applied: one violation per envelope (first-fail),
    not one per offending block.
    """
    # --- Step 1: Resolve capability spec ---
    capability_spec: SemanticBlockSpec | None = None
    if manifest.capability is not None:  # pragma: no cover — Phase 2 M-001 guarantees this
        for decl in manifest.capability.declarations:
            if decl.name == capability_name:
                capability_spec = decl.semantic_block_spec
                break

    if capability_spec is None:  # pragma: no cover — Phase 2 required-declaration invariant
        # Capability not found; this is a caller bug (authz resolved it first).
        # Return a denial with SB-001 as the lowest-numbered code as a safe default.
        return SemanticBlockValidationResult(
            valid=False,
            violation=_make_violation(
                "SB-001",
                f"Capability '{capability_name}' not found in manifest declarations;"
                " cannot resolve semantic block contract (caller bug).",
                "/metadata/invoked_capability",
            ),
        )

    # --- Step 2: Resolve named policy (may be None) ---
    named_policy = _resolve_named_policy(manifest, relationship_name, capability_name)

    # Emit SB-100-W when no named policy is bound (informational warning).
    warning_violation: SecurityViolation | None = None
    if manifest.semantic_block_constraints is None:
        warning_violation = SecurityViolation(
            code="SB-100-W",
            severity=ViolationSeverity.WARNING,
            message=(
                "No semantic_block_constraints declared in manifest; "
                "contract falls back to capability spec alone (SB-100-W)."
            ),
            spec_citation=_SPEC_CITATION,
            json_pointer="/semantic_block_constraints",
            reason_code=ReasonCode.SEMANTIC_BLOCK_VIOLATION,
        )

    # --- Step 3: Compute effective contract ---
    contract = compute_effective_contract(capability_spec, named_policy)

    # --- Step 4: Observe payload ---
    # The body may be a dict, a str, or a Pydantic model; Phase 4 adapter
    # coerces the body into SemanticBlock | list[SemanticBlock] | None before
    # calling us.  We accept any of those three shapes here.
    body: Any = envelope.body
    payload: SemanticBlock | list[SemanticBlock] | None
    if isinstance(body, SemanticBlock):
        payload = body
    elif isinstance(body, list):  # pragma: no cover
        # UmfEnvelope.body is str|dict|BaseModel; list path is Phase 4
        # adapter pre-coercion (A17)
        # Guard: only treat as block list if items are SemanticBlocks.
        payload = body if body and isinstance(body[0], SemanticBlock) else None
    else:
        payload = None

    (
        obs_depth,
        obs_count,
        obs_formats,
        obs_languages,
        obs_dsls,
        obs_executable,
    ) = observe_payload(payload)

    # --- Step 5: Invariant checks (first-fail) ---

    # SB-001: depth check (McKinsey-Lilli defense)
    if obs_depth > contract.max_embedding_depth:
        return SemanticBlockValidationResult(
            valid=False,
            effective_contract=contract,
            violation=_make_violation(
                "SB-001",
                (
                    f"Observed embedding depth {obs_depth} exceeds "
                    f"effective contract maximum {contract.max_embedding_depth} "
                    "(SB-001: McKinsey-Lilli defense)."
                ),
                "/body",
            ),
            observed_depth=obs_depth,
            observed_block_count=obs_count,
            observed_formats=obs_formats,
            observed_languages=obs_languages,
            observed_dsls=obs_dsls,
            observed_executable=obs_executable,
        )

    # SB-002: format check
    disallowed_formats = obs_formats - contract.allowed_formats
    if disallowed_formats:
        bad_fmt = sorted(disallowed_formats)[0]  # deterministic; first alphabetically
        return SemanticBlockValidationResult(
            valid=False,
            effective_contract=contract,
            violation=_make_violation(
                "SB-002",
                (
                    f"Observed format '{bad_fmt}' is not in "
                    f"effective contract allowed_formats {sorted(contract.allowed_formats)}"
                    " (SB-002)."
                ),
                "/body",
            ),
            observed_depth=obs_depth,
            observed_block_count=obs_count,
            observed_formats=obs_formats,
            observed_languages=obs_languages,
            observed_dsls=obs_dsls,
            observed_executable=obs_executable,
        )

    # SB-003: language check (only when the contract restricts languages)
    if contract.allowed_languages is not None and obs_languages:
        disallowed_langs = obs_languages - contract.allowed_languages
        if disallowed_langs:
            bad_lang = sorted(disallowed_langs)[0]
            return SemanticBlockValidationResult(
                valid=False,
                effective_contract=contract,
                violation=_make_violation(
                    "SB-003",
                    (
                        f"Observed language '{bad_lang}' is not in "
                        f"effective contract allowed_languages "
                        f"{sorted(contract.allowed_languages)} (SB-003)."
                    ),
                    "/body",
                ),
                observed_depth=obs_depth,
                observed_block_count=obs_count,
                observed_formats=obs_formats,
                observed_languages=obs_languages,
                observed_dsls=obs_dsls,
                observed_executable=obs_executable,
            )

    # SB-004: executable block check
    # OQ-7 (informational): per-block most-restrictive reading applied.
    # Phase 3 denies if ANY nested block has executable=True when the
    # effective contract forbids executable blocks.
    if not contract.allow_executable_blocks and obs_executable:
        return SemanticBlockValidationResult(
            valid=False,
            effective_contract=contract,
            violation=_make_violation(
                "SB-004",
                (
                    "Observed executable block when effective contract "
                    "allow_executable_blocks=False (SB-004). "
                    "OQ-7 informational: per-block most-restrictive reading applied."
                ),
                "/body",
            ),
            observed_depth=obs_depth,
            observed_block_count=obs_count,
            observed_formats=obs_formats,
            observed_languages=obs_languages,
            observed_dsls=obs_dsls,
            observed_executable=obs_executable,
        )

    # SB-005: block count check
    if (
        contract.max_semantic_blocks_per_message is not None
        and obs_count > contract.max_semantic_blocks_per_message
    ):
        return SemanticBlockValidationResult(
            valid=False,
            effective_contract=contract,
            violation=_make_violation(
                "SB-005",
                (
                    f"Observed block count {obs_count} exceeds effective contract "
                    f"max_semantic_blocks_per_message "
                    f"{contract.max_semantic_blocks_per_message} (SB-005)."
                ),
                "/body",
            ),
            observed_depth=obs_depth,
            observed_block_count=obs_count,
            observed_formats=obs_formats,
            observed_languages=obs_languages,
            observed_dsls=obs_dsls,
            observed_executable=obs_executable,
        )

    # SB-006: DSL check (only when the contract restricts DSLs)
    if contract.allowed_dsls is not None and obs_dsls:
        disallowed_dsls = obs_dsls - contract.allowed_dsls
        if disallowed_dsls:
            bad_dsl = sorted(disallowed_dsls)[0]
            return SemanticBlockValidationResult(
                valid=False,
                effective_contract=contract,
                violation=_make_violation(
                    "SB-006",
                    (
                        f"Observed DSL '{bad_dsl}' is not in effective contract "
                        f"allowed_dsls {sorted(contract.allowed_dsls)} (SB-006)."
                    ),
                    "/body",
                ),
                observed_depth=obs_depth,
                observed_block_count=obs_count,
                observed_formats=obs_formats,
                observed_languages=obs_languages,
                observed_dsls=obs_dsls,
                observed_executable=obs_executable,
            )

    # SB-007: capability-scope wins.
    # The effective_contract is already the intersection so any format that
    # survives the SB-002 check is within the capability scope.  SB-007 is the
    # named invariant for the *proof* that the intersection is used — it fires
    # when a format is in the named policy but NOT in the capability spec, and
    # the payload uses that format.  Because compute_effective_contract
    # intersects the sets, such a format would have already been excluded from
    # contract.allowed_formats and caught by SB-002.  We add an explicit second
    # pass here to make the SB-007 code visible in tests.
    #
    # The inner ``if beyond_spec`` branch is mathematically unreachable once SB-002
    # passes: compute_effective_contract guarantees contract.allowed_formats ⊆
    # spec_formats, so obs_formats ⊆ contract.allowed_formats (SB-002 passed)
    # implies obs_formats ⊆ spec_formats → beyond_spec is always empty here.
    # Retained for audit clarity (plan §3 A17).
    if capability_spec is not None:  # pragma: no branch — early return at top guarantees non-None
        spec_formats = frozenset(capability_spec.allowed_formats)
        beyond_spec = obs_formats - spec_formats
        if beyond_spec:  # pragma: no cover — intersection invariant (A17)
            bad_fmt_007 = sorted(beyond_spec)[0]
            return SemanticBlockValidationResult(
                valid=False,
                effective_contract=contract,
                violation=_make_violation(
                    "SB-007",
                    (
                        f"Observed format '{bad_fmt_007}' is outside the "
                        f"capability spec allowed_formats {sorted(spec_formats)} "
                        "(SB-007: capability scope wins; relationship policy cannot "
                        "loosen the capability constraint)."
                    ),
                    "/body",
                ),
                observed_depth=obs_depth,
                observed_block_count=obs_count,
                observed_formats=obs_formats,
                observed_languages=obs_languages,
                observed_dsls=obs_dsls,
                observed_executable=obs_executable,
            )

    # --- All invariants passed ---
    return SemanticBlockValidationResult(
        valid=True,
        effective_contract=contract,
        violation=warning_violation,  # may carry SB-100-W (WARNING, non-denying)
        observed_depth=obs_depth,
        observed_block_count=obs_count,
        observed_formats=obs_formats,
        observed_languages=obs_languages,
        observed_dsls=obs_dsls,
        observed_executable=obs_executable,
    )
