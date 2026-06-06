"""Static invariant checker for P3394 v0.9.0 agent manifests.

# Spec: specs/01-agent-manifest.md Section 1 Rules and Invariants
# Spec: specs/06-conformance-levels.md
# Plan: plan/phase-02-manifest.md §5.2

Design decisions (from plan/phase-02-manifest.md §3):
  A1: InvariantViolation is a frozen Pydantic v2 BaseModel.
  A5: Declaration-time checks only — no runtime state.
  A7: extra="forbid" on all models.
  A10: Imports only from stdlib, pydantic, p3394.umf, p3394.manifest.models.

Severity note for M-200 through M-203:
  Section 1 nesting rules are labelled "INFO" in §5.2 for M-203.
  Since InvariantSeverity has no INFO member, M-203 uses WARNING severity
  with the distinguishing "M-2xx" code prefix. All other M-2xx codes use ERROR.

Out-of-scope (do not implement — see §5.2):
  - R1.x / R2.x / R3.x testable verification (Phase 9)
  - Runtime relationship × capability grants (Phase 3)
  - Runtime semantic-block intersection (Phase 3)
  - Runtime elevation enforcement (Phase 3)
  - Delegation propagation (Phase 3)
  - Sender-is-owner authorship check (Phase 6)
  - Epoch monotonicity (Phase 6)
  - max_depth child-spawn enforcement (Phase 7)
  - $ref URI resolution / JSON Schema 2020-12 validation (Phase 9)
  - Byte-level secret detection beyond M-109 heuristic
"""

from __future__ import annotations

import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from p3394.manifest.models import (
    AgentManifest,
    BootstrapMechanism,
    CapabilityAccessRules,
    ChannelKind,
    SecurityInboundMode,
    SemanticBlockPolicyMode,
    SessionMode,
    SessionOwnershipRole,
    missing_sections,
)

__all__ = [
    "InvariantSeverity",
    "InvariantViolation",
    "check_invariants",
]

# ---------------------------------------------------------------------------
# URL-based channel kinds (for M-003, M-004, M-103, M-110)
# ---------------------------------------------------------------------------

_URL_CHANNELS: frozenset[str] = frozenset(
    {
        ChannelKind.OPENAPI,
        ChannelKind.OPENAI_CHAT_COMPLETIONS,
        ChannelKind.ANTHROPIC_MESSAGES,
        ChannelKind.CLAUDE_AGENT_SDK_QUERY,
    }
)

# API-shaped channels for M-103 (session.create bootstrap requirement)
_API_CHANNELS: frozenset[str] = frozenset(
    {
        ChannelKind.OPENAPI,
        ChannelKind.OPENAI_CHAT_COMPLETIONS,
        ChannelKind.ANTHROPIC_MESSAGES,
        ChannelKind.CLAUDE_AGENT_SDK_QUERY,
        ChannelKind.MCP,
    }
)

# Authenticated relationship names (for M-105)
_AUTHENTICATED_RELATIONSHIPS: frozenset[str] = frozenset(
    {"owner", "administrator", "peer", "client"}
)

# Standard semantic block policy names (for M-012)
_STANDARD_POLICIES: frozenset[str] = frozenset(
    {
        SemanticBlockPolicyMode.PERMISSIVE,
        SemanticBlockPolicyMode.STANDARD,
        SemanticBlockPolicyMode.STRICT,
        SemanticBlockPolicyMode.MINIMAL,
    }
)

# Heuristic for M-109: literal secret detection (32+ char hex or base64)
_SECRET_RE = re.compile(r"^[A-Za-z0-9+/=]{32,}$")


# ---------------------------------------------------------------------------
# Public types
# ---------------------------------------------------------------------------


class InvariantSeverity(StrEnum):
    """Severity level for an invariant violation.

    ERROR causes validation failure (CLI exit 1).
    WARNING is flagged but does not fail unless --strict is passed.
    """

    ERROR = "error"
    WARNING = "warning"


class InvariantViolation(BaseModel):
    """Structured record of a single invariant check failure.

    Spec: plan/phase-02-manifest.md §5.2 Public API surface.
    A1: frozen=True.
    A7: extra="forbid".
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    code: str
    severity: InvariantSeverity
    message: str
    spec_citation: str
    json_pointer: str


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

_CITATION_S1 = "specs/01-agent-manifest.md Section 1 Rules and Invariants"
_CITATION_S1_SESSION = "specs/01-agent-manifest.md Section 1 Session-management"
_CITATION_S1_NESTING = "specs/01-agent-manifest.md Section 1 Session-nesting"
_CITATION_S1_SECURITY = "specs/01-agent-manifest.md Section 1 Security Context"
_CITATION_S6 = "specs/06-conformance-levels.md"


def _v(
    code: str,
    severity: InvariantSeverity,
    message: str,
    citation: str,
    json_pointer: str,
) -> InvariantViolation:
    """Shorthand constructor for InvariantViolation."""
    return InvariantViolation(
        code=code,
        severity=severity,
        message=message,
        spec_citation=citation,
        json_pointer=json_pointer,
    )


# ---------------------------------------------------------------------------
# Check functions (one per group)
# ---------------------------------------------------------------------------


def _check_m001(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-001: MUST have at least one channel tuple.

    Redundant with parser (min_length=1), but restated so the report is uniform.
    """
    if not manifest.channels:  # pragma: no cover  # §5.2 M-001: parser enforces min_length=1
        return [
            _v(
                "M-001",
                InvariantSeverity.ERROR,
                "Agent MUST have at least one channel tuple.",
                _CITATION_S1,
                "/channels",
            )
        ]
    return []


def _check_m002(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-002: (id, channel, scope) MUST be unique across all channel tuples."""
    violations: list[InvariantViolation] = []
    seen: set[tuple[str, str, str]] = set()
    for i, ch in enumerate(manifest.channels):
        channel_str = str(ch.channel)
        key = (ch.id, channel_str, ch.scope)
        if key in seen:
            violations.append(
                _v(
                    "M-002",
                    InvariantSeverity.ERROR,
                    f"Duplicate channel tuple (id={ch.id!r}, channel={channel_str!r},"
                    f" scope={ch.scope!r}) at index {i}.",
                    _CITATION_S1,
                    f"/channels/{i}",
                )
            )
        else:
            seen.add(key)
    return violations


def _check_m003(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-003: For URL-based channels: scope MUST end with /; id MUST NOT start with /."""
    violations: list[InvariantViolation] = []
    for i, ch in enumerate(manifest.channels):
        channel_str = str(ch.channel)
        if channel_str not in _URL_CHANNELS:
            continue
        if not ch.scope.endswith("/"):
            violations.append(
                _v(
                    "M-003",
                    InvariantSeverity.ERROR,
                    f"URL-based channel scope MUST end with '/'. "
                    f"Got: {ch.scope!r} at channels[{i}].",
                    _CITATION_S1,
                    f"/channels/{i}/scope",
                )
            )
        if ch.id.startswith("/"):
            violations.append(
                _v(
                    "M-003",
                    InvariantSeverity.ERROR,
                    f"URL-based channel id MUST NOT start with '/'. "
                    f"Got: {ch.id!r} at channels[{i}].",
                    _CITATION_S1,
                    f"/channels/{i}/id",
                )
            )
    return violations


def _check_m004(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-004: For URL-based channels: scope + id (full endpoint) MUST be unique."""
    violations: list[InvariantViolation] = []
    seen: dict[str, int] = {}
    for i, ch in enumerate(manifest.channels):
        channel_str = str(ch.channel)
        if channel_str not in _URL_CHANNELS:
            continue
        endpoint = ch.scope + ch.id
        if endpoint in seen:
            violations.append(
                _v(
                    "M-004",
                    InvariantSeverity.ERROR,
                    f"Full endpoint '{endpoint}' is not unique. "
                    f"Duplicated at channels[{i}] (first at channels[{seen[endpoint]}]).",
                    _CITATION_S1,
                    f"/channels/{i}",
                )
            )
        else:
            seen[endpoint] = i
    return violations


def _check_m005(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-005: Every channel tuple MUST declare principal_source (redundant with parser)."""
    violations: list[InvariantViolation] = []
    for i, ch in enumerate(manifest.channels):
        if not ch.principal_source:  # pragma: no cover  # §5.2 M-005: parser enforces min_length=1
            violations.append(
                _v(
                    "M-005",
                    InvariantSeverity.ERROR,
                    f"Channel tuple at index {i} MUST declare a non-empty principal_source.",
                    _CITATION_S1,
                    f"/channels/{i}/principal_source",
                )
            )
    return violations


def _check_m005_w(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-005-W: At most one channels[*].default may be true.

    Returns ERROR when more than one default is set.
    Returns WARNING when no default is set (first tuple is implicit default).
    """
    violations: list[InvariantViolation] = []
    default_indices = [i for i, ch in enumerate(manifest.channels) if ch.default is True]
    if len(default_indices) > 1:
        violations.append(
            _v(
                "M-005-W",
                InvariantSeverity.ERROR,
                f"At most one channels[*].default may be true. "
                f"Found true at indices: {default_indices}.",
                _CITATION_S1,
                "/channels",
            )
        )
    elif not default_indices:
        violations.append(
            _v(
                "M-005-W",
                InvariantSeverity.WARNING,
                "No channel tuple sets default: true. "
                "The first tuple is treated as default. "
                "Recommend explicitly marking one channel as default.",
                _CITATION_S1,
                "/channels",
            )
        )
    return violations


def _check_m006(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-006: channel_adapter.responsibilities equals the canonical 8-set (reinforced)."""
    from p3394.manifest.models import CANONICAL_RESPONSIBILITIES

    given = frozenset(manifest.channel_adapter.responsibilities)
    if given != CANONICAL_RESPONSIBILITIES:  # pragma: no cover  # M-006: parser validates
        missing = CANONICAL_RESPONSIBILITIES - given
        return [
            _v(
                "M-006",
                InvariantSeverity.ERROR,
                f"channel_adapter.responsibilities MUST equal the canonical 8-set. "
                f"Missing: {sorted(str(r) for r in missing)}.",
                _CITATION_S1,
                "/channel_adapter/responsibilities",
            )
        ]
    return []


def _check_m007(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-007: handle_message.canonical_form MUST reference the -m / POST /m form."""
    form = manifest.handle_message.canonical_form
    if "-m" not in form and "POST /m" not in form:
        return [
            _v(
                "M-007",
                InvariantSeverity.ERROR,
                f"handle_message.canonical_form MUST contain '-m' or 'POST /m'. Got: {form!r}.",
                _CITATION_S1,
                "/handle_message/canonical_form",
            )
        ]
    return []


def _check_m008(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-008: Capability names in relationships[*].capability_access MUST match declarations."""
    violations: list[InvariantViolation] = []
    declared_names = {d.name for d in manifest.capability.declarations}

    for rel_idx, rel in enumerate(manifest.relationships):
        access = rel.capability_access
        if access == "all" or not isinstance(access, CapabilityAccessRules):
            continue
        if access.include:
            for cap_idx, cap_name in enumerate(access.include):
                if cap_name not in declared_names:
                    violations.append(
                        _v(
                            "M-008",
                            InvariantSeverity.ERROR,
                            f"Capability {cap_name!r} referenced in "
                            f"relationships[{rel_idx}].capability_access.include "
                            f"has no matching capability.declarations entry.",
                            _CITATION_S1,
                            f"/relationships/{rel_idx}/capability_access/include/{cap_idx}",
                        )
                    )
        if access.exclude:
            for cap_idx, cap_name in enumerate(access.exclude):
                if cap_name not in declared_names:
                    violations.append(
                        _v(
                            "M-008",
                            InvariantSeverity.ERROR,
                            f"Capability {cap_name!r} referenced in "
                            f"relationships[{rel_idx}].capability_access.exclude "
                            f"has no matching capability.declarations entry.",
                            _CITATION_S1,
                            f"/relationships/{rel_idx}/capability_access/exclude/{cap_idx}",
                        )
                    )
    return violations


def _check_m009(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-009: capability.bindings[*].capabilities MUST match declared capability names."""
    violations: list[InvariantViolation] = []
    declared_names = {d.name for d in manifest.capability.declarations}

    for bind_idx, binding in enumerate(manifest.capability.bindings):
        if binding.capabilities is None:
            continue
        for cap_idx, cap_name in enumerate(binding.capabilities):
            if cap_name not in declared_names:
                violations.append(
                    _v(
                        "M-009",
                        InvariantSeverity.ERROR,
                        f"Capability {cap_name!r} referenced in "
                        f"capability.bindings[{bind_idx}].capabilities "
                        f"has no matching capability.declarations entry.",
                        _CITATION_S1,
                        f"/capability/bindings/{bind_idx}/capabilities/{cap_idx}",
                    )
                )
    return violations


def _check_m010(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-010: capability.bindings[*].relationship MUST match relationships[*].name."""
    violations: list[InvariantViolation] = []
    declared_rel_names = {r.name for r in manifest.relationships}

    for bind_idx, binding in enumerate(manifest.capability.bindings):
        if binding.relationship not in declared_rel_names:
            violations.append(
                _v(
                    "M-010",
                    InvariantSeverity.ERROR,
                    f"Binding relationship {binding.relationship!r} has no matching "
                    f"relationships entry.",
                    _CITATION_S1,
                    f"/capability/bindings/{bind_idx}/relationship",
                )
            )
    return violations


def _check_m011(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-011: capability.bindings[*].channels[*] MUST match declared channel kinds."""
    violations: list[InvariantViolation] = []
    declared_channel_kinds = {str(ch.channel) for ch in manifest.channels}

    for bind_idx, binding in enumerate(manifest.capability.bindings):
        for chan_idx, chan_str in enumerate(binding.channels):
            if chan_str not in declared_channel_kinds:
                violations.append(
                    _v(
                        "M-011",
                        InvariantSeverity.ERROR,
                        f"Binding channel {chan_str!r} at "
                        f"bindings[{bind_idx}].channels[{chan_idx}] "
                        f"does not match any declared channel kind. "
                        f"Declared kinds: {sorted(declared_channel_kinds)}.",
                        _CITATION_S1,
                        f"/capability/bindings/{bind_idx}/channels/{chan_idx}",
                    )
                )
    return violations


def _check_m012(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-012: capability.bindings[*].semantic_block_policy MUST reference a declared policy.

    When semantic_block_constraints is absent, all standard names are accepted;
    non-standard names produce a warning.
    When semantic_block_constraints is present, the policy name must be in the declared set.
    """
    violations: list[InvariantViolation] = []

    sbc = manifest.semantic_block_constraints
    declared_policies = {str(k) for k in sbc.policies} if sbc is not None else None

    for bind_idx, binding in enumerate(manifest.capability.bindings):
        policy_str = str(binding.semantic_block_policy)
        if declared_policies is not None:
            if policy_str not in declared_policies:
                violations.append(
                    _v(
                        "M-012",
                        InvariantSeverity.ERROR,
                        f"Binding semantic_block_policy {policy_str!r} is not declared "
                        f"in semantic_block_constraints.policies. "
                        f"Declared: {sorted(declared_policies)}.",
                        _CITATION_S1,
                        f"/capability/bindings/{bind_idx}/semantic_block_policy",
                    )
                )
        else:
            if policy_str not in _STANDARD_POLICIES:
                violations.append(
                    _v(
                        "M-012",
                        InvariantSeverity.WARNING,
                        f"Binding semantic_block_policy {policy_str!r} is not one of "
                        f"the four standard names (permissive/standard/strict/minimal) "
                        f"and semantic_block_constraints is absent.",
                        _CITATION_S1,
                        f"/capability/bindings/{bind_idx}/semantic_block_policy",
                    )
                )
    return violations


def _check_m013(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-013: Each capability.declarations[*] MUST declare input_schema, output_schema,
    semantic_block_spec (redundant with parser Pydantic required-field enforcement).

    The parser's required fields make this unreachable in practice; the check exists
    solely so the report includes M-013 consistently alongside other restated codes.
    Because AgentManifest.model_validate rejects missing input_schema/output_schema
    before check_invariants is called, this function always returns [].
    """
    # Both input_schema and output_schema are required, non-optional fields on
    # CapabilityDeclaration — the Pydantic validator rejects a manifest that omits
    # them. No runtime comparison needed here; the invariant is captured for reporting
    # purposes only and is marked as already enforced by the parser.
    return []


def _check_m014_w(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-014-W: A binding's semantic_block_policy MUST NOT loosen a capability's spec.

    Spec §5.2 M-014-W: for each (relationship × capability) pair resolved through
    bindings, if the bound named policy is strictly more permissive than the
    capability's spec on *any* field, emit exactly ONE warning per pair. The message
    summarises all loosened fields.

    json_pointer shape: /capability/bindings/<bind_idx>/semantic_block_policy
    The binding index identifies the (relationship × binding) half of the pair;
    the capability name is included in the message for callers that need it.

    True runtime intersection is Phase 3.
    """
    violations: list[InvariantViolation] = []

    sbc = manifest.semantic_block_constraints
    if sbc is None:
        return violations

    decl_by_name = {d.name: d for d in manifest.capability.declarations}

    for bind_idx, binding in enumerate(manifest.capability.bindings):
        policy_str = str(binding.semantic_block_policy)
        try:
            policy_mode = SemanticBlockPolicyMode(policy_str)
        except ValueError:  # pragma: no cover  # §5.2 M-014-W: non-standard names caught by M-012
            continue

        named_policy = sbc.policies.get(policy_mode)
        if named_policy is None:
            # Policy not declared in semantic_block_constraints — M-012 covers this
            continue

        if binding.capabilities is None:
            # No capability list on the binding — nothing to compare against
            continue

        rel_name = binding.relationship
        for cap_name in binding.capabilities:
            decl = decl_by_name.get(cap_name)
            if decl is None:
                # Unknown capability — M-009 covers this
                continue
            cap_spec = decl.semantic_block_spec

            # Collect all fields where the named policy is strictly more permissive
            loosened_fields: list[str] = []
            if named_policy.allow_executable_blocks and not cap_spec.allow_executable_blocks:
                loosened_fields.append("allow_executable_blocks")
            if named_policy.max_embedding_depth > cap_spec.max_embedding_depth:
                loosened_fields.append("max_embedding_depth")

            # One violation per (relationship × capability) pair — not per field
            if loosened_fields:
                fields_summary = ", ".join(loosened_fields)
                violations.append(
                    _v(
                        "M-014-W",
                        InvariantSeverity.WARNING,
                        f"Binding on relationship {rel_name!r} uses policy {policy_str!r} "
                        f"which is more permissive than capability {cap_name!r} spec "
                        f"({fields_summary}). "
                        f"May loosen constraint (enforced at runtime in Phase 3).",
                        _CITATION_S1,
                        f"/capability/bindings/{bind_idx}/semantic_block_policy",
                    )
                )
    return violations


def _check_m015_w(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-015-W: relationships[*].name SHOULD be one of the five standard types.

    Warn when a non-standard name is used without a description or constraints field.
    """
    from p3394.manifest.models import Relationship

    violations: list[InvariantViolation] = []
    standard_names = {r.value for r in Relationship}

    for i, rel in enumerate(manifest.relationships):
        if rel.name not in standard_names:
            has_context = rel.constraints is not None
            if not has_context:
                violations.append(
                    _v(
                        "M-015-W",
                        InvariantSeverity.WARNING,
                        f"Relationship name {rel.name!r} is not one of the five standard types "
                        f"and no constraints field is declared to hint intent. "
                        f"Standard names: {sorted(standard_names)}.",
                        _CITATION_S1,
                        f"/relationships/{i}/name",
                    )
                )
    return violations


# ---------------------------------------------------------------------------
# Session-management checks (M-100 through M-110)
# ---------------------------------------------------------------------------


def _check_m100(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-100: When session.mode in {session, persistent}, the session block MUST
    declare mode, ownership.role, and tagging.correlation_id."""
    if manifest.session is None:
        return []
    mode = manifest.session.mode
    if mode not in (SessionMode.SESSION, SessionMode.PERSISTENT):
        return []

    violations: list[InvariantViolation] = []
    if manifest.session.ownership is None:
        violations.append(
            _v(
                "M-100",
                InvariantSeverity.ERROR,
                f"session.mode is {mode!r} but session.ownership (required field "
                f"with role) is not declared.",
                _CITATION_S1_SESSION,
                "/session/ownership",
            )
        )
    if manifest.session.tagging is None:
        violations.append(
            _v(
                "M-100",
                InvariantSeverity.ERROR,
                f"session.mode is {mode!r} but session.tagging.correlation_id is not declared.",
                _CITATION_S1_SESSION,
                "/session/tagging",
            )
        )
    return violations


def _check_m101(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-101: owner_capable MUST include session_management in capability.declarations."""
    if manifest.session is None or manifest.session.ownership is None:
        return []
    if manifest.session.ownership.role != SessionOwnershipRole.OWNER_CAPABLE:
        return []
    declared_names = {d.name for d in manifest.capability.declarations}
    if "session_management" not in declared_names:
        return [
            _v(
                "M-101",
                InvariantSeverity.ERROR,
                "session.ownership.role is 'owner_capable' but 'session_management' "
                "is not declared in capability.declarations.",
                _CITATION_S1_SESSION,
                "/capability/declarations",
            )
        ]
    return []


def _check_m102(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-102: owner_capable MUST have non-empty accepts_bootstrap."""
    if manifest.session is None or manifest.session.ownership is None:
        return []
    if manifest.session.ownership.role != SessionOwnershipRole.OWNER_CAPABLE:
        return []
    accepts = manifest.session.ownership.accepts_bootstrap
    if not accepts:
        return [
            _v(
                "M-102",
                InvariantSeverity.ERROR,
                "session.ownership.role is 'owner_capable' but "
                "session.ownership.accepts_bootstrap is absent or empty.",
                _CITATION_S1_SESSION,
                "/session/ownership/accepts_bootstrap",
            )
        ]
    return []


def _check_m103(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-103: API-shaped channel exposed → accepts_bootstrap MUST include session.create."""
    if manifest.session is None or manifest.session.ownership is None:
        return []
    if manifest.session.ownership.role != SessionOwnershipRole.OWNER_CAPABLE:
        return []

    declared_channel_kinds = {str(ch.channel) for ch in manifest.channels}
    has_api_channel = bool(declared_channel_kinds & _API_CHANNELS)
    if not has_api_channel:
        return []

    accepts = manifest.session.ownership.accepts_bootstrap or []
    accepted_strs = {str(a) for a in accepts}
    if BootstrapMechanism.SESSION_CREATE not in accepted_strs:
        return [
            _v(
                "M-103",
                InvariantSeverity.ERROR,
                "Agent exposes an API-shaped channel but "
                "session.ownership.accepts_bootstrap does not include 'session.create'.",
                _CITATION_S1_SESSION,
                "/session/ownership/accepts_bootstrap",
            )
        ]
    return []


def _check_m104_w(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-104-W: When a CLI channel is exposed, accepts_bootstrap SHOULD include
    'fone -s create'."""
    if manifest.session is None or manifest.session.ownership is None:
        return []
    if manifest.session.ownership.role != SessionOwnershipRole.OWNER_CAPABLE:
        return []

    declared_channel_kinds = {str(ch.channel) for ch in manifest.channels}
    if ChannelKind.CLI not in declared_channel_kinds:
        return []

    accepts = manifest.session.ownership.accepts_bootstrap or []
    accepted_strs = {str(a) for a in accepts}
    if BootstrapMechanism.FONE_S_CREATE not in accepted_strs:
        return [
            _v(
                "M-104-W",
                InvariantSeverity.WARNING,
                "Agent exposes a CLI channel. "
                "session.ownership.accepts_bootstrap SHOULD include 'fone -s create'.",
                _CITATION_S1_SESSION,
                "/session/ownership/accepts_bootstrap",
            )
        ]
    return []


def _check_m105(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-105: owner_capable: every authenticated relationship MUST have session_management granted.

    Authenticated relationships: owner, administrator, peer, client.
    Grant satisfied by:
    - capability_access == "all"
    - "session_management" in capability_access.include
    """
    if manifest.session is None or manifest.session.ownership is None:
        return []
    if manifest.session.ownership.role != SessionOwnershipRole.OWNER_CAPABLE:
        return []

    declared_names = {d.name for d in manifest.capability.declarations}
    if "session_management" not in declared_names:
        # M-101 will catch this; skip to avoid duplicate noise
        return []

    violations: list[InvariantViolation] = []
    for rel_idx, rel in enumerate(manifest.relationships):
        if rel.name not in _AUTHENTICATED_RELATIONSHIPS:
            continue
        access = rel.capability_access
        if access == "all":
            continue
        if isinstance(access, CapabilityAccessRules):  # pragma: no branch  # "all" already handled
            included = access.include or []
            if "session_management" in included:
                continue
            # session_management not in include → implicit omission → error
            violations.append(
                _v(
                    "M-105",
                    InvariantSeverity.ERROR,
                    f"owner_capable agent: authenticated relationship {rel.name!r} "
                    f"does not grant 'session_management'. "
                    f"Add 'session_management' to capability_access.include or use "
                    f"capability_access: 'all'.",
                    _CITATION_S1_SESSION,
                    f"/relationships/{rel_idx}/capability_access",
                )
            )
    return violations


def _check_m106(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-106: anonymous relationship MUST NOT be granted session_management implicitly.

    If capability_access == "all" AND anonymous relationship is present → error.
    """
    violations: list[InvariantViolation] = []
    for rel_idx, rel in enumerate(manifest.relationships):
        if rel.name != "anonymous":
            continue
        if rel.capability_access == "all":
            violations.append(
                _v(
                    "M-106",
                    InvariantSeverity.ERROR,
                    "The 'anonymous' relationship MUST NOT receive an implicit "
                    "session_management grant via capability_access='all'. "
                    "Use explicit include/exclude instead.",
                    _CITATION_S1_SESSION,
                    f"/relationships/{rel_idx}/capability_access",
                )
            )
    return violations


def _check_m107(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-107: session_management capability's semantic_block_spec MUST NOT be loosened.

    Spec defaults: allowed_formats == ["json"] exactly, allow_executable_blocks == false,
    max_embedding_depth <= 1, max_semantic_blocks_per_message <= 1 (when declared).
    """
    violations: list[InvariantViolation] = []
    for i, decl in enumerate(manifest.capability.declarations):
        if decl.name != "session_management":
            continue
        spec = decl.semantic_block_spec
        if spec.allowed_formats != ["json"]:
            violations.append(
                _v(
                    "M-107",
                    InvariantSeverity.ERROR,
                    f"session_management semantic_block_spec.allowed_formats MUST be ['json']. "
                    f"Got: {spec.allowed_formats!r}.",
                    _CITATION_S1_SESSION,
                    f"/capability/declarations/{i}/semantic_block_spec/allowed_formats",
                )
            )
        if spec.allow_executable_blocks:
            violations.append(
                _v(
                    "M-107",
                    InvariantSeverity.ERROR,
                    "session_management semantic_block_spec.allow_executable_blocks MUST be false.",
                    _CITATION_S1_SESSION,
                    f"/capability/declarations/{i}/semantic_block_spec/allow_executable_blocks",
                )
            )
        if spec.max_embedding_depth > 1:
            violations.append(
                _v(
                    "M-107",
                    InvariantSeverity.ERROR,
                    f"session_management semantic_block_spec.max_embedding_depth MUST be <= 1. "
                    f"Got: {spec.max_embedding_depth}.",
                    _CITATION_S1_SESSION,
                    f"/capability/declarations/{i}/semantic_block_spec/max_embedding_depth",
                )
            )
        if (
            spec.max_semantic_blocks_per_message is not None
            and spec.max_semantic_blocks_per_message > 1
        ):
            violations.append(
                _v(
                    "M-107",
                    InvariantSeverity.ERROR,
                    f"session_management semantic_block_spec.max_semantic_blocks_per_message "
                    f"MUST be <= 1 when declared. Got: {spec.max_semantic_blocks_per_message}.",
                    _CITATION_S1_SESSION,
                    f"/capability/declarations/{i}/semantic_block_spec/max_semantic_blocks_per_message",
                )
            )
    return violations


def _check_m108(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-108: participant_only/bootstrap_only MUST NOT declare session_management."""
    if manifest.session is None or manifest.session.ownership is None:
        return []
    role = manifest.session.ownership.role
    if role not in (
        SessionOwnershipRole.PARTICIPANT_ONLY,
        SessionOwnershipRole.BOOTSTRAP_ONLY,
    ):
        return []

    declared_names = {d.name for d in manifest.capability.declarations}
    if "session_management" in declared_names:
        return [
            _v(
                "M-108",
                InvariantSeverity.ERROR,
                f"session.ownership.role is {role!r} but 'session_management' is "
                f"declared in capability.declarations. Only 'owner_capable' agents "
                f"may declare this capability.",
                _CITATION_S1_SESSION,
                "/capability/declarations",
            )
        ]
    return []


def _check_m109(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-109: owner_capable with canonical_id_derivation: inputs MUST reference server_secret
    symbolically; literal secret heuristic (32+ char hex/base64) → error."""
    if manifest.session is None or manifest.session.ownership is None:
        return []
    if manifest.session.ownership.role != SessionOwnershipRole.OWNER_CAPABLE:
        return []
    cid = manifest.session.canonical_id_derivation
    if cid is None or cid.inputs is None:
        return []

    violations: list[InvariantViolation] = []
    for inp_idx, inp in enumerate(cid.inputs):
        if _SECRET_RE.match(inp):
            violations.append(
                _v(
                    "M-109",
                    InvariantSeverity.ERROR,
                    f"session.canonical_id_derivation.inputs[{inp_idx}] appears to be a "
                    f"literal secret (32+ char hex/base64 string). "
                    f"Secrets MUST be referenced symbolically (e.g. 'server_secret').",
                    _CITATION_S1_SESSION,
                    f"/session/canonical_id_derivation/inputs/{inp_idx}",
                )
            )
    return violations


def _check_m110(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-110: CLI channel with security.inbound.mode == 'implicit' MUST have
    principal_source == 'os_user'."""
    violations: list[InvariantViolation] = []
    for i, ch in enumerate(manifest.channels):
        if str(ch.channel) != ChannelKind.CLI:
            continue
        if ch.security is None or ch.security.inbound is None:
            continue
        if str(ch.security.inbound.mode) != SecurityInboundMode.IMPLICIT:
            continue
        if ch.principal_source != "os_user":
            violations.append(
                _v(
                    "M-110",
                    InvariantSeverity.ERROR,
                    f"CLI channel tuple at channels[{i}] has security.inbound.mode='implicit' "
                    f"but principal_source is {ch.principal_source!r}. "
                    f"Implicit CLI trust MUST use principal_source='os_user'.",
                    _CITATION_S1_SESSION,
                    f"/channels/{i}/principal_source",
                )
            )
    return violations


# ---------------------------------------------------------------------------
# Session-nesting checks (M-200 through M-203)
# ---------------------------------------------------------------------------


def _check_m200(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-200: session.nesting.max_depth MUST be a positive integer (>= 1).

    Redundant with parser field constraint (ge=1) but reinforced here.
    """
    if manifest.session is None or manifest.session.nesting is None:
        return []
    max_depth = manifest.session.nesting.max_depth
    if max_depth is not None and max_depth < 1:  # pragma: no cover  # M-200: parser enforces ge=1
        return [
            _v(
                "M-200",
                InvariantSeverity.ERROR,
                f"session.nesting.max_depth MUST be >= 1 when declared. Got: {max_depth}.",
                _CITATION_S1_NESTING,
                "/session/nesting/max_depth",
            )
        ]
    return []


def _check_m201(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-201: bootstrap_only MUST NOT declare supports_being_parent: true."""
    if manifest.session is None or manifest.session.ownership is None:
        return []
    if manifest.session.ownership.role != SessionOwnershipRole.BOOTSTRAP_ONLY:
        return []
    if manifest.session.nesting is None:
        return []
    if manifest.session.nesting.supports_being_parent is True:
        return [
            _v(
                "M-201",
                InvariantSeverity.ERROR,
                "session.ownership.role is 'bootstrap_only' but "
                "session.nesting.supports_being_parent is true. "
                "bootstrap_only agents MUST NOT declare supports_being_parent: true.",
                _CITATION_S1_NESTING,
                "/session/nesting/supports_being_parent",
            )
        ]
    return []


def _check_m202(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-202: participant_only MUST NOT declare supports_being_parent: true."""
    if manifest.session is None or manifest.session.ownership is None:
        return []
    if manifest.session.ownership.role != SessionOwnershipRole.PARTICIPANT_ONLY:
        return []
    if manifest.session.nesting is None:
        return []
    if manifest.session.nesting.supports_being_parent is True:
        return [
            _v(
                "M-202",
                InvariantSeverity.ERROR,
                "session.ownership.role is 'participant_only' but "
                "session.nesting.supports_being_parent is true. "
                "participant_only agents MUST NOT declare supports_being_parent: true.",
                _CITATION_S1_NESTING,
                "/session/nesting/supports_being_parent",
            )
        ]
    return []


def _check_m203(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-203: supports_child_sessions == false → informational notice.

    Severity is WARNING (no INFO enum member); code prefix M-2xx distinguishes it.
    Phase 6 enforces the runtime constraint.
    """
    if manifest.session is None or manifest.session.nesting is None:
        return []
    if manifest.session.nesting.supports_child_sessions is False:
        return [
            _v(
                "M-203",
                InvariantSeverity.WARNING,
                "session.nesting.supports_child_sessions is false. "
                "This agent declares that it rejects parent_session_id spawns. "
                "Phase 6 enforces the runtime constraint.",
                _CITATION_S1_NESTING,
                "/session/nesting/supports_child_sessions",
            )
        ]
    return []


# ---------------------------------------------------------------------------
# Session-archival checks (M-220)
# ---------------------------------------------------------------------------


def _check_m220(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-220: session.archival block well-formed when present.

    Phase 7 deliverable per plan/phase-07-session-nesting.md A23.
    When session.archival is declared, ``enabled`` MUST be a boolean.
    Pydantic shape-checks this; M-220 is the runtime restatement that
    surfaces a clear invariant code in the manifest validator output.

    Spec: specs/04-session.md line 259 (archival opt-in semantics).
    Plan: plan/phase-07-session-nesting.md A23.
    """
    if manifest.session is None or manifest.session.archival is None:
        return []
    # Pydantic already enforces the boolean type; this check fires for a
    # defence-in-depth re-statement that produces a clear M-220 code.
    if not isinstance(manifest.session.archival.enabled, bool):  # pragma: no cover
        return [
            _v(
                "M-220",
                InvariantSeverity.ERROR,
                "session.archival.enabled MUST be a boolean when the archival "
                "block is present (M-220). Pydantic enforces type; this check "
                "is the runtime restatement.",
                _CITATION_S1_SESSION,
                "/session/archival/enabled",
            )
        ]
    return []


# ---------------------------------------------------------------------------
# Security-context checks (M-300 through M-301)
# ---------------------------------------------------------------------------


def _check_m300(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-300: When security_context_policy is declared,
    elevation_constraints.non_escalation_invariant SHOULD be true."""
    if manifest.security_context_policy is None:
        return []
    ec = manifest.security_context_policy.elevation_constraints
    if ec is None or not ec.non_escalation_invariant:
        return [
            _v(
                "M-300",
                InvariantSeverity.WARNING,
                "security_context_policy is declared but "
                "elevation_constraints.non_escalation_invariant is absent or false. "
                "SHOULD be true to prevent privilege escalation.",
                _CITATION_S1_SECURITY,
                "/security_context_policy/elevation_constraints/non_escalation_invariant",
            )
        ]
    return []


def _check_m301(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-301: security_context_policy.levels keys MUST be a subset of
    {"standard", "elevated", "privileged"} (redundant with parser enum)."""
    if manifest.security_context_policy is None:
        return []
    from p3394.manifest.models import SecurityContextLevel

    valid_levels = {str(lv) for lv in SecurityContextLevel}
    violations: list[InvariantViolation] = []
    for key in manifest.security_context_policy.levels:
        if str(key) not in valid_levels:  # pragma: no cover  # M-301: parser enforces enum
            violations.append(
                _v(
                    "M-301",
                    InvariantSeverity.ERROR,
                    f"security_context_policy.levels key {key!r} is not one of "
                    f"{sorted(valid_levels)}.",
                    _CITATION_S1_SECURITY,
                    "/security_context_policy/levels",
                )
            )
    return violations


# ---------------------------------------------------------------------------
# Conformance checks (M-400 through M-407-W)
# ---------------------------------------------------------------------------


def _check_m400(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-400: Level >= 2 requires semantic_block_constraints."""
    level = manifest.conformance.p3394_level
    if level < 2:
        return []
    if "semantic_block_constraints" in missing_sections(manifest, 2):
        return [
            _v(
                "M-400",
                InvariantSeverity.ERROR,
                f"conformance.p3394_level is {level} (>= 2) but "
                f"semantic_block_constraints is not declared (required by Section 6 R2.5).",
                _CITATION_S6,
                "/semantic_block_constraints",
            )
        ]
    return []


def _check_m401(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-401: Level >= 2 requires at least two distinct relationships with different
    capability_access profiles (Section 6 R2.4)."""
    level = manifest.conformance.p3394_level
    if level < 2:
        return []

    # Distinct capability_access profiles: "all" vs. specific include sets
    profiles: set[str] = set()
    for rel in manifest.relationships:
        if rel.capability_access == "all":
            profiles.add("__all__")
        elif isinstance(rel.capability_access, CapabilityAccessRules):  # pragma: no branch
            include_key = tuple(sorted(rel.capability_access.include or []))
            exclude_key = tuple(sorted(rel.capability_access.exclude or []))
            profiles.add(f"inc={include_key},exc={exclude_key}")

    if len(profiles) < 2:
        return [
            _v(
                "M-401",
                InvariantSeverity.ERROR,
                f"conformance.p3394_level is {level} (>= 2) but manifest does not declare "
                f"at least two distinct relationship capability_access profiles "
                f"(required by Section 6 R2.4).",
                _CITATION_S6,
                "/relationships",
            )
        ]
    return []


def _check_m402(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-402: Level >= 2 requires at least two distinct channels (Section 6 R2.2)."""
    level = manifest.conformance.p3394_level
    if level < 2:
        return []
    if "semantic_block_constraints" in missing_sections(manifest, 2):
        # Don't double-report; let M-400 catch
        pass
    distinct_channels = {str(ch.channel) for ch in manifest.channels}
    if len(manifest.channels) < 2:
        return [
            _v(
                "M-402",
                InvariantSeverity.ERROR,
                f"conformance.p3394_level is {level} (>= 2) but manifest declares fewer than "
                f"2 channels (required by Section 6 R2.2).",
                _CITATION_S6,
                "/channels",
            )
        ]
    if len(distinct_channels) < 2:
        return [
            _v(
                "M-402",
                InvariantSeverity.ERROR,
                f"conformance.p3394_level is {level} (>= 2) but all channels use the same "
                f"channel kind (required by Section 6 R2.2: two or more distinct channels).",
                _CITATION_S6,
                "/channels",
            )
        ]
    return []


def _check_m403(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-403: Level >= 3 requires security_context_policy."""
    level = manifest.conformance.p3394_level
    if level < 3:
        return []
    if "security_context_policy" in missing_sections(manifest, 3):
        return [
            _v(
                "M-403",
                InvariantSeverity.ERROR,
                f"conformance.p3394_level is {level} (>= 3) but "
                f"security_context_policy is not declared (required by Section 6 R3.2).",
                _CITATION_S6,
                "/security_context_policy",
            )
        ]
    return []


def _check_m404(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-404: Level >= 3 requires at least one extension_profiles entry."""
    level = manifest.conformance.p3394_level
    if level < 3:
        return []
    if "extension_profiles" in missing_sections(manifest, 3):
        return [
            _v(
                "M-404",
                InvariantSeverity.ERROR,
                f"conformance.p3394_level is {level} (>= 3) but "
                f"extension_profiles is not declared (required by Section 6 R3.3).",
                _CITATION_S6,
                "/extension_profiles",
            )
        ]
    return []


def _check_m405(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-405: Level == 1 MUST NOT declare security_context_policy,
    semantic_block_constraints, or extension_profiles."""
    level = manifest.conformance.p3394_level
    if level != 1:
        return []

    violations: list[InvariantViolation] = []
    if manifest.security_context_policy is not None:
        violations.append(
            _v(
                "M-405",
                InvariantSeverity.ERROR,
                "conformance.p3394_level is 1 but security_context_policy is declared. "
                "Level 1 MUST NOT declare higher-level sections.",
                _CITATION_S6,
                "/security_context_policy",
            )
        )
    if manifest.semantic_block_constraints is not None:
        violations.append(
            _v(
                "M-405",
                InvariantSeverity.ERROR,
                "conformance.p3394_level is 1 but semantic_block_constraints is declared. "
                "Level 1 MUST NOT declare higher-level sections.",
                _CITATION_S6,
                "/semantic_block_constraints",
            )
        )
    if manifest.extension_profiles is not None:
        violations.append(
            _v(
                "M-405",
                InvariantSeverity.ERROR,
                "conformance.p3394_level is 1 but extension_profiles is declared. "
                "Level 1 MUST NOT declare higher-level sections.",
                _CITATION_S6,
                "/extension_profiles",
            )
        )
    return violations


def _check_m406(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-406: conformance.this_agent.level MUST be <= conformance.p3394_level."""
    if manifest.conformance.this_agent is None:
        return []
    this_level = manifest.conformance.this_agent.level
    if this_level is None:
        return []
    p3394_level = manifest.conformance.p3394_level
    if this_level > p3394_level:
        return [
            _v(
                "M-406",
                InvariantSeverity.ERROR,
                f"conformance.this_agent.level ({this_level}) MUST NOT exceed "
                f"conformance.p3394_level ({p3394_level}). "
                f"Over-declaration of this_agent.level is not permitted.",
                _CITATION_S6,
                "/conformance/this_agent/level",
            )
        ]
    return []


def _check_m407_w(manifest: AgentManifest) -> list[InvariantViolation]:
    """M-407-W: conformance block present but this_agent absent → warning.

    The parser rejects a missing conformance block entirely (M-001 would fire).
    This warning covers the lenient case where conformance is present but
    this_agent is absent.
    """
    if manifest.conformance.this_agent is None:
        return [
            _v(
                "M-407-W",
                InvariantSeverity.WARNING,
                "conformance block is declared but conformance.this_agent is absent. "
                "External callers may treat this as Level 0 "
                "(specs/06-conformance-levels.md).",
                _CITATION_S6,
                "/conformance/this_agent",
            )
        ]
    return []


# ---------------------------------------------------------------------------
# Master check list (deterministic order)
# ---------------------------------------------------------------------------

_CHECKS = [
    _check_m001,
    _check_m002,
    _check_m003,
    _check_m004,
    _check_m005,
    _check_m005_w,
    _check_m006,
    _check_m007,
    _check_m008,
    _check_m009,
    _check_m010,
    _check_m011,
    _check_m012,
    _check_m013,
    _check_m014_w,
    _check_m015_w,
    _check_m100,
    _check_m101,
    _check_m102,
    _check_m103,
    _check_m104_w,
    _check_m105,
    _check_m106,
    _check_m107,
    _check_m108,
    _check_m109,
    _check_m110,
    _check_m200,
    _check_m201,
    _check_m202,
    _check_m203,
    _check_m220,
    _check_m300,
    _check_m301,
    _check_m400,
    _check_m401,
    _check_m402,
    _check_m403,
    _check_m404,
    _check_m405,
    _check_m406,
    _check_m407_w,
]


def check_invariants(manifest: AgentManifest) -> list[InvariantViolation]:
    """Run all Phase 2 static invariant checks on a parsed manifest.

    Args:
        manifest: A successfully parsed AgentManifest instance.

    Returns:
        A list of InvariantViolation objects, sorted primarily by code and
        secondarily by json_pointer. An empty list means the manifest is
        valid at Phase 2 depth.
    """
    all_violations: list[InvariantViolation] = []
    for check_fn in _CHECKS:
        all_violations.extend(check_fn(manifest))

    # Deterministic sort: primary by code, secondary by json_pointer
    all_violations.sort(key=lambda v: (v.code, v.json_pointer))
    return all_violations
