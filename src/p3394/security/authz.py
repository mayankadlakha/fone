"""Relationship × capability authorization engine for P3394 v0.9.0.

# Spec: specs/05-security.md §5 "Capability Access", "Allowed Speech Acts",
#        "Rules and Invariants", "Required Elements — relationships,
#        capability_access, allowed_speech_acts, relationship_mapping"
# Plan: plan/phase-03-security.md §5.1

Design decisions (from plan/phase-03-security.md §3):
  A1: Pydantic v2 is the single source of truth (GrantDecision is a frozen
      BaseModel with extra="forbid").
  A2: Reuse p3394.umf and p3394.manifest types; no parallel enums.
  A3: Declaration-vs-runtime sharp line: authorize() receives a fully-bound
      AgentManifest and UmfEnvelope; it compares, never re-validates shape.
  A4: extra="forbid" on all Phase 3 models.
  A5: Phase 3 is synchronous by default — no async here.
  A12: violation_to_agent_error in errors.py is the only way to build
       agent.error from a SecurityViolation (not called from here).
  A13: Invariant codes are area-prefixed: AUTHZ-001..008, AUTHZ-009-W.
  A17: Defensive branches cite the upstream Phase 1/2 invariant they duplicate.

Invariants enforced here:
  AUTHZ-001  envelope.metadata.relationship MUST be non-None and MUST match a
             declared manifest.relationships[*].name.
             Spec: §5 'Relationship is the sole basis for capability authorization'
  AUTHZ-002  envelope.metadata.invoked_capability MUST match a
             manifest.capability.declarations[*].name.
             Spec: §5 'Capability authorization MUST be evaluated per relationship'
  AUTHZ-003  When the resolved relationship's capability_access is an object,
             invoked_capability MUST be in include (when declared) AND MUST NOT
             be in exclude. When capability_access == "all", no check.
             Spec: §5 Required Elements 'capability_access'
  AUTHZ-004  The envelope's speech act MUST be in the resolved relationship's
             allowed_speech_acts. When "unrestricted", all six standard acts pass.
             Spec: §5 'Messages with disallowed speech acts MUST be rejected'
  AUTHZ-005  When the resolved relationship's name is "anonymous",
             invoked_capability MUST NOT be "handle_message".
             Spec: §5 Required Elements 'anonymous: no handle_message invocation'
  AUTHZ-006  At least one manifest.capability.bindings[*] MUST match on
             (relationship, channel_kind) AND grant invoked_capability.
             First-match wins.
             Spec: §5 'Relationship resolution MUST use first-match semantics'
  AUTHZ-007  If message_type does not begin with a recognised SpeechAct prefix,
             treat speech act as unknown and deny. Reserved session.* types map
             to SpeechAct.COMMAND (conservative; see OQ-6 in plan §11).
             Spec: §3 message_type + §5 speech-act enforcement
  AUTHZ-008  envelope.metadata.service_principal MUST be populated when
             relationship != "anonymous".
             Spec: §5 'The service principal MUST be resolved from the
             channel identity by the adapter'
  AUTHZ-009-W  When resolved relationship is "anonymous" AND invoked_capability
               is in {"ping","get_manifest"} AND the bound binding's capabilities
               is None (all-granted), emit a WARNING.
               Spec: §5 Design Notes on anonymous discovery
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from p3394.manifest import (
    AgentManifest,
    CapabilityBinding,
    CapabilityDeclaration,
    RelationshipDeclaration,
)
from p3394.security.errors import SecurityViolation, ViolationSeverity
from p3394.umf import ReasonCode, SpeechAct, UmfEnvelope

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_SPEC_CITATION_AUTHZ = "specs/05-security.md §5 Rules and Invariants"
_SPEC_CITATION_MSG_TYPE = (
    "specs/03-universal-message-format.md §3 message_type + "
    "specs/05-security.md §5 speech-act enforcement"
)

# Standard six SpeechAct values as a frozenset of their string values.
_ALL_SPEECH_ACT_VALUES: frozenset[str] = frozenset(sa.value for sa in SpeechAct)

# Reserved session.* message-type prefix — conservatively mapped to COMMAND (OQ-6).
_SESSION_PREFIX = "session."

# Anonymous relationship name (wire value).
_ANONYMOUS = "anonymous"

# Discovery capabilities that anonymous callers may legitimately invoke.
_ANONYMOUS_DISCOVERY_CAPABILITIES: frozenset[str] = frozenset({"ping", "get_manifest"})


# ---------------------------------------------------------------------------
# GrantDecision output model
# ---------------------------------------------------------------------------


class GrantDecision(BaseModel):
    """Output of authorize(). ``grant`` is the gate-open/gate-closed bit.

    When ``grant=False``, ``violation`` is populated with the first-triggered
    invariant and the effective_* fields are None.

    When ``grant=True``, ``violation`` is None and the effective_* fields carry
    the resolved entries that later primitives (sub-agents 3.2, 3.3, 3.4,
    Phase 4 adapter) read.

    Fields:
      grant: True when all AUTHZ-001..008 checks pass.
      violation: The first AUTHZ-xxx violation (ERROR or WARNING) that fired.
      effective_relationship: The manifest RelationshipDeclaration matched by
        envelope.metadata.relationship. None when grant=False.
      effective_capability: The manifest CapabilityDeclaration matched by
        envelope.metadata.invoked_capability. None when grant=False.
      effective_binding: The first CapabilityBinding that matched on
        (relationship, channel_kind, invoked_capability). None when grant=False.
      resolved_speech_act: The SpeechAct parsed from message_type. None when
        grant=False (AUTHZ-007 fired), or None for session.* types mapped to
        COMMAND (resolved_speech_act is still COMMAND in that case — see
        implementation note in extract_speech_act).

    Spec: plan/phase-03-security.md §5.1 public API.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    grant: bool
    violation: SecurityViolation | None = None
    effective_relationship: RelationshipDeclaration | None = None
    effective_capability: CapabilityDeclaration | None = None
    effective_binding: CapabilityBinding | None = None
    resolved_speech_act: SpeechAct | None = None


# ---------------------------------------------------------------------------
# Violation helpers
# ---------------------------------------------------------------------------


def _make_violation(
    code: str,
    message: str,
    json_pointer: str,
    *,
    severity: ViolationSeverity = ViolationSeverity.ERROR,
    reason_code: ReasonCode | str = ReasonCode.AUTHENTICATION_FAILED,
    spec_citation: str = _SPEC_CITATION_AUTHZ,
) -> SecurityViolation:
    """Construct a SecurityViolation for an AUTHZ-xxx invariant."""
    return SecurityViolation(
        code=code,
        severity=severity,
        message=message,
        spec_citation=spec_citation,
        json_pointer=json_pointer,
        reason_code=reason_code,
    )


# ---------------------------------------------------------------------------
# Helper: extract_speech_act
# ---------------------------------------------------------------------------


def extract_speech_act(message_type: str) -> SpeechAct | None:
    """Extract the SpeechAct from a message_type string.

    The message_type format is ``<speech_act>.<action>`` (§3). The SpeechAct
    is the prefix before the first dot.

    Returns:
        The matching SpeechAct enum member when the prefix is a known value.
        Returns None when the prefix is not a known SpeechAct value — the
        caller then applies the AUTHZ-007 denial.

    Notes:
        Reserved ``session.*`` message types do NOT begin with a SpeechAct
        prefix; this function returns None for them. The :func:`authorize`
        function applies the conservative OQ-6 mapping (session.* → COMMAND)
        after receiving None from this helper.

    Spec: plan/phase-03-security.md §5.1 helper; OQ-6 (plan §11).
    """
    dot_idx = message_type.find(".")
    if dot_idx == -1:
        return None  # no dot — malformed; AUTHZ-007 fires
    prefix = message_type[:dot_idx]
    try:
        return SpeechAct(prefix)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Helper: match_binding
# ---------------------------------------------------------------------------


def match_binding(
    bindings: list[CapabilityBinding],
    relationship: str,
    channel_kind: str,
    invoked_capability: str,
) -> CapabilityBinding | None:
    """Return the first CapabilityBinding matching (relationship, channel_kind, capability).

    First-match semantics per §5 "Relationship resolution MUST use first-match
    semantics."

    A binding matches when:
    - ``binding.relationship == relationship``
    - ``channel_kind in binding.channels``
    - ``binding.capabilities is None`` (all-granted) OR
      ``invoked_capability in binding.capabilities``

    Args:
        bindings: Ordered list of CapabilityBinding entries from the manifest.
        relationship: The resolved relationship name (e.g. "administrator").
        channel_kind: The channel kind string (e.g. "openapi", "cli").
        invoked_capability: The capability name from the envelope.

    Returns:
        The first matching CapabilityBinding, or None when no binding matches.

    Spec: plan/phase-03-security.md §5.1; §5 'first-match semantics'.
    """
    for binding in bindings:
        if binding.relationship != relationship:
            continue
        if channel_kind not in binding.channels:
            continue
        if binding.capabilities is None or invoked_capability in binding.capabilities:
            return binding
    return None


# ---------------------------------------------------------------------------
# Main: authorize
# ---------------------------------------------------------------------------


def authorize(
    manifest: AgentManifest,
    envelope: UmfEnvelope,
    *,
    channel_kind: str,
) -> GrantDecision:
    """Evaluate a capability authorization decision for an inbound envelope.

    Pure function — no side effects, no I/O, no state mutation. The caller
    (Phase 4 adapter) MUST invoke this on every inbound message; an active
    session MUST NOT confer persistent authorization (§5 'Relationship resolution
    MUST occur on every message').

    Invariants evaluated in order: AUTHZ-001 → 008 (first denial wins).
    AUTHZ-009-W is appended to the decision record when AUTHZ-001..008 all pass
    and the warning condition is met.

    Args:
        manifest: Fully-bound AgentManifest (declaration-time artefact).
        envelope: Fully-bound UmfEnvelope (runtime artefact).
        channel_kind: Transport identifier matching a manifest channels[*].channel
            value (e.g. "openapi", "cli"). Phase 4 adapter supplies this.

    Returns:
        GrantDecision with grant=True when all checks pass, grant=False with
        the first-triggered violation otherwise.

    Raises:
        Nothing. Shape errors in manifest or envelope are caller bugs (A3).

    Spec: plan/phase-03-security.md §5.1; §5 Rules and Invariants.
    """
    meta = envelope.metadata

    # ------------------------------------------------------------------
    # AUTHZ-008: service_principal MUST be present for non-anonymous
    # relationships. Checked before AUTHZ-001 because we need to know
    # the relationship name first — but if the relationship is absent,
    # AUTHZ-001 fires. We check AUTHZ-008 after AUTHZ-001 below.
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # AUTHZ-001: relationship MUST be populated and match a declared name.
    # ------------------------------------------------------------------
    raw_relationship = meta.relationship
    if raw_relationship is None:
        return GrantDecision(
            grant=False,
            violation=_make_violation(
                "AUTHZ-001",
                "envelope.metadata.relationship is absent; relationship is the sole"
                " basis for capability authorization and MUST be resolved by the adapter.",
                "/metadata/relationship",
                reason_code=ReasonCode.AUTHENTICATION_FAILED,
            ),
        )

    # Convert enum to wire string for comparison with manifest names.
    relationship_name = (
        raw_relationship.value if hasattr(raw_relationship, "value") else str(raw_relationship)
    )

    # Defensive branch: manifest.relationships non-empty is a Phase 2 invariant
    # (AgentManifest.relationships = Field(min_length=1)). This branch can only
    # fire if the caller passes an invalid manifest object bypassing Pydantic.
    # pragma: no cover — preempted by Phase 2 AgentManifest.relationships min_length=1
    matched_rel: RelationshipDeclaration | None = None
    for rel_decl in manifest.relationships:  # pragma: no branch
        if rel_decl.name == relationship_name:
            matched_rel = rel_decl
            break

    if matched_rel is None:
        return GrantDecision(
            grant=False,
            violation=_make_violation(
                "AUTHZ-001",
                f"envelope.metadata.relationship={relationship_name!r} does not match"
                " any declared manifest.relationships[*].name. Relationship is the"
                " sole basis for capability authorization.",
                "/metadata/relationship",
                reason_code=ReasonCode.AUTHENTICATION_FAILED,
            ),
        )

    # ------------------------------------------------------------------
    # AUTHZ-008: non-anonymous relationship requires service_principal.
    # ------------------------------------------------------------------
    if relationship_name != _ANONYMOUS and meta.service_principal is None:
        return GrantDecision(
            grant=False,
            violation=_make_violation(
                "AUTHZ-008",
                f"envelope.metadata.service_principal is absent for relationship"
                f"={relationship_name!r}. The service principal MUST be resolved"
                " from the channel identity by the adapter for all non-anonymous"
                " relationships.",
                "/metadata/service_principal",
                reason_code=ReasonCode.AUTHENTICATION_FAILED,
            ),
        )

    # ------------------------------------------------------------------
    # AUTHZ-007: derive speech act from message_type prefix.
    # Reserved session.* types map to COMMAND (OQ-6 conservative; plan §11).
    # ------------------------------------------------------------------
    speech_act = extract_speech_act(envelope.message_type)

    if speech_act is None:
        # Check if it's a reserved session.* type.
        if envelope.message_type.startswith(_SESSION_PREFIX):
            # OQ-6 conservative mapping: session.* → COMMAND.
            speech_act = SpeechAct.COMMAND
        else:
            # Truly unknown prefix — AUTHZ-007 denies.
            return GrantDecision(
                grant=False,
                violation=_make_violation(
                    "AUTHZ-007",
                    f"message_type={envelope.message_type!r}: the prefix before the"
                    " first '.' is not a recognised SpeechAct value and is not a"
                    " reserved 'session.*' type. Cannot determine speech act for"
                    " authorization. Valid prefixes: "
                    + ", ".join(sorted(_ALL_SPEECH_ACT_VALUES))
                    + "; reserved: 'session.*' (maps to 'command').",
                    "/message_type",
                    reason_code=ReasonCode.AUTHENTICATION_FAILED,
                    spec_citation=_SPEC_CITATION_MSG_TYPE,
                ),
            )

    # ------------------------------------------------------------------
    # AUTHZ-002: invoked_capability MUST match a declared capability name.
    # ------------------------------------------------------------------
    invoked_capability = meta.invoked_capability
    if invoked_capability is None:
        return GrantDecision(
            grant=False,
            violation=_make_violation(
                "AUTHZ-002",
                "envelope.metadata.invoked_capability is absent. Capability"
                " authorization MUST be evaluated per relationship but the"
                " capability name is not specified.",
                "/metadata/invoked_capability",
                reason_code=ReasonCode.UNKNOWN_CAPABILITY,
            ),
        )

    matched_cap: CapabilityDeclaration | None = None
    for cap_decl in manifest.capability.declarations:
        if cap_decl.name == invoked_capability:
            matched_cap = cap_decl
            break

    if matched_cap is None:
        return GrantDecision(
            grant=False,
            violation=_make_violation(
                "AUTHZ-002",
                f"envelope.metadata.invoked_capability={invoked_capability!r} does"
                " not match any manifest.capability.declarations[*].name."
                " Capability authorization MUST be evaluated per relationship.",
                "/metadata/invoked_capability",
                reason_code=ReasonCode.UNKNOWN_CAPABILITY,
            ),
        )

    # ------------------------------------------------------------------
    # AUTHZ-005: anonymous relationship MUST NOT invoke handle_message.
    # ------------------------------------------------------------------
    if relationship_name == _ANONYMOUS and invoked_capability == "handle_message":
        return GrantDecision(
            grant=False,
            violation=_make_violation(
                "AUTHZ-005",
                "Anonymous callers MUST NOT invoke handle_message."
                " Anonymous access is restricted to discovery capabilities"
                " (ping, get_manifest). Invoke as an authenticated caller"
                " for handle_message access.",
                "/metadata/invoked_capability",
                reason_code="p3394.authz.denied",
            ),
        )

    # ------------------------------------------------------------------
    # AUTHZ-003: capability_access include/exclude check.
    # When capability_access == "all", skip this check entirely.
    # ------------------------------------------------------------------
    cap_access = matched_rel.capability_access
    if cap_access != "all":
        # cap_access is a CapabilityAccessRules instance.
        include_list = cap_access.include
        exclude_list = cap_access.exclude

        # A capability in the exclude list is always denied.
        if exclude_list is not None and invoked_capability in exclude_list:
            return GrantDecision(
                grant=False,
                violation=_make_violation(
                    "AUTHZ-003",
                    f"invoked_capability={invoked_capability!r} is in the exclude"
                    f" list for relationship={relationship_name!r}:"
                    f" {exclude_list!r}. The capability is explicitly denied.",
                    "/metadata/invoked_capability",
                    reason_code="p3394.authz.denied",
                ),
            )

        # When include is declared, capability must be in it.
        if include_list is not None and invoked_capability not in include_list:
            return GrantDecision(
                grant=False,
                violation=_make_violation(
                    "AUTHZ-003",
                    f"invoked_capability={invoked_capability!r} is NOT in the include"
                    f" list for relationship={relationship_name!r}:"
                    f" {include_list!r}. Only explicitly listed capabilities are"
                    " permitted.",
                    "/metadata/invoked_capability",
                    reason_code="p3394.authz.denied",
                ),
            )

    # ------------------------------------------------------------------
    # AUTHZ-004: speech act MUST be in allowed_speech_acts.
    # When "unrestricted", all six standard acts pass.
    # ------------------------------------------------------------------
    allowed_acts = matched_rel.allowed_speech_acts
    if allowed_acts != "unrestricted":
        # allowed_acts is a list[SpeechAct]
        allowed_act_values: set[str] = {
            sa.value if hasattr(sa, "value") else str(sa) for sa in allowed_acts
        }
        speech_act_value = speech_act.value
        if speech_act_value not in allowed_act_values:
            return GrantDecision(
                grant=False,
                violation=_make_violation(
                    "AUTHZ-004",
                    f"speech_act={speech_act_value!r} is not in the"
                    f" allowed_speech_acts for relationship={relationship_name!r}:"
                    f" {sorted(allowed_act_values)!r}. Messages with disallowed"
                    " speech acts MUST be rejected.",
                    "/message_type",
                    reason_code="p3394.authz.denied",
                ),
            )

    # ------------------------------------------------------------------
    # AUTHZ-006: at least one binding MUST match (relationship, channel_kind,
    # invoked_capability). First-match semantics.
    # ------------------------------------------------------------------
    matched_binding = match_binding(
        manifest.capability.bindings,
        relationship_name,
        channel_kind,
        invoked_capability,
    )

    if matched_binding is None:
        return GrantDecision(
            grant=False,
            violation=_make_violation(
                "AUTHZ-006",
                f"No manifest.capability.bindings[*] matches"
                f" (relationship={relationship_name!r},"
                f" channel_kind={channel_kind!r},"
                f" invoked_capability={invoked_capability!r})."
                " At least one binding MUST match for the authorization to proceed.",
                "/metadata/invoked_capability",
                reason_code="p3394.authz.denied",
            ),
        )

    # ------------------------------------------------------------------
    # All ERROR-level invariants passed. Check AUTHZ-009-W (warning only).
    # ------------------------------------------------------------------
    warning: SecurityViolation | None = None
    if (
        relationship_name == _ANONYMOUS
        and invoked_capability in _ANONYMOUS_DISCOVERY_CAPABILITIES
        and matched_binding.capabilities is None
    ):
        # AUTHZ-009-W: anonymous caller on all-granted binding — legal but unusual.
        warning = _make_violation(
            "AUTHZ-009-W",
            f"Anonymous relationship granted {invoked_capability!r} via an"
            " all-capabilities binding (capabilities=None). This is legal but"
            " unusual — consider restricting the binding to a specific list"
            " (e.g. ['ping','get_manifest']) to make the authorization policy"
            " explicit.",
            "/metadata/invoked_capability",
            severity=ViolationSeverity.WARNING,
            reason_code="p3394.authz.denied",
        )

    # ------------------------------------------------------------------
    # Grant.
    # ------------------------------------------------------------------
    return GrantDecision(
        grant=True,
        violation=warning,  # None or AUTHZ-009-W warning
        effective_relationship=matched_rel,
        effective_capability=matched_cap,
        effective_binding=matched_binding,
        resolved_speech_act=speech_act,
    )


__all__ = [
    "GrantDecision",
    "authorize",
    "extract_speech_act",
    "match_binding",
]
