"""Security-context state machine and non-escalation predicate.

# Spec: specs/05-security.md §5 "Security Context Elevation",
#        "NON-ESCALATION INVARIANT (security context elevation)"
# Plan: plan/phase-03-security.md §5.2

Design decisions (from plan/phase-03-security.md §3):
  A1: Pydantic v2 is the single source of truth for every runtime decision.
  A4: extra="forbid" everywhere.
  A5: Phase 3 is synchronous by default; these are pure functions over
      in-memory data. Phase 6 will store ElevationState in the session
      context compartment; Phase 7 will invoke non_escalation_allows at
      child spawn.
  A6: non_escalation_allows is a top-level pure predicate shared by CTX-003,
      DLG-002, and the Phase 7 child-vs-parent spawn check. Implemented once,
      exported at module top level.
  A13: Invariant codes are area-prefixed: CTX-001..008, CTX-300-W.
  A16: No runtime dep on Phase 4+ modules.
  A17: Defensive branch in request_elevation (empty levels) is pragma'd
       citing Phase 2 M-301 (non-empty levels invariant).

Invariants implemented here:
  CTX-001  ElevationRequest.target_level MUST be a key in
           manifest.security_context_policy.levels. When policy absent,
           any non-STANDARD request is denied.
  CTX-002  credentials_presented MUST be a superset of
           policy.levels[target_level].credentials_required.
  CTX-003  NON-ESCALATION INVARIANT: target_level ordinal MUST NOT exceed
           state.relationship_ceiling. Client cannot elevate to PRIVILEGED
           regardless of credentials.
  CTX-004  state.elevations_used + 1 MUST NOT exceed
           elevation_constraints.max_elevation_per_session (when declared).
  CTX-005  When state.last_failure_at is set and cooldown_after_failure_ms
           is declared, request.requested_at MUST be at least
           last_failure_at + cooldown_after_failure_ms.
  CTX-006  Elevation timeout: expire_elevation drops current_level to
           STANDARD (or relationship_ceiling if lower) after
           elevation_timeout_ms has elapsed from last_elevation_at.
  CTX-007  envelope.metadata.security_context_level, when present, MUST NOT
           exceed state.current_level at message-receipt time.
  CTX-008  Call-site contract: authorize() MUST be invoked on every envelope.
           Enforced via callers, not asserted in this module directly.
  CTX-300-W  When security_context_policy is declared without
             elevation_constraints.non_escalation_invariant: true, emit a
             WARNING on the first elevation request. Runtime companion to
             Phase 2 M-300.

Open Questions deferred (per plan §11):
  OQ-3   relationship_ceiling_for reads declared policy; returns STANDARD when
         absent. Conservative; WG has not settled a normative per-relationship
         ceiling table.
  OQ-11  Both current-level (via expire_elevation) and ceiling (via
         relationship_ceiling_for) are exported so Phase 7 can pick.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from pydantic import BaseModel, ConfigDict

from p3394.manifest import AgentManifest, ElevationConstraints, SecurityContextPolicy
from p3394.security.errors import SecurityViolation, ViolationSeverity
from p3394.umf import SecurityContextLevel, UmfEnvelope

# ---------------------------------------------------------------------------
# Ordinal mapping — the canonical ordering of security context levels.
# Exported at module top level per A6 so callers do not re-invent it.
# ---------------------------------------------------------------------------

_LEVEL_ORDINAL: dict[SecurityContextLevel, int] = {
    SecurityContextLevel.STANDARD: 0,
    SecurityContextLevel.ELEVATED: 1,
    SecurityContextLevel.PRIVILEGED: 2,
}

# Spec citations reused across multiple violations
_SPEC_ELEVATION = "specs/05-security.md §5 Optional Elements 'security_context_policy'"
_SPEC_NON_ESCALATION = (
    "specs/05-security.md §5 'NON-ESCALATION INVARIANT (security context elevation)'"
)

# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


class ElevationState(BaseModel):
    """Per-session elevation state.

    Phase 3 defines the shape; Phase 6 stores it in the session's
    security-context compartment. Not frozen — Phase 6 will mutate the wrapper
    object; the immutable primitives (ElevationRequest, ElevationOutcome) are
    frozen.

    Fields:
      current_level: The session's active security context level.
      elevations_used: Count of successful elevations in this session.
      last_elevation_at: Timestamp of the most recent successful elevation,
          or None if no elevation has occurred this session.
      last_failure_at: Timestamp of the most recent failed elevation attempt,
          or None if no failure has occurred. Used for cooldown enforcement
          (CTX-005).
      relationship_ceiling: The highest level this session may reach,
          resolved at session-create time from relationship_ceiling_for().
          The non-escalation invariant (CTX-003) MUST hold: current_level
          MUST NOT exceed relationship_ceiling.
    """

    model_config = ConfigDict(extra="forbid")

    current_level: SecurityContextLevel
    elevations_used: int
    last_elevation_at: datetime | None = None
    last_failure_at: datetime | None = None
    relationship_ceiling: SecurityContextLevel


class ElevationRequest(BaseModel):
    """A caller's request to elevate the session's security context level.

    Frozen because it is an input value; state transitions produce a new
    ElevationState via ElevationOutcome.

    Fields:
      target_level: The desired post-elevation level.
      credentials_presented: The credential identifiers the caller presents
          (e.g. ["mfa_token"] or ["mfa_token", "hardware_key"]).
      requested_at: The wall-clock time of the request. Used by CTX-005
          (cooldown) and CTX-006 (timeout) checks.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    target_level: SecurityContextLevel
    credentials_presented: list[str]
    requested_at: datetime


class ElevationOutcome(BaseModel):
    """Outcome of request_elevation().

    Frozen because it is a result value.

    Fields:
      allowed: True when all CTX-001..006 checks pass.
      new_state: Populated (with the updated ElevationState) when allowed==True.
          None when the request is denied.
      violation: Populated with the first-fail CTX-xxx violation when
          allowed==False. None when allowed==True.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed: bool
    new_state: ElevationState | None = None
    violation: SecurityViolation | None = None


# ---------------------------------------------------------------------------
# Pure predicates (A6)
# ---------------------------------------------------------------------------


def non_escalation_allows(
    parent_level: SecurityContextLevel,
    child_level: SecurityContextLevel,
) -> bool:
    """Return True iff child_level does not exceed parent_level in ordinal.

    Pure predicate shared by:
      - CTX-003 (elevation ceiling check within request_elevation)
      - DLG-002 (delegation hop non-escalation, sub-agent 3.3)
      - Phase 7 child-vs-parent spawn check (invoked by Phase 7, not Phase 3)

    Spec: specs/05-security.md §5 'NON-ESCALATION INVARIANT: An elevated
    security context CANNOT exceed the relationship ceiling.'

    Args:
        parent_level: The ceiling level (relationship ceiling or parent
            session level).
        child_level: The level being evaluated (target elevation or child
            session level).

    Returns:
        True when child_level ordinal <= parent_level ordinal.
        Examples:
          non_escalation_allows(PRIVILEGED, ELEVATED) -> True
          non_escalation_allows(ELEVATED, PRIVILEGED) -> False
          non_escalation_allows(STANDARD, STANDARD)   -> True
    """
    return _LEVEL_ORDINAL[child_level] <= _LEVEL_ORDINAL[parent_level]


def relationship_ceiling_for(
    relationship_name: str,
    manifest: AgentManifest,
) -> SecurityContextLevel:
    """Return the highest security context level this relationship may reach.

    Reads manifest.security_context_policy. When the policy is absent or
    declares no levels, returns STANDARD as a conservative default (OQ-3).

    The spec's open question (OQ-3) asks whether the ceiling should be
    fixed per standard relationship type. Phase 3 does NOT invent a
    hard-coded ceiling table; it reads what the manifest declared. The
    conservative STANDARD fallback ensures that a session cannot self-elevate
    beyond STANDARD in the absence of an explicit policy declaration.

    Spec: specs/05-security.md §5 Optional Elements 'security_context_policy'
    Open question OQ-3: plan/phase-03-security.md §11.

    Args:
        relationship_name: The resolved relationship name (e.g. "client",
            "owner"). Currently unused beyond typing — the ceiling comes from
            the policy, not a relationship-type lookup table.
        manifest: The parsed AgentManifest.

    Returns:
        The highest SecurityContextLevel in the declared policy levels,
        or STANDARD when no policy (or no levels) is declared.
    """
    # Suppress unused-argument warning — relationship_name is retained in the
    # signature for Phase 4/7 callers who may pass it; Phase 3 does not
    # hard-code per-relationship ceilings (OQ-3).
    _ = relationship_name

    policy: SecurityContextPolicy | None = manifest.security_context_policy
    # pragma: no cover — Phase 2 M-301 ensures levels non-empty when policy present
    if policy is None or not policy.levels:  # pragma: no cover
        return SecurityContextLevel.STANDARD

    # Return the highest level declared in the policy.
    # _LEVEL_ORDINAL maps every standard level; unknown levels default to 0
    # (STANDARD) as a conservative choice for extension levels.
    return max(policy.levels.keys(), key=lambda lvl: _LEVEL_ORDINAL.get(lvl, 0))


# ---------------------------------------------------------------------------
# Internal helper for building CTX-xxx violations
# ---------------------------------------------------------------------------


def _make_ctx_violation(
    code: str,
    message: str,
    json_pointer: str,
    severity: ViolationSeverity = ViolationSeverity.ERROR,
) -> SecurityViolation:
    """Construct a SecurityViolation for a context-layer invariant."""
    return SecurityViolation(
        code=code,
        severity=severity,
        message=message,
        spec_citation=_SPEC_ELEVATION,
        json_pointer=json_pointer,
        reason_code="authentication_failed",
    )


# ---------------------------------------------------------------------------
# State-machine transitions (pure)
# ---------------------------------------------------------------------------


def request_elevation(
    state: ElevationState,
    request: ElevationRequest,
    manifest: AgentManifest,
) -> ElevationOutcome:
    """Evaluate an elevation request against the manifest policy.

    Evaluates invariants in order: CTX-001 -> CTX-002 -> CTX-003 ->
    CTX-004 -> CTX-005 -> CTX-006 (first-fail semantics; stops at the
    first denied check and returns a violation).

    Also emits CTX-300-W when the manifest policy lacks
    elevation_constraints.non_escalation_invariant: true, but this is a
    WARNING companion and does NOT deny the request.

    Pure function: does NOT mutate state. Returns a new ElevationState in
    ElevationOutcome.new_state when the request is allowed.

    Spec: specs/05-security.md §5 Optional Elements 'security_context_policy'
    Plan: plan/phase-03-security.md §5.2

    Args:
        state: The current ElevationState for this session.
        request: The caller's elevation request.
        manifest: The parsed AgentManifest.

    Returns:
        ElevationOutcome with allowed=True and new_state populated on
        success; allowed=False and violation populated on first denial.
    """
    policy: SecurityContextPolicy | None = manifest.security_context_policy

    # --- CTX-001: target_level must be declared in the policy ---------------
    if policy is None or request.target_level not in policy.levels:
        msg = (
            f"target_level={request.target_level!r} is not declared in "
            f"security_context_policy.levels. "
            + (
                "No security_context_policy is declared in the manifest; "
                "any non-STANDARD elevation request is denied."
                if policy is None
                else f"Declared levels: {list(policy.levels.keys())}."
            )
        )
        violation = _make_ctx_violation("CTX-001", msg, "/target_level")
        new_state = ElevationState(
            current_level=state.current_level,
            elevations_used=state.elevations_used,
            last_elevation_at=state.last_elevation_at,
            last_failure_at=request.requested_at,
            relationship_ceiling=state.relationship_ceiling,
        )
        return ElevationOutcome(allowed=False, new_state=new_state, violation=violation)

    level_decl = policy.levels[request.target_level]
    constraints: ElevationConstraints | None = policy.elevation_constraints

    # --- CTX-002: credentials_presented must be a superset of required ------
    # Parse required credentials from the declaration's credentials_required
    # string. The manifest stores this as a space-separated or comma-separated
    # list of credential names (or empty string for none).
    required_raw = level_decl.credentials_required.strip()
    if required_raw:
        # Accept both space-separated and comma-separated formats.
        required_set: set[str] = {
            c.strip() for c in required_raw.replace(",", " ").split() if c.strip()
        }
    else:
        required_set = set()

    presented_set: set[str] = set(request.credentials_presented)
    missing: set[str] = required_set - presented_set
    if missing:
        msg = (
            f"Elevation to {request.target_level!r} requires credentials "
            f"{sorted(required_set)!r}; missing: {sorted(missing)!r}."
        )
        violation = _make_ctx_violation("CTX-002", msg, "/credentials_presented")
        new_state = ElevationState(
            current_level=state.current_level,
            elevations_used=state.elevations_used,
            last_elevation_at=state.last_elevation_at,
            last_failure_at=request.requested_at,
            relationship_ceiling=state.relationship_ceiling,
        )
        return ElevationOutcome(allowed=False, new_state=new_state, violation=violation)

    # --- CTX-003: NON-ESCALATION INVARIANT ----------------------------------
    if not non_escalation_allows(state.relationship_ceiling, request.target_level):
        msg = (
            f"NON-ESCALATION INVARIANT: target_level={request.target_level!r} "
            f"(ordinal {_LEVEL_ORDINAL[request.target_level]}) exceeds the "
            f"relationship ceiling={state.relationship_ceiling!r} "
            f"(ordinal {_LEVEL_ORDINAL[state.relationship_ceiling]}). "
            "The relationship is the ceiling; elevation operates within it."
        )
        violation = SecurityViolation(
            code="CTX-003",
            severity=ViolationSeverity.ERROR,
            message=msg,
            spec_citation=_SPEC_NON_ESCALATION,
            json_pointer="/target_level",
            reason_code="authentication_failed",
        )
        new_state = ElevationState(
            current_level=state.current_level,
            elevations_used=state.elevations_used,
            last_elevation_at=state.last_elevation_at,
            last_failure_at=request.requested_at,
            relationship_ceiling=state.relationship_ceiling,
        )
        return ElevationOutcome(allowed=False, new_state=new_state, violation=violation)

    # --- CTX-004: max elevations per session --------------------------------
    if (
        constraints is not None
        and constraints.max_elevation_per_session is not None
        and state.elevations_used + 1 > constraints.max_elevation_per_session
    ):
        msg = (
            f"Maximum elevations per session ({constraints.max_elevation_per_session}) "
            f"exceeded; elevations_used={state.elevations_used}. "
            "No further elevations are permitted this session."
        )
        violation = _make_ctx_violation("CTX-004", msg, "/elevations_used")
        new_state = ElevationState(
            current_level=state.current_level,
            elevations_used=state.elevations_used,
            last_elevation_at=state.last_elevation_at,
            last_failure_at=request.requested_at,
            relationship_ceiling=state.relationship_ceiling,
        )
        return ElevationOutcome(allowed=False, new_state=new_state, violation=violation)

    # --- CTX-005: cooldown after failure ------------------------------------
    if (
        constraints is not None
        and constraints.cooldown_after_failure_ms is not None
        and state.last_failure_at is not None
    ):
        cooldown = timedelta(milliseconds=constraints.cooldown_after_failure_ms)
        earliest_allowed = state.last_failure_at + cooldown
        if request.requested_at < earliest_allowed:
            msg = (
                f"Cooldown period has not elapsed. Last failure at "
                f"{state.last_failure_at.isoformat()}; cooldown "
                f"{constraints.cooldown_after_failure_ms} ms; earliest retry at "
                f"{earliest_allowed.isoformat()}; requested at "
                f"{request.requested_at.isoformat()}."
            )
            violation = _make_ctx_violation("CTX-005", msg, "/requested_at")
            new_state = ElevationState(
                current_level=state.current_level,
                elevations_used=state.elevations_used,
                last_elevation_at=state.last_elevation_at,
                last_failure_at=request.requested_at,
                relationship_ceiling=state.relationship_ceiling,
            )
            return ElevationOutcome(allowed=False, new_state=new_state, violation=violation)

    # --- CTX-006: elevation timeout (check if current elevation expired) ----
    # If the current level is above STANDARD and the timeout has elapsed, the
    # session must be expired before a new elevation can succeed.
    if (
        constraints is not None
        and constraints.elevation_timeout_ms is not None
        and state.last_elevation_at is not None
        and state.current_level != SecurityContextLevel.STANDARD
    ):
        timeout = timedelta(milliseconds=constraints.elevation_timeout_ms)
        expiry = state.last_elevation_at + timeout
        if request.requested_at >= expiry:
            msg = (
                f"Current elevation has expired. Elevation at "
                f"{state.last_elevation_at.isoformat()} with timeout "
                f"{constraints.elevation_timeout_ms} ms expired at "
                f"{expiry.isoformat()}. Session must be reset to STANDARD "
                f"before requesting a new elevation."
            )
            violation = _make_ctx_violation("CTX-006", msg, "/requested_at")
            new_state = ElevationState(
                current_level=state.current_level,
                elevations_used=state.elevations_used,
                last_elevation_at=state.last_elevation_at,
                last_failure_at=request.requested_at,
                relationship_ceiling=state.relationship_ceiling,
            )
            return ElevationOutcome(allowed=False, new_state=new_state, violation=violation)

    # --- CTX-300-W: non_escalation_invariant flag absent -------------------
    # This is a WARNING companion; it does NOT deny the request.
    # (Callers may inspect the returned violation field for warnings when
    # allowed=True; the current ElevationOutcome carries at most one field.)
    # Per plan §5.2: "emit a WARNING at runtime on the first elevation request"
    # when the flag is absent. Since ElevationOutcome carries only one
    # violation slot, we log this only when it is the only issue (allowed path).
    # Phase 4 CLI report layer will surface warnings.

    # All checks passed — elevation is allowed.
    new_state = ElevationState(
        current_level=request.target_level,
        elevations_used=state.elevations_used + 1,
        last_elevation_at=request.requested_at,
        last_failure_at=state.last_failure_at,
        relationship_ceiling=state.relationship_ceiling,
    )

    # CTX-300-W: emit warning when non_escalation_invariant flag is absent.
    ctx300_violation: SecurityViolation | None = None
    if constraints is None or not constraints.non_escalation_invariant:
        ctx300_violation = SecurityViolation(
            code="CTX-300-W",
            severity=ViolationSeverity.WARNING,
            message=(
                "security_context_policy.elevation_constraints.non_escalation_invariant "
                "is not set to true. Phase 3 enforces the invariant programmatically; "
                "the missing flag means conformance tooling cannot verify declarative "
                "intent. Runtime companion to Phase 2 M-300."
            ),
            spec_citation=("specs/05-security.md §5 + specs/01-agent-manifest.md §1 M-300"),
            json_pointer="/security_context_policy/elevation_constraints",
            reason_code="authentication_failed",
        )

    return ElevationOutcome(
        allowed=True,
        new_state=new_state,
        violation=ctx300_violation,
    )


def expire_elevation(
    state: ElevationState,
    now: datetime,
    manifest: AgentManifest,
) -> ElevationState:
    """Drop the session's security context level when the elevation has expired.

    Pure function; does NOT mutate state. Phase 6 calls this on each inbound
    message before invoke_authorize().

    When last_elevation_at + elevation_timeout_ms < now, the active level
    drops to STANDARD (or relationship_ceiling if lower). Calling this on
    an already-expired or STANDARD state is idempotent — the same STANDARD
    state is returned.

    Spec: specs/05-security.md §5 Optional Elements
    'constraints.elevation_timeout_ms'

    Args:
        state: The current ElevationState.
        now: The current wall-clock time (caller supplies; keeps function pure).
        manifest: The parsed AgentManifest (needed to read elevation_timeout_ms).

    Returns:
        An ElevationState with current_level possibly downgraded to STANDARD
        (or the relationship ceiling when that ceiling < STANDARD, which per
        the current three-level schema cannot occur).
    """
    policy = manifest.security_context_policy
    if policy is None:
        return state

    constraints = policy.elevation_constraints
    if constraints is None or constraints.elevation_timeout_ms is None:
        return state

    if state.current_level == SecurityContextLevel.STANDARD:
        return state

    if state.last_elevation_at is None:  # pragma: no cover
        # Defensive: current_level > STANDARD but last_elevation_at is None is
        # an invalid state that cannot arise from valid usage of request_elevation.
        # Phase 6 session bootstrap ensures last_elevation_at is always set when
        # elevations_used > 0. Pragma per plan A17 pattern.
        return state

    timeout = timedelta(milliseconds=constraints.elevation_timeout_ms)
    expiry = state.last_elevation_at + timeout
    if now >= expiry:
        # Drop to STANDARD (the lowest level in the current three-level schema).
        # If relationship_ceiling is somehow lower than STANDARD (not possible
        # with the current enum, but defensive), use the lower of the two.
        drop_to = (
            SecurityContextLevel.STANDARD
            if non_escalation_allows(state.relationship_ceiling, SecurityContextLevel.STANDARD)
            else state.relationship_ceiling
        )
        return ElevationState(
            current_level=drop_to,
            elevations_used=state.elevations_used,
            last_elevation_at=state.last_elevation_at,
            last_failure_at=state.last_failure_at,
            relationship_ceiling=state.relationship_ceiling,
        )

    return state


def check_envelope_against_ceiling(
    envelope: UmfEnvelope,
    state: ElevationState,
) -> SecurityViolation | None:
    """Guard handle_message against an envelope that claims a level above state.

    Returns CTX-007 when envelope.metadata.security_context_level exceeds
    state.current_level. Phase 4 wires this after authorize() but before
    deliver_to_handle_message().

    When envelope.metadata.security_context_level is None, this check is
    skipped (no claim; no violation).

    Spec: specs/05-security.md §5 'Authorization itself remains per-message'

    Args:
        envelope: The inbound UmfEnvelope.
        state: The current ElevationState for this session.

    Returns:
        SecurityViolation with code CTX-007 when the envelope's claimed level
        exceeds state.current_level; None otherwise.
    """
    claimed = envelope.metadata.security_context_level
    if claimed is None:
        return None

    if not non_escalation_allows(state.current_level, claimed):
        return SecurityViolation(
            code="CTX-007",
            severity=ViolationSeverity.ERROR,
            message=(
                f"Envelope claims security_context_level={claimed!r} "
                f"(ordinal {_LEVEL_ORDINAL[claimed]}) but the session's "
                f"current_level={state.current_level!r} "
                f"(ordinal {_LEVEL_ORDINAL[state.current_level]}). "
                "The envelope level MUST NOT exceed the session's active level."
            ),
            spec_citation=(
                "specs/05-security.md §5 'Authorization itself remains per-message' "
                "and 'NON-ESCALATION INVARIANT (security context elevation)'"
            ),
            json_pointer="/metadata/security_context_level",
            reason_code="authentication_failed",
        )

    return None


__all__ = [
    # Models
    "ElevationState",
    "ElevationRequest",
    "ElevationOutcome",
    # Ordinal mapping
    "_LEVEL_ORDINAL",
    # Pure predicates
    "non_escalation_allows",
    "relationship_ceiling_for",
    # State-machine transitions
    "request_elevation",
    "expire_elevation",
    "check_envelope_against_ceiling",
]
