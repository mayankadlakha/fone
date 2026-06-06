"""Phase 3 security violation record and agent.error envelope factory.

Skeletal pre-land per plan/phase-03-security.md section 6 / section 7:
the orchestrator pre-lands ``ViolationSeverity`` + ``SecurityViolation``
so sub-agent 3.5 and sub-agent 3.1 can both import the same stable shape.
Sub-agent 3.1 extends this module with ``violation_to_agent_error``.

Spec: specs/05-security.md (Rules and Invariants).
Plan: plan/phase-03-security.md §5.1, §3 A12.

Design decisions:
  A12: ``violation_to_agent_error`` is the ONLY way Phase 3 builds an
       ``agent.error`` envelope. It composes ``p3394.umf.build_agent_error``;
       it does not bypass or reimplemented that factory.
  A13: AUTHZ-/CTX-/DLG-/SB-/TOK- area-prefixed codes. Reason codes map to
       the existing p3394.umf.ReasonCode vocabulary.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from p3394.umf import AgentErrorBody, ReasonCode, ReasonCodeValue, UmfEnvelope, build_agent_error


class ViolationSeverity(StrEnum):
    """Severity of a Phase 3 security decision outcome.

    ``ERROR`` denies and maps to an ``agent.error`` envelope; ``WARNING``
    is reported but does not deny (reserved for ``-W`` suffixed codes).
    """

    ERROR = "error"
    WARNING = "warning"


class SecurityViolation(BaseModel):
    """Structured record of a single Phase 3 security decision failure.

    Mirrors the shape of ``p3394.manifest.InvariantViolation`` but is emitted
    by runtime primitives. Maps 1:1 to ``p3394.umf.AgentErrorBody`` via the
    ``violation_to_agent_error`` helper landed by sub-agent 3.1.

    Fields:
      code: area-prefixed invariant code (``AUTHZ-``, ``CTX-``, ``DLG-``,
        ``SB-``, ``TOK-``); warning codes append ``-W``.
      severity: ``ERROR`` (denies) or ``WARNING`` (reports only).
      message: short human-readable summary.
      spec_citation: e.g. ``"specs/05-security.md Rules and Invariants"``.
      json_pointer: location within the offending envelope.
      reason_code: ``ReasonCode`` enum member or namespaced extension string.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    code: str
    severity: ViolationSeverity
    message: str
    spec_citation: str
    json_pointer: str
    reason_code: ReasonCodeValue


# ---------------------------------------------------------------------------
# violation_to_agent_error  (sub-agent 3.1 deliverable, A12)
# ---------------------------------------------------------------------------


def violation_to_agent_error(
    violation: SecurityViolation,
    *,
    message_id: str,
    sender: str,
    recipient: str,
    correlation_id: str | None = None,
    canonical_session_id: str | None = None,
    retry_after_ms: int | None = None,
) -> UmfEnvelope:
    """Map a SecurityViolation to an ``agent.error`` UmfEnvelope.

    This is the ONLY sanctioned way Phase 3 constructs an ``agent.error``
    envelope (plan §3 A12). It composes ``p3394.umf.build_agent_error``
    and does NOT bypass the Phase 1 factory.

    Mapping:
      ``violation.message`` → ``body.detail``
      ``violation.reason_code`` → ``body.reason_code``

    When ``violation.reason_code`` is ``RATE_LIMITED``, ``retry_after_ms``
    MUST be supplied by the caller; this function raises ``ValueError`` if it
    is omitted — the Phase 1 ``AgentErrorBody`` model also enforces this, but
    the early check here produces a clearer error message at the Phase 3
    boundary.

    Phase 3 does NOT populate ``retry_after_ms`` automatically for RATE_LIMITED
    violations because the retry window is deployment-specific and not known to
    the authz engine.

    Args:
        violation: The SecurityViolation to convert.
        message_id: Unique ID for the outbound agent.error message.
        sender: Agent emitting the error (typically the recipient of the
            offending message).
        recipient: Target of the error response (the original sender).
        correlation_id: ID from the triggering message, for correlation.
        canonical_session_id: Session ID of the triggering exchange, if any.
        retry_after_ms: Milliseconds to wait before retrying. REQUIRED when
            ``violation.reason_code == RATE_LIMITED``; raises ``ValueError``
            otherwise.

    Returns:
        A UmfEnvelope with ``message_type="agent.error"`` and a body whose
        ``reason_code`` and ``detail`` fields carry the violation's codes.

    Raises:
        ValueError: When ``violation.reason_code`` is ``RATE_LIMITED`` and
            ``retry_after_ms`` is None.

    Spec: plan/phase-03-security.md §5.1 violation_to_agent_error; §3 A12.
    """
    # Early check for RATE_LIMITED — clearer error than the Pydantic one.
    rc = violation.reason_code
    is_rate_limited = rc is ReasonCode.RATE_LIMITED or rc == ReasonCode.RATE_LIMITED.value
    if is_rate_limited and retry_after_ms is None:
        raise ValueError(
            "retry_after_ms MUST be supplied when violation.reason_code is"
            " 'rate_limited'. Phase 3 does not know the deployment-specific"
            " retry window; the caller MUST provide it. (Plan §5.1; A12.)"
        )

    # AgentErrorBody.detail has a 1024-char cap. Pydantic validation errors
    # may produce longer messages (e.g. ADP-005 MALFORMED_INPUT carries the
    # full multi-field validation report). Truncate to preserve the contract.
    detail = violation.message
    if len(detail) > 1024:
        detail = detail[:1021] + "..."
    body = AgentErrorBody(
        reason_code=rc,
        detail=detail,
        retry_after_ms=retry_after_ms,
    )
    return build_agent_error(
        message_id=message_id,
        sender=sender,
        recipient=recipient,
        body=body,
        correlation_id=correlation_id,
        canonical_session_id=canonical_session_id,
    )


__all__ = [
    "SecurityViolation",
    "ViolationSeverity",
    "violation_to_agent_error",
]
