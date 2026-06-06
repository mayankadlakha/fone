"""UMF agent.error body model and envelope factory.

Spec: specs/03-universal-message-format.md §3 "Standard Error Message Type".

Design decisions (plan/phase-01-umf.md §3):
  A1: Pydantic v2 is the single source of truth.
  A4: No async — UMF models are pure data.
  A5: Imports only from stdlib, pydantic, and p3394.umf siblings.
  A6: Phase 1 validates SHAPE, not runtime STATE.
  A7: extra="forbid", populate_by_name=True, use_enum_values=False.

Promoted invariant (plan §5.4 invariant 2):
  The spec says retry_after_ms SHOULD be populated when reason_code is
  RATE_LIMITED.  Phase 1 promotes this to MUST because retry_after_ms is the
  only actionable field for back-off logic, and omitting it would leave the
  caller unable to do anything useful.  This promotion is documented here so
  Phase 10 docs can reference it.

Detail-leakage warning (spec §3 Rules):
  agent.error bodies MUST NOT leak internal state (stack traces, internal
  principal ids, server secrets).  `detail` is a short human-readable summary;
  deep diagnostics belong in private audit logs.  Phase 1 CANNOT detect stack
  traces in detail values; this is a documentation warning only.  Phase 10
  doc coverage will address it.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from p3394.umf.envelope import UmfEnvelope
from p3394.umf.reason_codes import NAMESPACED_CODE_RE, ReasonCode, ReasonCodeValue

__all__ = [
    "AgentErrorBody",
    "build_agent_error",
]

_DETAIL_MAX_LEN: int = 1024

_MODEL_CONFIG = ConfigDict(
    extra="forbid",
    populate_by_name=True,
    use_enum_values=False,
)


class AgentErrorBody(BaseModel):
    """Body payload for a UMF agent.error message.

    Spec: §3 "Standard Error Message Type".

    Invariants enforced here (plan §5.4):
      1. reason_code is either a ReasonCode enum value or a namespaced string
         matching ``^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]+)+$``.  Bare un-namespaced
         strings are rejected.
      2. retry_after_ms is REQUIRED when reason_code is RATE_LIMITED (Phase 1
         promotes spec SHOULD → MUST; see module docstring).
      3. detail MUST NOT be empty; length <= 1024 chars.
      4. retry_after_ms, when present, MUST be >= 0.

    Not enforced in Phase 1 (defer):
      - "detail MUST NOT leak internal state" — Phase 1 cannot detect stack
        traces; addressed in Phase 10 documentation.
    """

    model_config = _MODEL_CONFIG

    reason_code: ReasonCodeValue
    """Reason code from the vocabulary or a namespaced extension code."""

    detail: str
    """Short human-readable summary (max 1024 chars; MUST NOT be empty)."""

    original_message_id: str | None = None
    """ID of the offending message, when recoverable."""

    retry_after_ms: int | None = None
    """Milliseconds to wait before retrying.

    MUST be >= 0.  REQUIRED when reason_code is RATE_LIMITED (Phase 1 promotion
    from spec SHOULD to MUST — see module docstring).
    """

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------

    @field_validator("reason_code", mode="before")
    @classmethod
    def validate_reason_code(cls, v: object) -> object:
        """Accept ReasonCode members or namespaced extension strings.

        Invariant 1 (plan §5.4): bare unknown strings (no dot) are rejected.
        """
        if isinstance(v, ReasonCode):
            return v
        if isinstance(v, str):
            # Try to coerce to enum first (allows passing wire string values).
            try:
                return ReasonCode(v)
            except ValueError:
                pass
            # Not a known enum value — must match the namespaced form.
            if not NAMESPACED_CODE_RE.match(v):
                raise ValueError(
                    f"reason_code {v!r} is not a recognised ReasonCode value and "
                    "does not match the namespaced extension form "
                    r"'^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]+)+$'. "
                    "Use a ReasonCode enum member or a dotted namespace string "
                    "such as 'acme.my_custom_error'."
                )
            return v
        # Non-string, non-enum values fall through to Pydantic's type check.
        return v

    @field_validator("detail")
    @classmethod
    def validate_detail(cls, v: str) -> str:
        """Enforce non-empty and length cap (plan §5.4 invariants 3)."""
        if not v:
            raise ValueError("detail MUST NOT be empty")
        if len(v) > _DETAIL_MAX_LEN:
            raise ValueError(
                f"detail length {len(v)} exceeds the maximum of {_DETAIL_MAX_LEN} chars"
            )
        return v

    @field_validator("retry_after_ms")
    @classmethod
    def validate_retry_after_ms(cls, v: int | None) -> int | None:
        """Enforce retry_after_ms >= 0 when present (plan §5.4 invariant 4)."""
        if v is not None and v < 0:
            raise ValueError(f"retry_after_ms must be >= 0; got {v}")
        return v

    @model_validator(mode="after")
    def require_retry_after_when_rate_limited(self) -> AgentErrorBody:
        """Enforce retry_after_ms is present for RATE_LIMITED (plan §5.4 invariant 2).

        Phase 1 promotes spec SHOULD → MUST.  See module docstring for rationale.
        """
        rc = self.reason_code
        # Compare against both the enum and its wire string value.
        is_rate_limited = rc is ReasonCode.RATE_LIMITED or rc == ReasonCode.RATE_LIMITED.value
        if is_rate_limited and self.retry_after_ms is None:
            raise ValueError(
                "retry_after_ms is required when reason_code is 'rate_limited'. "
                "(Phase 1 promotes spec SHOULD to MUST — see errors.py module docstring.)"
            )
        return self


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def build_agent_error(
    *,
    message_id: str,
    sender: str,
    recipient: str,
    body: AgentErrorBody,
    correlation_id: str | None = None,
    canonical_session_id: str | None = None,
    timestamp: datetime | None = None,
) -> UmfEnvelope:
    """Construct a UmfEnvelope wrapping an AgentErrorBody.

    Spec: §3 "Standard Error Message Type" — agent.error envelopes always carry
    message_type="agent.error" and content_type="application/json".

    Invariant 4 (plan §5.4): callers CANNOT override message_type or
    content_type; they are set unconditionally by this factory.

    Args:
        message_id: Globally unique identifier for this error message.
        sender: Identifier of the agent emitting the error.
        recipient: Identifier of the original sender (error response target).
        body: Validated AgentErrorBody instance.
        correlation_id: ID from the triggering message for correlation.
        canonical_session_id: Session ID of the triggering exchange, if any.
        timestamp: When the error was generated; optional but SHOULD be present.

    Returns:
        A fully constructed UmfEnvelope with message_type="agent.error".
    """
    return UmfEnvelope(
        message_id=message_id,
        sender=sender,
        recipient=recipient,
        message_type="agent.error",
        content_type="application/json",
        body=body,
        correlation_id=correlation_id,
        canonical_session_id=canonical_session_id,
        timestamp=timestamp,
    )
