"""P3394 security primitives.

Phase 3 deliverable: pure runtime primitives consumed by Phase 4 channel
adapters and beyond. Imports flow ``security/`` → ``manifest/`` →
``umf/``; never the reverse (plan/phase-03-security.md A16).

Per plan/phase-03-security.md A14, this module is the single
consolidation site for the public API: parallel sub-agents 3.1–3.5
publish their public surface in their own modules, and the orchestrator
re-exports here once after all sub-agents land.

Spec: specs/05-security.md.
"""

from p3394.security.authz import (
    GrantDecision,
    authorize,
    extract_speech_act,
    match_binding,
)
from p3394.security.context import (
    ElevationOutcome,
    ElevationRequest,
    ElevationState,
    check_envelope_against_ceiling,
    expire_elevation,
    non_escalation_allows,
    relationship_ceiling_for,
    request_elevation,
)
from p3394.security.delegation import (
    ProxyChainValidation,
    append_delegation_hop,
    relationship_ordinal,
    validate_delegation_chain,
)
from p3394.security.errors import (
    SecurityViolation,
    ViolationSeverity,
    violation_to_agent_error,
)
from p3394.security.principal import (
    PrincipalBoundResourceSet,
    ResourceBinding,
    ResourceBindingResolver,
    assumed_caller_relationship_for_dumb_agent,
    same_party,
)
from p3394.security.semantic_block import (
    EffectiveSemanticBlockContract,
    SemanticBlockValidationResult,
    compute_effective_contract,
    observe_payload,
    validate_semantic_blocks,
)
from p3394.security.tokens import (
    ApiKey,
    ClientCredentialsRejected,
    ExtractPrincipalResult,
    ImplicitOsUser,
    MtlsSubject,
    OAuth2Token,
    PrincipalExtractor,
    PrincipalToken,
    check_token_channel_binding,
    detect_client_credentials,
    validate_token_claims,
)

__all__ = [
    # authz
    "GrantDecision",
    "authorize",
    "extract_speech_act",
    "match_binding",
    # context
    "ElevationOutcome",
    "ElevationRequest",
    "ElevationState",
    "check_envelope_against_ceiling",
    "expire_elevation",
    "non_escalation_allows",
    "relationship_ceiling_for",
    "request_elevation",
    # delegation
    "ProxyChainValidation",
    "append_delegation_hop",
    "relationship_ordinal",
    "validate_delegation_chain",
    # errors
    "SecurityViolation",
    "ViolationSeverity",
    "violation_to_agent_error",
    # principal
    "PrincipalBoundResourceSet",
    "ResourceBinding",
    "ResourceBindingResolver",
    "assumed_caller_relationship_for_dumb_agent",
    "same_party",
    # semantic_block
    "EffectiveSemanticBlockContract",
    "SemanticBlockValidationResult",
    "compute_effective_contract",
    "observe_payload",
    "validate_semantic_blocks",
    # tokens
    "ApiKey",
    "ClientCredentialsRejected",
    "ExtractPrincipalResult",
    "ImplicitOsUser",
    "MtlsSubject",
    "OAuth2Token",
    "PrincipalExtractor",
    "PrincipalToken",
    "check_token_channel_binding",
    "detect_client_credentials",
    "validate_token_claims",
]
