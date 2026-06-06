"""Phase 5 OpenAPI-area code constants + ``CODE_TO_REASON`` extension.

Orchestrator post-merge consolidation per plan/phase-05-openapi.md §6.

Single source of truth for openapi-area invariant codes (``OAS-``,
``HTTP-``, ``OUT-``, ``EXT-``, ``DOC-``) and their mapping to
``ReasonCode`` values for the ``agent.error`` envelope. Mirrors the
Phase 4 ``p3394.adapters.errors`` module.

Sub-agents 5.1–5.5 constructed ``SecurityViolation`` directly with bare
string codes; this module is the post-merge consolidation. The helper
``openapi_violation`` validates the code against ``CODE_TO_REASON`` so
typos surface at construction time. Existing call sites continue to
work — the bare string literals match the constants here.

Spec: specs/02-channel-and-channel-adapter.md *Standard Error Response*.
Plan: plan/phase-05-openapi.md §3 A13 (area-prefixed taxonomy), §6.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from p3394.security import SecurityViolation, ViolationSeverity
from p3394.umf import ReasonCode

__all__ = [
    "API_KEY_INVALID",
    "AUTH_RATE_LIMITED",
    "CHAIN_ENVELOPE_MISMATCH",
    "CHAIN_TOO_DEEP",
    "CHAIN_UNKNOWN_ISS",
    "CODE_TO_REASON_OPENAPI",
    "DOC_001",
    "DOC_002",
    "DOC_003",
    "DOC_100_W",
    "EXT_001",
    "EXT_002",
    "EXT_003",
    "EXT_004",
    "EXT_005",
    "EXT_006",
    "EXT_007",
    "FEDERATED_NO_PEERS",
    "FEDERATED_UNKNOWN_ISS",
    "FEDERATED_WRONG_AUDIENCE",
    "HTTP_001",
    "HTTP_002",
    "HTTP_003",
    "HTTP_004",
    "HTTP_005",
    "HTTP_006",
    "HTTP_007",
    "INBOUND_ALG_NONE_FORBIDDEN",
    "INBOUND_JWT_STATIC_AND_JWKS_BOTH_SET",
    "JWKS_EMPTY",
    "JWKS_FETCH_FAIL",
    "JWKS_KID_MISS",
    "JWKS_PIN_MISMATCH",
    "JTI_REPLAY",
    "JWT_ALG_NONE_FORBIDDEN",
    "JWT_ALG_NOT_ALLOWED",
    "JWT_EXPIRED",
    "JWT_ISS_MISMATCH",
    "JWT_MISSING_CLAIM",
    "JWT_NOT_YET_VALID",
    "JWT_AUD_MISMATCH",
    "INVALID_FORWARD_ASSERTION",
    "KEYS_MISSING",
    "MTLS_CERT_MISSING",
    "MTLS_DN_NOT_MAPPED",
    "MTLS_HEADER_FALLBACK_NEEDS_CIDR",
    "MTLS_HEADER_FROM_UNTRUSTED_PROXY",
    "OAS_001",
    "OAS_002",
    "OAS_003",
    "OAS_100_W",
    "OUT_001",
    "OUT_002",
    "OUT_003",
    "OUT_004",
    "OUT_005",
    "PIN_MISMATCH",
    "openapi_violation",
]


# ---------------------------------------------------------------------------
# Code constants
# ---------------------------------------------------------------------------

# OAS — OpenAPI adapter construction + lifecycle (5.1).
OAS_001 = "OAS-001"  # manifest declares no openapi channel tuple
OAS_002 = "OAS-002"  # security.inbound.mode not in {oauth2, bearer_token, mtls, api_key}
OAS_003 = "OAS-003"  # adapter listen/extract pre/post-condition (defensive)
OAS_100_W = "OAS-100-W"  # mTLS via header fallback / http:// in production

# HTTP — HTTP-shaped endpoint + body invariants (5.1 + 5.2).
HTTP_001 = "HTTP-001"  # scope does not end with "/"
HTTP_002 = "HTTP-002"  # id starts with "/"
HTTP_003 = "HTTP-003"  # endpoint (scope+id) collision across openapi tuples
HTTP_004 = "HTTP-004"  # POST body empty / unparseable JSON (pre-Pydantic 4xx)
HTTP_005 = "HTTP-005"  # POST wrong Content-Type (pre-Pydantic 415)
HTTP_006 = "HTTP-006"  # POST body exceeds size cap (pre-Pydantic 413)
HTTP_007 = "HTTP-007"  # POST /z body fails multipart/zip parse (post-Pydantic agent.error)

# OUT — outbound HTTP client (5.3).
OUT_001 = "OUT-001"  # NullAuthenticator on a target requiring auth
OUT_002 = "OUT-002"  # target unreachable (DNS / refused / timeout)
OUT_003 = "OUT-003"  # delegation_chain length >= max_delegation_depth
OUT_004 = "OUT-004"  # target returned a 4xx (mapped per status at runtime)
OUT_005 = "OUT-005"  # target 200 with body that fails UmfEnvelope parse

# EXT — token extractor stack (5.4).
EXT_001 = "EXT-001"  # JWT signature verification failed
EXT_002 = "EXT-002"  # JWT alg=none rejected (A5 runtime defence)
EXT_003 = "EXT-003"  # JWT exp expired
EXT_004 = "EXT-004"  # JWT aud mismatch
EXT_005 = "EXT-005"  # mTLS cert absent (no scope, no fallback header)
EXT_006 = "EXT-006"  # API-key header absent or empty
EXT_007 = "EXT-007"  # token / channel-binding violation (TOK-004 mirror)

# DOC — OpenAPI document emitter + discovery (5.5).
DOC_001 = "DOC-001"  # capability missing input_schema or output_schema
DOC_002 = "DOC-002"  # emit_openapi_document output path unwritable
DOC_003 = "DOC-003"  # emitted paths inventory invariant (asserted in tests)
DOC_100_W = "DOC-100-W"  # discovery endpoint unauthenticated by design (informational)

# JWKS — JWKS key resolver for inbound JWT verification (Phase M §4).
JWKS_EMPTY = "JWKS-EMPTY"  # 200 response with empty keys list
JWKS_FETCH_FAIL = "JWKS-FETCH-FAIL"  # network error or non-200 during synchronous refresh
JWKS_KID_MISS = "JWKS-KID-MISS"  # kid not found after forced re-fetch
JWKS_PIN_MISMATCH = "JWKS-PIN-MISMATCH"  # document hash != configured pin

# JWT — inbound JWT verification hardening (Phase M §7, Step 7).
JWT_ALG_NONE_FORBIDDEN = "JWT-ALG-NONE-FORBIDDEN"  # alg=none unconditionally rejected
JWT_ALG_NOT_ALLOWED = "JWT-ALG-NOT-ALLOWED"  # alg not in configured allowlist
JWT_EXPIRED = "JWT-EXPIRED"  # exp claim in the past (distinct from EXT-003 for naming clarity)
JWT_NOT_YET_VALID = "JWT-NOT-YET-VALID"  # nbf claim in the future
JWT_AUD_MISMATCH = "JWT-AUD-MISMATCH"  # aud claim does not match configured audience
JWT_ISS_MISMATCH = "JWT-ISS-MISMATCH"  # iss claim does not match configured issuer
JWT_MISSING_CLAIM = "JWT-MISSING-CLAIM"  # a required claim is absent from the decoded token

# API-KEY — inbound API-key verification (Phase M §7, Step 7 Deliverable C).
API_KEY_INVALID = "API-KEY-INVALID"  # wrong key, wrong header, or no match in registry

# INBOUND — server-level inbound config invariants (Phase M §7, Step 7).
INBOUND_ALG_NONE_FORBIDDEN = "INBOUND-ALG-NONE-FORBIDDEN"  # 'none' in allowed_algorithms
INBOUND_JWT_STATIC_AND_JWKS_BOTH_SET = "INBOUND-JWT-STATIC-AND-JWKS-BOTH-SET"  # both set; JWKS wins

# MTLS — mTLS inbound credential verification (Phase M §8, Step 8).
MTLS_CERT_MISSING = "MTLS-CERT-MISSING"  # no client cert in TLS scope and fallback is disabled
MTLS_DN_NOT_MAPPED = "MTLS-DN-NOT-MAPPED"  # subject DN not found in the principal registry
MTLS_HEADER_FALLBACK_NEEDS_CIDR = "MTLS-HEADER-FALLBACK-NEEDS-CIDR"  # fallback=true but no CIDR
MTLS_HEADER_FROM_UNTRUSTED_PROXY = "MTLS-HEADER-FROM-UNTRUSTED-PROXY"  # source IP not in CIDR

# AUTH-RATE-LIMITED — per-source-IP auth-failure token bucket (Phase M §6, Step 10).
AUTH_RATE_LIMITED = "AUTH-RATE-LIMITED"  # source IP exhausted its auth-failure token bucket

# Phase 13 — federated identity + act chain verification (items C.3, D.1, D.2).
# Six codes emitted in Wave C (C.3); three reserved for Wave D.

# Wave C — Chain verification codes (C.3 / item 9).
JTI_REPLAY = "JTI-REPLAY"  # token jti already seen in the replay cache
FEDERATED_UNKNOWN_ISS = "FEDERATED-UNKNOWN-ISS"  # issuer not in principal registry
FEDERATED_WRONG_AUDIENCE = "FEDERATED-WRONG-AUDIENCE"  # aud not in accepted_audiences
PIN_MISMATCH = "PIN-MISMATCH"  # JWKS document hash differs from the pinned value
CHAIN_TOO_DEEP = "CHAIN-TOO-DEEP"  # act chain depth exceeds 5 (depth-6 rejected)
CHAIN_ENVELOPE_MISMATCH = "CHAIN-ENVELOPE-MISMATCH"  # act.iss/sub differ from inner JWS claims
CHAIN_UNKNOWN_ISS = "CHAIN-UNKNOWN-ISS"  # a hop's iss is not in the principal registry

# Wave D — reserved (D.2); added here to avoid R6 merge collisions.
KEYS_MISSING = "KEYS-MISSING"  # private_key_jwt channel without an active signing key
FEDERATED_NO_PEERS = "FEDERATED-NO-PEERS"  # inbound.federated=true with no federated_trust entries

# Phase 13 item 10 — outbound act chain forwarding.
INVALID_FORWARD_ASSERTION = "INVALID-FORWARD-ASSERTION"  # forward_assertion is not a valid JWS


# ---------------------------------------------------------------------------
# CODE_TO_REASON_OPENAPI — extension of Phase 4's CODE_TO_REASON
# ---------------------------------------------------------------------------


_CODE_TO_REASON_MUTABLE: dict[str, ReasonCode] = {
    # OAS-
    OAS_001: ReasonCode.UNKNOWN_CAPABILITY,
    OAS_002: ReasonCode.MALFORMED_INPUT,
    OAS_003: ReasonCode.INTERNAL_ERROR,
    OAS_100_W: ReasonCode.INTERNAL_ERROR,
    # HTTP-
    HTTP_001: ReasonCode.MALFORMED_INPUT,
    HTTP_002: ReasonCode.MALFORMED_INPUT,
    HTTP_003: ReasonCode.MALFORMED_INPUT,
    HTTP_004: ReasonCode.MALFORMED_INPUT,
    HTTP_005: ReasonCode.MALFORMED_INPUT,
    HTTP_006: ReasonCode.MALFORMED_INPUT,
    HTTP_007: ReasonCode.MALFORMED_INPUT,
    # OUT-
    OUT_001: ReasonCode.AUTHENTICATION_FAILED,
    OUT_002: ReasonCode.INTERNAL_ERROR,
    OUT_003: ReasonCode.MALFORMED_INPUT,
    # OUT-004 reason_code is computed per HTTP-status at runtime by
    # outbound._http_status_to_reason_code; the default below is the
    # most-common case (401/403 → AUTHENTICATION_FAILED).
    OUT_004: ReasonCode.AUTHENTICATION_FAILED,
    OUT_005: ReasonCode.INTERNAL_ERROR,
    # EXT-
    EXT_001: ReasonCode.AUTHENTICATION_FAILED,
    EXT_002: ReasonCode.AUTHENTICATION_FAILED,
    EXT_003: ReasonCode.AUTHENTICATION_FAILED,
    EXT_004: ReasonCode.AUTHENTICATION_FAILED,
    EXT_005: ReasonCode.AUTHENTICATION_FAILED,
    EXT_006: ReasonCode.AUTHENTICATION_FAILED,
    EXT_007: ReasonCode.AUTHENTICATION_FAILED,
    # DOC-
    DOC_001: ReasonCode.MALFORMED_INPUT,
    DOC_002: ReasonCode.INTERNAL_ERROR,
    DOC_003: ReasonCode.MALFORMED_INPUT,
    DOC_100_W: ReasonCode.INTERNAL_ERROR,
    # JWKS-
    JWKS_EMPTY: ReasonCode.AUTHENTICATION_FAILED,
    JWKS_FETCH_FAIL: ReasonCode.AUTHENTICATION_FAILED,
    JWKS_KID_MISS: ReasonCode.AUTHENTICATION_FAILED,
    JWKS_PIN_MISMATCH: ReasonCode.AUTHENTICATION_FAILED,
    # JWT-
    JWT_ALG_NONE_FORBIDDEN: ReasonCode.AUTHENTICATION_FAILED,
    JWT_ALG_NOT_ALLOWED: ReasonCode.AUTHENTICATION_FAILED,
    JWT_EXPIRED: ReasonCode.AUTHENTICATION_FAILED,
    JWT_NOT_YET_VALID: ReasonCode.AUTHENTICATION_FAILED,
    JWT_AUD_MISMATCH: ReasonCode.AUTHENTICATION_FAILED,
    JWT_ISS_MISMATCH: ReasonCode.AUTHENTICATION_FAILED,
    JWT_MISSING_CLAIM: ReasonCode.AUTHENTICATION_FAILED,
    # API-KEY-
    API_KEY_INVALID: ReasonCode.AUTHENTICATION_FAILED,
    # INBOUND-
    INBOUND_ALG_NONE_FORBIDDEN: ReasonCode.MALFORMED_INPUT,
    INBOUND_JWT_STATIC_AND_JWKS_BOTH_SET: ReasonCode.INTERNAL_ERROR,
    # MTLS-
    MTLS_CERT_MISSING: ReasonCode.AUTHENTICATION_FAILED,
    MTLS_DN_NOT_MAPPED: ReasonCode.AUTHENTICATION_FAILED,
    MTLS_HEADER_FALLBACK_NEEDS_CIDR: ReasonCode.MALFORMED_INPUT,
    MTLS_HEADER_FROM_UNTRUSTED_PROXY: ReasonCode.AUTHENTICATION_FAILED,
    # AUTH-RATE-LIMITED-
    AUTH_RATE_LIMITED: ReasonCode.RATE_LIMITED,
    # Phase 13 — Wave C chain-verification codes (C.3 / item 9).
    JTI_REPLAY: ReasonCode.AUTHENTICATION_FAILED,
    FEDERATED_UNKNOWN_ISS: ReasonCode.AUTHENTICATION_FAILED,
    FEDERATED_WRONG_AUDIENCE: ReasonCode.AUTHENTICATION_FAILED,
    PIN_MISMATCH: ReasonCode.AUTHENTICATION_FAILED,
    CHAIN_TOO_DEEP: ReasonCode.AUTHENTICATION_FAILED,
    CHAIN_ENVELOPE_MISMATCH: ReasonCode.AUTHENTICATION_FAILED,
    CHAIN_UNKNOWN_ISS: ReasonCode.AUTHENTICATION_FAILED,
    # Phase 13 — Wave D reserved codes (D.2); added upfront to avoid R6 merge collisions.
    KEYS_MISSING: ReasonCode.INTERNAL_ERROR,
    FEDERATED_NO_PEERS: ReasonCode.MALFORMED_INPUT,
    # Phase 13 item 10 — outbound act chain forwarding.
    INVALID_FORWARD_ASSERTION: ReasonCode.MALFORMED_INPUT,
}

CODE_TO_REASON_OPENAPI: Mapping[str, ReasonCode] = MappingProxyType(_CODE_TO_REASON_MUTABLE)


# ---------------------------------------------------------------------------
# openapi_violation helper
# ---------------------------------------------------------------------------


def openapi_violation(
    code: str,
    *,
    message: str,
    json_pointer: str,
    severity: ViolationSeverity = ViolationSeverity.ERROR,
    spec_citation: str = "specs/02-channel-and-channel-adapter.md",
) -> SecurityViolation:
    """Construct a ``SecurityViolation`` for an openapi-area code.

    ``code`` MUST be a registered openapi-area code (in
    ``CODE_TO_REASON_OPENAPI``); a typo or unregistered code raises
    ``KeyError`` so it surfaces immediately rather than at runtime in
    a CI failure log. Mirrors the Phase 4 ``adapter_violation`` helper.

    Args:
        code: Openapi-area code constant (one of the strings above).
        message: Short human-readable summary.
        json_pointer: Path within the offending envelope.
        severity: ``ERROR`` (denies) or ``WARNING`` (reports only;
            default ERROR).
        spec_citation: Override for the default §2 citation.

    Returns:
        A ``SecurityViolation`` with ``reason_code`` resolved via
        ``CODE_TO_REASON_OPENAPI[code]``.

    Raises:
        KeyError: ``code`` is not a registered openapi-area constant.
    """
    reason_code = CODE_TO_REASON_OPENAPI[code]
    return SecurityViolation(
        code=code,
        severity=severity,
        message=message,
        spec_citation=spec_citation,
        json_pointer=json_pointer,
        reason_code=reason_code,
    )
