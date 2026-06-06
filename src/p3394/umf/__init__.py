"""UMF envelope, bodies, and semantic blocks."""

# Spec: specs/03-universal-message-format.md

# --- envelope --- (owned by sub-agent 5.1)
from p3394.umf.envelope import (
    Attachment,
    EnvelopeMetadata,
    UmfEnvelope,
)

# --- errors --- (owned by sub-agent 5.4)
from p3394.umf.errors import (
    AgentErrorBody,
    build_agent_error,
)
from p3394.umf.metadata import (
    DelegationContext,
    DelegationHop,
    LifecycleState,
    Relationship,
    SecurityContextLevel,
    SemanticBlockContractMetadata,
    SemanticBlockPolicyMode,
    ServicePrincipal,
    SessionContextRef,
    SessionMode,
    SpeechAct,
)
from p3394.umf.reason_codes import (
    NAMESPACED_CODE_RE,
    ReasonCode,
    ReasonCodeValue,
)

# --- schema_export --- (owned by sub-agent 5.5)
from p3394.umf.schema_export import (
    SCHEMAS,
    dump_all,
)

# --- semantic_blocks --- (owned by sub-agent 5.3)
from p3394.umf.semantic_blocks import (
    SemanticBlock,
    SemanticBlockKind,
    count_max_embedding_depth,
)

# --- session_bodies --- (owned by sub-agent 5.2; Phase 6 adds A22/A23 responses;
#                         Phase 7 adds A21/A22 elevation bodies)
from p3394.umf.session_bodies import (
    AccessMode,
    BudgetInheritanceMode,
    CascadeOnParentClosed,
    CascadeRules,
    ChildSessionEntry,
    DeltaOp,
    DeltaOperation,
    ExpiryTrigger,
    MemoryPointerEntry,
    ParticipantEntry,
    PassedByReferenceEntry,
    PassedByValueEntry,
    PassedVariables,
    PolicyPreferences,
    SessionBody,
    SessionBudgetsUpdateBody,
    SessionChildrenUpdateBody,
    SessionContextDelta,
    SessionContextFetchBody,
    SessionContextFetchResponseBody,
    SessionContextVariablesUpdateBody,
    SessionCreateBody,
    SessionCreateResponseBody,
    SessionElevationGrantBody,
    SessionElevationRequestBody,
    SessionLifecycleTransitionBody,
    SessionMemoryPointersUpdateBody,
    SessionParticipantsUpdateBody,
    SpawnReason,
    SubBudget,
)

__all__ = [
    # --- envelope ---
    # enums
    "SpeechAct",
    "Relationship",
    "SecurityContextLevel",
    "LifecycleState",
    "SemanticBlockPolicyMode",
    "SessionMode",
    # metadata sub-models
    "ServicePrincipal",
    "DelegationHop",
    "DelegationContext",
    "SemanticBlockContractMetadata",
    "SessionContextRef",
    # envelope models
    "Attachment",
    "EnvelopeMetadata",
    "UmfEnvelope",
    # --- session_bodies ---
    # enums
    "AccessMode",
    "BudgetInheritanceMode",
    "CascadeOnParentClosed",
    "DeltaOp",
    "ExpiryTrigger",
    "SpawnReason",
    # sub-models
    "CascadeRules",
    "ChildSessionEntry",
    "DeltaOperation",
    "MemoryPointerEntry",
    "ParticipantEntry",
    "PassedByReferenceEntry",
    "PassedByValueEntry",
    "PassedVariables",
    "PolicyPreferences",
    "SessionContextDelta",
    "SubBudget",
    # body models (original eight)
    "SessionBudgetsUpdateBody",
    "SessionChildrenUpdateBody",
    "SessionContextFetchBody",
    "SessionContextVariablesUpdateBody",
    "SessionCreateBody",
    "SessionLifecycleTransitionBody",
    "SessionMemoryPointersUpdateBody",
    "SessionParticipantsUpdateBody",
    # response body models (Phase 6 — plan A22 / A23)
    "SessionCreateResponseBody",
    "SessionContextFetchResponseBody",
    # elevation body models (Phase 7 — plan A21 / A22)
    "SessionElevationRequestBody",
    "SessionElevationGrantBody",
    # discriminated union
    "SessionBody",
    # --- semantic_blocks ---
    "SemanticBlockKind",
    "SemanticBlock",
    "count_max_embedding_depth",
    # --- errors ---
    "AgentErrorBody",
    "build_agent_error",
    "NAMESPACED_CODE_RE",
    "ReasonCode",
    "ReasonCodeValue",
    # --- schema_export ---
    "SCHEMAS",
    "dump_all",
]
