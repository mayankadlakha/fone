"""Agent manifest loader and validator."""

# Spec: specs/01-agent-manifest.md

# --- invariants --- (owned by sub-agent 2.2)
from p3394.manifest.invariants import (
    InvariantSeverity,
    InvariantViolation,
    check_invariants,
)

# --- loader --- (owned by sub-agent 2.1)
from p3394.manifest.loader import (
    ManifestFormat,
    ManifestLoadError,
    load_manifest,
    load_manifest_from_string,
)

# --- models --- (owned by sub-agent 2.1)
from p3394.manifest.models import (
    AdapterResponsibility,
    AgentManifest,
    AllowedSpeechActs,
    AnonymousPrincipalSpec,
    ApiKeyEntry,
    BootstrapMechanism,
    CapabilityAccess,
    CapabilityAccessRules,
    CapabilityBinding,
    CapabilityBlock,
    CapabilityDeclaration,
    CapabilityMetadata,
    ChannelAdapterContract,
    ChannelKind,
    ChannelSecurity,
    ChannelSecurityInbound,
    ChannelSecurityOutbound,
    ChannelTuple,
    ConformanceBlock,
    ConformanceThisAgent,
    DelegationPolicy,
    DelegationPropagation,
    ElevationConstraints,
    ExtensionCompatibility,
    ExtensionProfile,
    ExtensionProfileStatus,
    HandleMessage,
    HandleMessageInputForms,
    HookPoint,
    InlineJsonSchema,
    NamedSemanticBlockPolicy,
    OperationalConstraints,
    RelationshipConstraints,
    RelationshipDeclaration,
    SchemaDefinition,
    SchemaRef,
    SecurityContextLevelDeclaration,
    SecurityContextPolicy,
    SecurityInboundMode,
    SecurityOutboundMode,
    SemanticBlockConstraints,
    SemanticBlockSpec,
    ServicePrincipalDeclaration,
    ServicePrincipalSchema,
    SessionArchival,
    SessionCanonicalIdDerivation,
    SessionDeclaration,
    SessionNesting,
    SessionOwnership,
    SessionOwnershipRole,
    SessionTagging,
    StaticInboundKey,
    TrustLevel,
    missing_sections,
    required_sections_for_level,
)

# --- schema_export --- (owned by sub-agent 2.1)
from p3394.manifest.schema_export import (
    SCHEMAS,
    dump_all,
)

__all__ = [
    # --- models ---
    # enums newly declared in Phase 2
    "AdapterResponsibility",
    "BootstrapMechanism",
    "ChannelKind",
    "DelegationPropagation",
    "ExtensionProfileStatus",
    "SecurityInboundMode",
    "SecurityOutboundMode",
    "SessionOwnershipRole",
    "TrustLevel",
    # schema-definition union
    "InlineJsonSchema",
    "SchemaDefinition",
    "SchemaRef",
    # capability-access union helpers
    "AllowedSpeechActs",
    "CapabilityAccess",
    # manifest sub-models
    "AnonymousPrincipalSpec",
    "ApiKeyEntry",
    "StaticInboundKey",
    "CapabilityAccessRules",
    "CapabilityBinding",
    "CapabilityBlock",
    "CapabilityDeclaration",
    "CapabilityMetadata",
    "ChannelAdapterContract",
    "ChannelSecurity",
    "ChannelSecurityInbound",
    "ChannelSecurityOutbound",
    "ChannelTuple",
    "ConformanceBlock",
    "ConformanceThisAgent",
    "DelegationPolicy",
    "ElevationConstraints",
    "ExtensionCompatibility",
    "ExtensionProfile",
    "HandleMessage",
    "HandleMessageInputForms",
    "HookPoint",
    "NamedSemanticBlockPolicy",
    "OperationalConstraints",
    "RelationshipConstraints",
    "RelationshipDeclaration",
    "SecurityContextLevelDeclaration",
    "SecurityContextPolicy",
    "SemanticBlockConstraints",
    "SemanticBlockSpec",
    "ServicePrincipalDeclaration",
    "ServicePrincipalSchema",
    "SessionArchival",
    "SessionCanonicalIdDerivation",
    "SessionDeclaration",
    "SessionNesting",
    "SessionOwnership",
    "SessionTagging",
    # manifest root
    "AgentManifest",
    # shared predicates (used by invariants and conformance)
    "missing_sections",
    "required_sections_for_level",
    # --- loader ---
    "ManifestFormat",
    "ManifestLoadError",
    "load_manifest",
    "load_manifest_from_string",
    # --- invariants ---
    "InvariantSeverity",
    "InvariantViolation",
    "check_invariants",
    # --- schema_export ---
    "SCHEMAS",
    "dump_all",
]
