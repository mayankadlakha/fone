"""OpenAPI channel adapter sub-package (Phase 5).

Public re-exports consolidated by the orchestrator post-merge per
plan/phase-05-openapi.md A14 / §6. Parallel sub-agents (5.2 / 5.3 /
5.4 / 5.5) published their public surface in their own modules; this
file is the single consolidation site.

Spec: specs/02-channel-and-channel-adapter.md.
Plan: plan/phase-05-openapi.md §4 (module layout), §8 (public import
       surface).
"""

from p3394.adapters.openapi.app import (
    OpenApiUvicornRunner,
    build_openapi_app,
)
from p3394.adapters.openapi.base import (
    OpenApiChannelAdapter,
)
from p3394.adapters.openapi.document import (
    OpenApiDocument,
    emit_openapi_document,
)
from p3394.adapters.openapi.errors import (
    CODE_TO_REASON_OPENAPI,
    DOC_001,
    DOC_002,
    DOC_003,
    DOC_100_W,
    EXT_001,
    EXT_002,
    EXT_003,
    EXT_004,
    EXT_005,
    EXT_006,
    EXT_007,
    HTTP_001,
    HTTP_002,
    HTTP_003,
    HTTP_004,
    HTTP_005,
    HTTP_006,
    HTTP_007,
    OAS_001,
    OAS_002,
    OAS_003,
    OAS_100_W,
    OUT_001,
    OUT_002,
    OUT_003,
    OUT_004,
    OUT_005,
    openapi_violation,
)
from p3394.adapters.openapi.extractors import (
    ApiKeyExtractor,
    CompositeTokenExtractor,
    MtlsSubjectExtractor,
    OAuth2TokenExtractor,
)
from p3394.adapters.openapi.outbound import (
    ApiKeyAuthenticator,
    MtlsAuthenticator,
    NullAuthenticator,
    OAuth2BearerAuthenticator,
    OpenApiOutboundClient,
    OutboundAuthenticator,
)
from p3394.adapters.openapi.types import (
    DiscoveryResponse,
    JwtVerificationKey,
    OpenApiAdapterConfig,
    OutboundCallResult,
    TokenExtractionResult,
    TokenExtractor,
)

__all__ = [
    # base
    "OpenApiChannelAdapter",
    # app (5.2)
    "OpenApiUvicornRunner",
    "build_openapi_app",
    # outbound (5.3)
    "ApiKeyAuthenticator",
    "MtlsAuthenticator",
    "NullAuthenticator",
    "OAuth2BearerAuthenticator",
    "OpenApiOutboundClient",
    "OutboundAuthenticator",
    # extractors (5.4)
    "ApiKeyExtractor",
    "CompositeTokenExtractor",
    "MtlsSubjectExtractor",
    "OAuth2TokenExtractor",
    # document (5.5)
    "OpenApiDocument",
    "emit_openapi_document",
    # types (5.1)
    "DiscoveryResponse",
    "JwtVerificationKey",
    "OpenApiAdapterConfig",
    "OutboundCallResult",
    "TokenExtractionResult",
    "TokenExtractor",
    # errors (post-merge)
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
    "HTTP_001",
    "HTTP_002",
    "HTTP_003",
    "HTTP_004",
    "HTTP_005",
    "HTTP_006",
    "HTTP_007",
    "OAS_001",
    "OAS_002",
    "OAS_003",
    "OAS_100_W",
    "OUT_001",
    "OUT_002",
    "OUT_003",
    "OUT_004",
    "OUT_005",
    "openapi_violation",
]
