"""Session lifecycle, context compartments, storage, bootstrap, dispatcher,
nesting, cascade, budget inheritance, passed_variables, and elevation runtime.

Phases 6 + 7 consolidated public API. Per plan/phase-07-session-nesting.md
A14 + §6 #4, the orchestrator post-merge consolidates re-exports here after
all parallel sub-agents land.

Spec: specs/04-session.md, specs/05-security.md.
Plan: plan/phase-06-session-core.md A14, plan/phase-07-session-nesting.md
      A14, §6 #4.
"""

from p3394.session.bootstrap import (
    BSR_001,
    BSR_002,
    BSR_003,
    BSR_004,
    BSR_007,
    CSC_001,
    NST_001,
    NST_002,
    NST_003,
    NST_004,
    NST_005,
    NST_006,
    NST_007,
    RealSessionBootstrap,
)
from p3394.session.budget import (
    BIR_001,
    BIR_002,
    BIR_003,
    BIR_004,
    BIR_005,
    BIR_006,
    BudgetInheritanceResolverImpl,
)
from p3394.session.canonical_id import (
    SERVER_SECRET_ENV_VAR,
    ServerSecretSource,
    SessionStoreSecretRequiredError,
    derive_canonical_session_id,
    resolve_server_secret,
)
from p3394.session.cascade import (
    CascadeSignal,
    LifecycleCascadeOrchestrator,
    OutboundDispatcher,
)
from p3394.session.context import (
    BudgetsAndConstraints,
    SessionContext,
    SessionContextError,
)
from p3394.session.dispatcher import (
    CHL_001,
    CHL_002,
    CHL_003,
    CHL_004,
    CHL_005,
    RealSessionManagementHandler,
)
from p3394.session.elevation import (
    ESC_001,
    ESC_002,
    ESC_003,
    ESC_004,
    ESC_005,
    ESC_006,
    ElevationGrant,
    ElevationRequest,
    ElevationRuntime,
)
from p3394.session.errors import (
    CODE_TO_REASON,
    CTX_001,
    CTX_100,
    CTX_200,
    CTX_201,
    CTX_202,
    CTX_203,
    CTX_300,
    DSP_001,
    DSP_002,
    DSP_003,
    DSP_004,
    DSP_005,
    LFC_001,
    LFC_002,
    LFC_003,
    LFC_004,
    LFC_005,
    LFC_006,
    LFC_007,
    SEC_001,
    SEC_002,
    STO_001,
    STO_100_E,
    STO_101_W,
    session_violation,
)
from p3394.session.in_memory_store import InMemorySessionStore
from p3394.session.lifecycle import (
    PERMITTED_TRANSITIONS,
    TERMINAL_STATES,
    LifecycleStateMachine,
    SessionLifecycleError,
)
from p3394.session.nesting import (
    BudgetInheritanceResolver,
    ChildSessionRegistration,
    EffectiveBudgetCeiling,
    NestingLink,
)
from p3394.session.passed_variables import (
    PVA_001,
    PVA_002,
    PVA_003,
    PVA_004,
    PVA_005,
    PVA_006,
    PVA_103,
    PVA_104,
    PVA_105,
    PVA_106,
    PVA_107,
    PassedVariablesMaterializer,
    PassedVariablesValidationError,
    ReferenceGrantBroker,
    ReferenceGrantHandle,
)
from p3394.session.sqlite_store import SqliteSessionStore
from p3394.session.storage import (
    SessionRecord,
    SessionStore,
    SessionStoreError,
)
from p3394.session.variables import (
    ContextVariableNotFound,
    resolve_variables,
)

__all__ = [
    # bootstrap (BSR-* codes + NST-* / CSC-* Phase 7 codes + RealSessionBootstrap)
    "BSR_001",
    "BSR_002",
    "BSR_003",
    "BSR_004",
    "BSR_007",
    "CSC_001",
    "NST_001",
    "NST_002",
    "NST_003",
    "NST_004",
    "NST_005",
    "NST_006",
    "NST_007",
    "RealSessionBootstrap",
    # budget (Phase 7 sub-agent 7.3)
    "BIR_001",
    "BIR_002",
    "BIR_003",
    "BIR_004",
    "BIR_005",
    "BIR_006",
    "BudgetInheritanceResolverImpl",
    # canonical_id
    "SERVER_SECRET_ENV_VAR",
    "ServerSecretSource",
    "SessionStoreSecretRequiredError",
    "derive_canonical_session_id",
    "resolve_server_secret",
    # cascade (Phase 7 sub-agent 7.2)
    "CascadeSignal",
    "LifecycleCascadeOrchestrator",
    "OutboundDispatcher",
    # context
    "BudgetsAndConstraints",
    "SessionContext",
    "SessionContextError",
    # dispatcher (CHL-* Phase 7 codes + handler)
    "CHL_001",
    "CHL_002",
    "CHL_003",
    "CHL_004",
    "CHL_005",
    "RealSessionManagementHandler",
    # elevation (Phase 7 sub-agent 7.5)
    "ESC_001",
    "ESC_002",
    "ESC_003",
    "ESC_004",
    "ESC_005",
    "ESC_006",
    "ElevationGrant",
    "ElevationRequest",
    "ElevationRuntime",
    # errors (aggregated session-area code constants + helper)
    "CODE_TO_REASON",
    "CTX_001",
    "CTX_100",
    "CTX_200",
    "CTX_201",
    "CTX_202",
    "CTX_203",
    "CTX_300",
    "DSP_001",
    "DSP_002",
    "DSP_003",
    "DSP_004",
    "DSP_005",
    "LFC_001",
    "LFC_002",
    "LFC_003",
    "LFC_004",
    "LFC_005",
    "LFC_006",
    "LFC_007",
    "SEC_001",
    "SEC_002",
    "STO_001",
    "STO_100_E",
    "STO_101_W",
    "session_violation",
    # in_memory_store
    "InMemorySessionStore",
    # lifecycle
    "PERMITTED_TRANSITIONS",
    "TERMINAL_STATES",
    "LifecycleStateMachine",
    "SessionLifecycleError",
    # nesting (Phase 7 sub-agent 7.1)
    "BudgetInheritanceResolver",
    "ChildSessionRegistration",
    "EffectiveBudgetCeiling",
    "NestingLink",
    # passed_variables (Phase 7 sub-agent 7.4)
    "PVA_001",
    "PVA_002",
    "PVA_003",
    "PVA_004",
    "PVA_005",
    "PVA_006",
    "PVA_103",
    "PVA_104",
    "PVA_105",
    "PVA_106",
    "PVA_107",
    "PassedVariablesMaterializer",
    "PassedVariablesValidationError",
    "ReferenceGrantBroker",
    "ReferenceGrantHandle",
    # sqlite_store
    "SqliteSessionStore",
    # storage
    "SessionRecord",
    "SessionStore",
    "SessionStoreError",
    # variables
    "ContextVariableNotFound",
    "resolve_variables",
]
