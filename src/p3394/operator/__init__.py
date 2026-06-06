"""Operator-loop subsystem (Phase 11).

Public surface (lightweight — see submodules for the rest):

- ``OperatorConfig`` / ``load_config`` — ``.p3394/config.yaml`` parser.
- ``ensure_state_dir`` / ``StateDirLayout`` — ``.p3394/`` layout helpers.

Heavier surfaces (``OperatorLoopHandler``, IPC server/client) are deliberately
NOT re-exported here because they pull in ``examples._shared.handler_base`` /
``fastapi`` / ``uvicorn`` — keeping the package init light lets
``platform.py`` and ``state_dir.py`` be imported by tooling (or by spawned
subprocesses with a narrow ``sys.path``) without dragging in the FastAPI app.

Plan: plan/phase-11-operator-loop.md §4.
"""

from __future__ import annotations

from p3394.operator.config import OperatorConfig, load_config
from p3394.operator.state_dir import StateDirLayout, ensure_state_dir

__all__ = [
    "OperatorConfig",
    "StateDirLayout",
    "ensure_state_dir",
    "load_config",
]
