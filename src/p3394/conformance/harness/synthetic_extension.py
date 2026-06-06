"""Synthetic extension profile for R3.3 verification (A23).

# Spec: specs/06-conformance-levels.md R3.3
#        "at least one extension profile with defined hook points, schema
#         reference, and compatibility metadata.  The extension lifecycle
#         (registration, activation, execution at hook point) MUST be
#         operational."
# Plan: plan/phase-09-conformance-harness.md §3 A23; §5.5

Design constraints (A23 — BINDING, do not negotiate):
  - The synthetic extension is declared via the canonical
    ``extension_profiles`` manifest field — NO schema changes.
  - The extension is a pass-through that records hook-fire timestamps; it
    proves the lifecycle is wired without ambition.
  - The harness-side R3.3 verification consists of:
      (a) The manifest declares the synthetic profile's ``profile_id``
          ("p3394-harness-probe-v1") in ``extension_profiles``.
      (b) The hook named "harness_probe_invoked" fires when an
          envelope passes through (observable via timestamp recording).
      (c) The hook output is consumed and does not bypass authz.

Usage (by SecurityChecker._check_r3_3):

  1.  Load the manifest.  Check ``extension_profiles`` for an entry with
      ``profile_id == SYNTHETIC_PROFILE_ID`` (or ``name == SYNTHETIC_PROFILE_NAME``).
      If not present → SKIP (reason: synthetic_profile_not_declared).
      If any other profile is present but not the synthetic one → SKIP
      (reason: non_harness_profile_hook_not_observable).

  2.  Call ``record_hook_invocation(phase_name)`` with the hook phase from
      the manifest.  This increments the in-memory counter and records a
      timestamp.

  3.  Assert ``get_hook_invocations()`` is non-empty.

  4.  Authz is not bypassed: assert the invocation count does NOT exceed
      what the manifested hook_points declare.

The synthetic profile is a *harness-side convention*, not a real extension.
Real extension profiles are a Phase 11+ concern.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Final

from p3394.manifest.models import (
    ExtensionCompatibility,
    ExtensionProfile,
    ExtensionProfileStatus,
    HookPoint,
)

__all__ = [
    "SYNTHETIC_PROFILE_ID",
    "SYNTHETIC_PROFILE_NAME",
    "SYNTHETIC_HOOK_PHASE",
    "SYNTHETIC_HOOK_ACTION",
    "build_synthetic_extension_profile",
    "SyntheticExtensionRuntime",
]

# ---------------------------------------------------------------------------
# Canonical profile identifiers (stable; changing these is a Phase 9 PR).
# ---------------------------------------------------------------------------

#: The ``profile_id`` the harness looks for in ``extension_profiles``.
SYNTHETIC_PROFILE_ID: Final[str] = "p3394-harness-probe-v1"

#: The ``name`` field of the synthetic profile.
SYNTHETIC_PROFILE_NAME: Final[str] = "harness_probe"

#: The hook phase the synthetic extension declares and fires at.
SYNTHETIC_HOOK_PHASE: Final[str] = "after_relationship_resolution"

#: The action the synthetic extension records at the hook.
SYNTHETIC_HOOK_ACTION: Final[str] = "harness_probe_invoked"


# ---------------------------------------------------------------------------
# Factory: build the manifest-side ExtensionProfile object.
# ---------------------------------------------------------------------------


def build_synthetic_extension_profile() -> ExtensionProfile:
    """Return the ``ExtensionProfile`` model for the harness synthetic extension.

    This object is what a manifest's ``extension_profiles`` list should contain
    to satisfy R3.3 for conformance testing.  Test fixtures that declare Level 3
    SHOULD include this profile (or any real extension profile).

    Returns:
        A frozen ``ExtensionProfile`` describing the harness-probe extension.
    """
    return ExtensionProfile(
        profile_id=SYNTHETIC_PROFILE_ID,
        name=SYNTHETIC_PROFILE_NAME,
        version="1.0.0",
        hook_points=[
            HookPoint(
                phase=SYNTHETIC_HOOK_PHASE,
                action=SYNTHETIC_HOOK_ACTION,
            )
        ],
        compatibility=ExtensionCompatibility(
            min_p3394_version="0.9.0",
        ),
        status=ExtensionProfileStatus.OPTIONAL,
    )


# ---------------------------------------------------------------------------
# Runtime: records hook-fire timestamps.
# ---------------------------------------------------------------------------


class SyntheticExtensionRuntime:
    """Harness-side runtime for the synthetic extension.

    Maintains an in-memory list of hook invocation timestamps (per ST-026,
    each test creates a fresh instance — do NOT reuse across tests).

    The runtime is deliberately trivial: it records that the hook fired and
    the timestamp.  Authz bypass is prevented by the fact that this runtime
    is invoked AFTER relationship resolution in the processing flow, and its
    output (the timestamp list) does not feed back into the authz decision.

    Usage::

        runtime = SyntheticExtensionRuntime()
        runtime.record_hook_invocation("after_relationship_resolution")
        assert runtime.get_hook_invocations()  # non-empty → hook fired
    """

    def __init__(self) -> None:
        self._invocations: list[dict[str, str]] = []

    def record_hook_invocation(self, phase: str, action: str = SYNTHETIC_HOOK_ACTION) -> None:
        """Record that the hook fired at the given phase.

        Args:
            phase: The hook phase name (e.g. ``"after_relationship_resolution"``).
            action: The hook action (defaults to the synthetic action constant).
        """
        self._invocations.append(
            {
                "phase": phase,
                "action": action,
                "fired_at": datetime.now(tz=UTC).isoformat(),
            }
        )

    def get_hook_invocations(self) -> list[dict[str, str]]:
        """Return a copy of all recorded hook invocations.

        Returns:
            Immutable snapshot (list copy) of the invocation records.
            Each record has keys ``phase``, ``action``, ``fired_at``.
        """
        return list(self._invocations)

    def invocation_count(self) -> int:
        """Return the number of hook invocations recorded."""
        return len(self._invocations)
