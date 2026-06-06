"""Concrete ``CliChannelAdapter`` plus default Protocol implementations.

Sub-agent 4.2 deliverable per plan/phase-04-adapters-cli.md §5.2.

  - ``CliChannelAdapter``: subclass of ``ChannelAdapter`` for the
    ``cli`` channel kind. Implements the four channel-specific hooks
    (``listen``, ``extract_channel_unique_id``, ``normalize_to_umf``)
    and inherits the §2 8-responsibility pipeline driver from the base.
  - ``InMemoryPrincipalMappingRegistry``: default
    ``PrincipalMappingRegistry`` for tests and bootstrap deployments.
  - ``FirstMatchRelationshipMappingRules``: default
    ``RelationshipMappingRules`` (§5 first-match semantics).
  - ``CliRawInput``: typed shape ``listen()`` returns and the rest of
    the pipeline consumes.
  - ``cli_adapter_factory``: a private factory the orchestrator wires
    into ``register_adapter("cli", cli_adapter_factory)`` post-merge.

Spec: specs/02-channel-and-channel-adapter.md *Exemplar Instance*,
      *Implicit CLI Trust*, *Public/Private Split*.
Plan: plan/phase-04-adapters-cli.md §3 A6/A7/A8/A18, §5.2.
"""

from __future__ import annotations

import asyncio
import getpass
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from p3394.adapters.base import ChannelAdapter
from p3394.adapters.cli_input_forms import (
    CliInputForm,
    CliSessionVerb,
    normalize_m,
    normalize_p,
    normalize_s,
    normalize_z,
)
from p3394.manifest import (
    AgentManifest,
    SecurityInboundMode,
)
from p3394.security import (
    SecurityViolation,
    ViolationSeverity,
)
from p3394.umf import (
    Attachment,
    ReasonCode,
    Relationship,
    ServicePrincipal,
    UmfEnvelope,
)

if TYPE_CHECKING:
    from p3394.adapters.protocols import (
        PrincipalMappingRegistry,
        RelationshipMappingRules,
    )

__all__ = [
    "CliChannelAdapter",
    "CliRawInput",
    "FirstMatchRelationshipMappingRules",
    "InMemoryPrincipalMappingRegistry",
    "cli_adapter_factory",
]


_CITATION_S2 = "specs/02-channel-and-channel-adapter.md *Exemplar Instance*"


def _cli_violation(
    code: str,
    message: str,
    *,
    json_pointer: str,
    reason_code: ReasonCode = ReasonCode.MALFORMED_INPUT,
) -> SecurityViolation:
    return SecurityViolation(
        code=code,
        severity=ViolationSeverity.ERROR,
        message=message,
        spec_citation=_CITATION_S2,
        json_pointer=json_pointer,
        reason_code=reason_code,
    )


# ---------------------------------------------------------------------------
# CliRawInput — shape returned from listen() and consumed by extract / normalize
# ---------------------------------------------------------------------------


class CliRawInput(BaseModel):
    """Typed shape of one inbound CLI invocation.

    ``form`` indicates which canonical input form (-m/-p/-z/-s) the
    user supplied; ``payload`` is form-specific (raw JSON for -m, the
    prompt string for -p, package bytes for -z, a session verb tuple
    for -s); ``os_user`` is captured at listen time so retries do not
    re-read getpass; ``invocation_argv`` is recorded for audit.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    form: Literal["m", "p", "z", "s"]
    payload: dict[str, Any] = Field(default_factory=dict)
    os_user: str
    invocation_argv: tuple[str, ...] = Field(default_factory=tuple)


# ---------------------------------------------------------------------------
# Default PrincipalMappingRegistry
# ---------------------------------------------------------------------------


class InMemoryPrincipalMappingRegistry:
    """In-memory ``PrincipalMappingRegistry`` for tests and bootstrap deployments.

    Constructor takes a literal mapping from ``channel_unique_id``
    (typically the OS user) to a ``ServicePrincipal``. Real deployments
    inject their own implementation (LDAP-backed, DB-backed, etc.).
    """

    def __init__(self, mapping: Mapping[str, ServicePrincipal]) -> None:
        self.mapping: dict[str, ServicePrincipal] = dict(mapping)

    def lookup(
        self,
        channel_unique_id: str,
        *,
        channel_kind: str,
        principal_source: str,
    ) -> ServicePrincipal | None:
        del channel_kind, principal_source
        return self.mapping.get(channel_unique_id)


# ---------------------------------------------------------------------------
# Default RelationshipMappingRules
# ---------------------------------------------------------------------------


_RuleType = tuple[Callable[[ServicePrincipal], bool], Relationship]


class FirstMatchRelationshipMappingRules:
    """First-match ``RelationshipMappingRules`` per §5.

    Constructor takes an ordered sequence of ``(predicate, Relationship)``
    rules. ``resolve(principal)`` returns the first matching rule's
    relationship, or ``default`` (or ``None``) when no rule matches.

    The conservative deployment default for unknown OS users is
    ``Relationship.CLIENT`` (plan A19 second half: never inflate to
    ``OWNER`` by default; recipient adapter is authoritative).
    """

    def __init__(
        self,
        rules: Sequence[_RuleType],
        *,
        default: Relationship | None = None,
    ) -> None:
        self.rules: list[_RuleType] = list(rules)
        self.default = default

    def resolve(self, principal: ServicePrincipal) -> Relationship | None:
        for predicate, relationship in self.rules:
            if predicate(principal):
                return relationship
        return self.default


# ---------------------------------------------------------------------------
# CliChannelAdapter
# ---------------------------------------------------------------------------


class CliChannelAdapter(ChannelAdapter):
    """Concrete adapter for the ``cli`` channel kind.

    Construction-time invariants enforced (raise ``ValueError`` with a
    structured ``SecurityViolation`` attribute):

      - ``CLI-001``: bound channel tuple's ``principal_source`` MUST be
        ``"os_user"``.
      - ``CLI-002``: bound channel tuple's ``security.inbound.mode``
        MUST be ``IMPLICIT``.

    The CLI adapter does NOT pass ``channel_kind`` through to its
    superclass via a constructor parameter — it is hardcoded to ``"cli"``
    because §2 ties the channel kind to the principal_source / security
    contract.

    Subclass hooks:
      - ``listen()``: reads stdin via ``asyncio.to_thread(stdin_source)``
        (plan A8). Returns a ``CliRawInput`` with ``form="m"``; other
        forms are produced by the CLI verbs (sub-agent 4.3) which feed
        ``process_inbound`` directly.
      - ``extract_channel_unique_id``: returns ``raw_input.os_user``.
      - ``normalize_to_umf``: dispatches by ``form`` to the appropriate
        ``cli_input_forms.normalize_X`` and stamps metadata.

    Process_inbound MAY also accept a pre-built ``UmfEnvelope`` directly
    (the CLI verbs do this) — in that case ``extract_channel_unique_id``
    falls back to ``getpass.getuser()`` and ``normalize_to_umf``
    short-circuits, returning the envelope with metadata stamped.
    """

    def __init__(
        self,
        manifest: AgentManifest,
        *,
        principal_mapping_registry: PrincipalMappingRegistry | None = None,
        relationship_mapping_rules: RelationshipMappingRules | None = None,
        router: object,
        stdin_source: Callable[[], str] | None = None,
    ) -> None:
        # Pre-validate the manifest's CLI tuple before delegating to the
        # base constructor so CLI-001/002 surface as ValueError rather
        # than ADP-001 (which the base raises for unknown kinds).
        self._validate_cli_tuple(manifest)

        # Defaults: when no registry / rules supplied, build a tiny
        # development-mode pair from the current OS user. Real
        # deployments inject custom implementations.
        if principal_mapping_registry is None:
            current_user = getpass.getuser()
            principal_mapping_registry = InMemoryPrincipalMappingRegistry(
                {
                    current_user: ServicePrincipal(
                        person=current_user,
                        org="cli",
                        role="owner",
                    )
                }
            )
        if relationship_mapping_rules is None:
            relationship_mapping_rules = FirstMatchRelationshipMappingRules(
                rules=[],
                default=Relationship.CLIENT,
            )

        super().__init__(
            manifest,
            "cli",
            principal_mapping_registry=principal_mapping_registry,
            relationship_mapping_rules=relationship_mapping_rules,
            router=router,
        )

        self._stdin_source = stdin_source if stdin_source is not None else sys.stdin.read

    # ------------------------------------------------------------------
    # Construction-time invariants (CLI-001 / CLI-002)
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_cli_tuple(manifest: AgentManifest) -> None:
        """Enforce CLI-001 (principal_source=os_user) and CLI-002 (mode=implicit)."""
        cli_tuple = None
        for ch in manifest.channels:
            if str(ch.channel) == "cli":
                cli_tuple = ch
                break
        if cli_tuple is None:
            # Defer to base constructor's ADP-001 — no CLI tuple at all.
            return

        if cli_tuple.principal_source != "os_user":
            violation = _cli_violation(
                "CLI-001",
                f"CLI channel tuple MUST declare principal_source='os_user'; "
                f"got {cli_tuple.principal_source!r}.",
                json_pointer="/channels[*]/principal_source",
            )
            error: ValueError = ValueError(violation.message)
            error.violation = violation  # type: ignore[attr-defined]
            raise error

        # CLI-002: security.inbound.mode MUST be implicit.
        sec = cli_tuple.security
        inbound_mode = sec.inbound.mode if (sec is not None and sec.inbound is not None) else None
        if inbound_mode is None:
            violation = _cli_violation(
                "CLI-002",
                "CLI channel tuple MUST declare security.inbound.mode='implicit'; "
                "no inbound security mode was declared on the bound tuple.",
                json_pointer="/channels[*]/security/inbound/mode",
            )
            error = ValueError(violation.message)
            error.violation = violation  # type: ignore[attr-defined]
            raise error
        if inbound_mode != SecurityInboundMode.IMPLICIT and str(inbound_mode) != "implicit":
            violation = _cli_violation(
                "CLI-002",
                f"CLI channel tuple MUST declare security.inbound.mode='implicit'; "
                f"got {inbound_mode!r}.",
                json_pointer="/channels[*]/security/inbound/mode",
            )
            error = ValueError(violation.message)
            error.violation = violation  # type: ignore[attr-defined]
            raise error

    # ------------------------------------------------------------------
    # Subclass hooks
    # ------------------------------------------------------------------

    async def listen(self) -> CliRawInput:
        """Read stdin and produce a ``CliRawInput`` for the ``-m`` form.

        Per A8: blocking stdin read is wrapped in ``asyncio.to_thread``
        for portability across POSIX terminals + CI environments.
        """
        raw = await asyncio.to_thread(self._stdin_source)
        return CliRawInput(
            form="m",
            payload={"raw_json": raw},
            os_user=getpass.getuser(),
            invocation_argv=tuple(sys.argv),
        )

    async def extract_channel_unique_id(self, raw_input: object) -> str:
        """Return the OS user for any inbound shape (CliRawInput or UmfEnvelope).

        For a ``CliRawInput``, returns the captured ``os_user``. For a
        bare ``UmfEnvelope`` (the path the CLI ``invoke`` verb takes),
        falls back to ``getpass.getuser()``.
        """
        if isinstance(raw_input, CliRawInput):
            return raw_input.os_user
        return getpass.getuser()

    async def normalize_to_umf(
        self,
        raw_input: object,
        *,
        principal: ServicePrincipal,
        relationship: Relationship,
    ) -> UmfEnvelope:
        """Dispatch on the input form and stamp metadata.

        Three input shapes accepted:
          1. A pre-built ``UmfEnvelope`` (the CLI ``invoke`` verb path):
             metadata is stamped, no normalization needed.
          2. A ``CliRawInput`` with ``form="m"``: dispatches to
             ``cli_input_forms.normalize_m`` on the raw JSON payload.
          3. A ``CliRawInput`` with form in {p, z, s}: dispatches to
             the matching normalizer.
        """
        envelope = await self._coerce_to_envelope(raw_input)
        return self._stamp_metadata(envelope, principal=principal, relationship=relationship)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _coerce_to_envelope(self, raw_input: object) -> UmfEnvelope:
        """Map any accepted input shape to a ``UmfEnvelope``."""
        if isinstance(raw_input, UmfEnvelope):
            return raw_input
        if isinstance(raw_input, CliRawInput):
            return self._dispatch_cli_raw_input(raw_input)
        # Should not occur for well-typed callers; surface as a
        # ValidationError-shaped ValueError so the base catches it.
        msg = (
            f"CliChannelAdapter cannot normalize inbound shape "
            f"{type(raw_input).__name__!r}; expected UmfEnvelope or CliRawInput."
        )
        raise ValueError(msg)

    def _dispatch_cli_raw_input(self, raw_input: CliRawInput) -> UmfEnvelope:
        """Dispatch a ``CliRawInput`` to the matching ``normalize_X`` function."""
        form = CliInputForm(raw_input.form)
        if form == CliInputForm.M:
            raw_json = raw_input.payload.get("raw_json")
            if not isinstance(raw_json, (str, bytes)):
                msg = "CliRawInput(form='m') MUST carry payload['raw_json'] as str or bytes."
                raise ValueError(msg)
            return normalize_m(raw_json)

        if form == CliInputForm.P:
            prompt = raw_input.payload.get("prompt", "")
            invoked_capability = raw_input.payload.get("invoked_capability", "handle_message")
            sender = raw_input.payload.get("sender", raw_input.os_user)
            recipient = raw_input.payload.get("recipient", "agent@cli")
            return normalize_p(
                str(prompt),
                sender=str(sender),
                recipient=str(recipient),
                invoked_capability=str(invoked_capability),
            )

        if form == CliInputForm.Z:
            package = raw_input.payload.get("package_bytes")
            if not isinstance(package, bytes):
                msg = "CliRawInput(form='z') MUST carry payload['package_bytes'] as bytes."
                raise ValueError(msg)
            invoked_capability = raw_input.payload.get("invoked_capability", "handle_message")
            sender = raw_input.payload.get("sender", raw_input.os_user)
            recipient = raw_input.payload.get("recipient", "agent@cli")
            envelope, attachments = normalize_z(
                package,
                sender=str(sender),
                recipient=str(recipient),
                invoked_capability=str(invoked_capability),
            )
            self._record_attachments(attachments)
            return envelope

        # form == CliInputForm.S
        verb_str = raw_input.payload.get("verb")
        if not isinstance(verb_str, str):
            msg = "CliRawInput(form='s') MUST carry payload['verb'] as str."
            raise ValueError(msg)
        verb = CliSessionVerb(verb_str)
        sender = raw_input.payload.get("sender", raw_input.os_user)
        recipient = raw_input.payload.get("recipient", "agent@cli")
        session_id = raw_input.payload.get("session_id")
        return normalize_s(
            verb,
            sender=str(sender),
            recipient=str(recipient),
            session_id=session_id if isinstance(session_id, str) else None,
        )

    @staticmethod
    def _record_attachments(attachments: list[Attachment]) -> None:
        """Hook for future audit / persistence — Phase 4 just discards."""
        del attachments

    def _stamp_metadata(
        self,
        envelope: UmfEnvelope,
        *,
        principal: ServicePrincipal,
        relationship: Relationship,
    ) -> UmfEnvelope:
        """Stamp ``service_principal`` / ``relationship`` / capability into metadata.

        Preserves any caller-supplied ``invoked_capability`` (ADP-007 /
        ADP-008 — adapter does NOT fabricate or transform body fields).
        Defaults missing ``invoked_capability`` to the manifest's first
        non-session_management capability declaration.
        """
        existing = envelope.metadata
        invoked_capability = existing.invoked_capability or self._default_capability_name()

        new_metadata = existing.model_copy(
            update={
                "service_principal": principal,
                "relationship": relationship,
                "invoked_capability": invoked_capability,
            }
        )
        return envelope.model_copy(update={"metadata": new_metadata})

    def _default_capability_name(self) -> str:
        """Return the manifest's default capability for non-session inputs."""
        non_session = [
            d.name for d in self.manifest.capability.declarations if d.name != "session_management"
        ]
        if non_session:
            return non_session[0]
        return self.manifest.capability.declarations[0].name


# ---------------------------------------------------------------------------
# Factory for AdapterRegistry
# ---------------------------------------------------------------------------


def cli_adapter_factory(
    manifest: AgentManifest,
    channel_kind: str,
    *,
    principal_mapping_registry: PrincipalMappingRegistry,
    relationship_mapping_rules: RelationshipMappingRules,
    router: object,
) -> CliChannelAdapter:
    """Factory passed to ``register_adapter("cli", cli_adapter_factory)``.

    ``CliChannelAdapter`` hardcodes ``channel_kind="cli"`` so the
    factory ignores its ``channel_kind`` argument; the registry passes
    it for uniformity but the adapter does not use it. This is
    deliberate per A4 (registry-uniform call) + the §2 contract that
    ties the CLI adapter to the cli channel tuple.
    """
    del channel_kind
    return CliChannelAdapter(
        manifest,
        principal_mapping_registry=principal_mapping_registry,
        relationship_mapping_rules=relationship_mapping_rules,
        router=router,
    )
