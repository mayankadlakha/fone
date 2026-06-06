"""``OperatorLoopHandler`` — pure-router handler bridging HTTP to Claude Code.

The handler is a subclass of the Phase 10 ``ExemplarHandler`` wiring substrate
([examples/_shared/handler_base.py](../../examples/_shared/handler_base.py)).
It does NOT dispatch on ``handle_<verb>`` methods — every inbound message
routes through the same wait-for-Claude-Code loop. Per inbound:

  1. Generate ``slot_id = envelope.message_id``.
  2. Archive the inbound to ``.p3394/inbox/<slot_id>.json``.
  3. Register an ``asyncio.Event`` in the ``WaitingSlots`` dict.
  4. Push ``InboundDelivery(slot_id, envelope, canonical_session_id)`` onto
     the inbound queue (consumed by ``available`` subscribers).
  5. ``await asyncio.wait_for(event.wait(), timeout=handler_timeout)``.
  6. On Event set: pop reply from slot, archive ``.p3394/outbox/<slot_id>.json``,
     return.
  7. On timeout: build ``agent.error(processing.timeout)``, archive, return.
  8. ``finally``: clean up the slot.

``deliver_reply`` is the IPC server's bridge into the handler — it stamps
``correlation_id`` and ``canonical_session_id`` on the reply envelope (A5)
before resolving the slot.

Plan: plan/phase-11-operator-loop.md §8 / A5 / A13.
"""

from __future__ import annotations

import asyncio
import json
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path


def _ensure_examples_importable() -> None:
    """See ``p3394.operator.daemon_entry._ensure_examples_importable``.

    Duplicated here because the handler may be imported before the daemon
    entry runs (e.g. by tests or by a future in-process embedder).
    """
    here = Path(__file__).resolve()
    for ancestor in here.parents:
        candidate = ancestor / "examples" / "_shared" / "handler_base.py"
        if candidate.is_file():
            ancestor_str = str(ancestor)
            if ancestor_str not in sys.path:
                sys.path.insert(0, ancestor_str)
            return


_ensure_examples_importable()

from examples._shared.handler_base import ExemplarHandler, HandleMessageContext  # noqa: E402

from p3394.manifest import AgentManifest  # noqa: E402
from p3394.operator.config import OperatorConfig  # noqa: E402
from p3394.operator.ipc.protocol import InboundDelivery, StatusResponse  # noqa: E402
from p3394.operator.state_dir import StateDirLayout  # noqa: E402
from p3394.umf import UmfEnvelope  # noqa: E402
from p3394.umf.envelope import EnvelopeMetadata  # noqa: E402
from p3394.umf.errors import AgentErrorBody, build_agent_error  # noqa: E402

__all__ = ["OperatorLoopHandler", "stamp_reply_metadata"]


@dataclass
class _Slot:
    """Per-inbound rendezvous: an Event + the eventual reply + the original."""

    event: asyncio.Event
    original: UmfEnvelope
    reply: UmfEnvelope | None = None


def stamp_reply_metadata(reply: UmfEnvelope, *, original: UmfEnvelope) -> UmfEnvelope:
    """Return *reply* with ``correlation_id`` and ``canonical_session_id`` set from *original* (A5).

    The daemon does this server-side so Claude Code does not have to remember
    to echo session continuity. ``-m PATH`` mode (full UMF JSON from disk)
    can pre-set these — this helper overwrites them with the original's
    values regardless, which is the correct A5 invariant.
    """
    return reply.model_copy(
        update={
            "correlation_id": original.message_id,
            "canonical_session_id": original.canonical_session_id,
        }
    )


def _build_processing_timeout_error(envelope: UmfEnvelope) -> UmfEnvelope:
    """Build an ``agent.error`` envelope with ``reason_code='processing.timeout'`` (A4)."""
    body = AgentErrorBody(
        reason_code="processing.timeout",
        detail=(
            "The operator did not produce a reply within the configured "
            "handler timeout. The inbound message was dropped from the "
            "operator-loop daemon's slot table."
        ),
        original_message_id=envelope.message_id,
    )
    return build_agent_error(
        message_id=f"operator-timeout:{envelope.message_id}",
        sender=envelope.recipient,
        recipient=envelope.sender,
        body=body,
        correlation_id=envelope.message_id,
        canonical_session_id=envelope.canonical_session_id,
        timestamp=datetime.now(tz=UTC),
    )


class OperatorLoopHandler(ExemplarHandler):
    """Phase 11 ``ExemplarHandler`` subclass — pure router, no LLM in handler.

    The Phase 4 ``HandleMessageRouter`` calls ``self.handle(envelope, manifest=...)``
    for every non-``session.*``, non-``agent.error`` envelope. We override
    ``handle`` to bypass the verb-dispatch table — every inbound goes through
    the same slot+wait machinery so the operator can answer arbitrary verbs
    via ``available`` / ``reply``.
    """

    def __init__(
        self,
        *,
        layout: StateDirLayout,
        config: OperatorConfig,
        inbound_queue: asyncio.Queue[InboundDelivery] | None = None,
    ) -> None:
        super().__init__()
        self._layout = layout
        self._config = config
        self._slots: dict[str, _Slot] = {}
        self._inbound_queue: asyncio.Queue[InboundDelivery] = (
            inbound_queue if inbound_queue is not None else asyncio.Queue()
        )

    # --- Accessors used by daemon_entry / IPC server ------------------------

    @property
    def inbound_queue(self) -> asyncio.Queue[InboundDelivery]:
        return self._inbound_queue

    @property
    def waiting_count(self) -> int:
        return len(self._slots)

    @property
    def queued_count(self) -> int:
        return self._inbound_queue.qsize()

    def status_snapshot(self, *, url: str, uptime_s: int) -> StatusResponse:
        return StatusResponse(
            waiting_count=self.waiting_count,
            queued_count=self.queued_count,
            url=url,
            uptime_s=uptime_s,
        )

    # --- IPC bridge ---------------------------------------------------------

    async def deliver_reply(self, message_id: str, envelope: UmfEnvelope) -> bool:
        """Resolve the matching slot. Returns True on success.

        The daemon stamps ``correlation_id`` and ``canonical_session_id``
        (A5) before setting the slot's Event so the inbound coroutine returns
        a session-correct reply.
        """
        slot = self._slots.get(message_id)
        if slot is None:
            return False
        slot.reply = stamp_reply_metadata(envelope, original=slot.original)
        slot.event.set()
        return True

    # --- Phase 4 router entry point ----------------------------------------

    async def handle(
        self,
        envelope: UmfEnvelope,
        *,
        manifest: AgentManifest,
    ) -> UmfEnvelope:
        """Override the ``ExemplarHandler.handle`` dispatcher.

        Every inbound — not just ``handle_message`` — is parked in a slot
        and routed to ``available``. The verb is opaque to the operator
        loop; Claude Code reads the envelope and decides how to reply.
        """
        del manifest  # Unused — handle_message context is in the envelope itself.
        slot_id = envelope.message_id
        await self._archive_inbound(slot_id, envelope)
        slot = _Slot(event=asyncio.Event(), original=envelope)
        self._slots[slot_id] = slot
        try:
            await self._inbound_queue.put(
                InboundDelivery(
                    message_id=slot_id,
                    canonical_session_id=envelope.canonical_session_id,
                    envelope=envelope,
                )
            )
            try:
                await asyncio.wait_for(
                    slot.event.wait(),
                    timeout=self._config.handler_timeout_seconds,
                )
            except TimeoutError:
                error = _build_processing_timeout_error(envelope)
                await self._archive_outbound(slot_id, error)
                return error
            assert slot.reply is not None
            await self._archive_outbound(slot_id, slot.reply)
            return slot.reply
        finally:
            self._slots.pop(slot_id, None)

    async def handle_handle_message(
        self,
        envelope: UmfEnvelope,
        ctx: HandleMessageContext,
    ) -> UmfEnvelope:
        """Inherit-and-no-op: ``handle`` is overridden so this is unreachable.

        Defined only to satisfy the ``ExemplarHandler`` contract for static
        readers; if the verb-dispatcher is ever re-engaged this returns the
        same processing.timeout shape rather than the default echo.
        """
        del ctx
        return _build_processing_timeout_error(envelope)

    # --- Archive helpers ----------------------------------------------------

    async def _archive_inbound(self, slot_id: str, envelope: UmfEnvelope) -> None:
        await asyncio.to_thread(
            _write_json_pretty, self._layout.inbox / f"{slot_id}.json", envelope
        )

    async def _archive_outbound(self, slot_id: str, envelope: UmfEnvelope) -> None:
        await asyncio.to_thread(
            _write_json_pretty, self._layout.outbox / f"{slot_id}.json", envelope
        )


def _write_json_pretty(path: Path, envelope: UmfEnvelope) -> None:
    """Write *envelope* as pretty-printed JSON. Sanitize message-id for filename use."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = envelope.model_dump(mode="json")
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


# Re-emitted for ``HandleMessageContext`` consumers in tests.
_ = EnvelopeMetadata
