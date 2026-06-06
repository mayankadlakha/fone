"""Fictional workshop chip ledger for Hold'em tables."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .state import HoldemTableState

_GENESIS_HASH = "sha256:genesis"
_INTERNAL_PREFIXES = ("pot:",)


class LedgerEventKind(StrEnum):
    """Chip ledger event kinds."""

    BUY_IN = "buyin"
    REBUY = "rebuy"
    CASH_OUT = "cashout"
    HAND_OPENED = "hand_opened"
    BLIND_POSTED = "blind_posted"
    ANTE_POSTED = "ante_posted"
    BET_COMMITTED = "bet_committed"
    UNCALLED_BET_RETURNED = "uncalled_bet_returned"
    POT_AWARDED = "pot_awarded"
    HAND_CLOSED = "hand_closed"


class LedgerError(ValueError):
    """Raised when a chip ledger mutation is invalid."""


class LedgerEvent(BaseModel):
    """Unsequenced chip ledger event."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: LedgerEventKind
    amount: int = Field(default=0, ge=0)
    account_id: str | None = Field(default=None, min_length=1)
    hand_id: str | None = Field(default=None, min_length=1)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def required_fields_match_kind(self) -> LedgerEvent:
        if self.kind in {
            LedgerEventKind.BUY_IN,
            LedgerEventKind.REBUY,
            LedgerEventKind.CASH_OUT,
            LedgerEventKind.BLIND_POSTED,
            LedgerEventKind.ANTE_POSTED,
            LedgerEventKind.BET_COMMITTED,
            LedgerEventKind.UNCALLED_BET_RETURNED,
            LedgerEventKind.POT_AWARDED,
        }:
            if self.account_id is None:
                raise ValueError(f"{self.kind.value} requires account_id")
            if self.amount <= 0:
                raise ValueError(f"{self.kind.value} requires a positive amount")
        if self.kind in {
            LedgerEventKind.HAND_OPENED,
            LedgerEventKind.BLIND_POSTED,
            LedgerEventKind.ANTE_POSTED,
            LedgerEventKind.BET_COMMITTED,
            LedgerEventKind.UNCALLED_BET_RETURNED,
            LedgerEventKind.POT_AWARDED,
            LedgerEventKind.HAND_CLOSED,
        } and self.hand_id is None:
            raise ValueError(f"{self.kind.value} requires hand_id")
        if self.kind in {
            LedgerEventKind.HAND_OPENED,
            LedgerEventKind.HAND_CLOSED,
        } and self.amount != 0:
            raise ValueError(f"{self.kind.value} amount must be zero")
        return self


class LedgerTransaction(LedgerEvent):
    """Sequenced, hash-chained chip ledger transaction."""

    sequence: int = Field(ge=1)
    tx_id: str = Field(min_length=1)
    previous_hash: str = Field(min_length=1)
    entry_hash: str = Field(min_length=1)


class LedgerReconciliation(BaseModel):
    """Result of replaying and auditing a chip ledger."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ok: bool
    errors: list[str] = Field(default_factory=list)
    buyins: int = Field(ge=0)
    rebuys: int = Field(ge=0)
    chips_in_play: int = Field(ge=0)
    cashed_out: int = Field(ge=0)
    house_bank: int = Field(ge=0)
    expected_total: int = Field(ge=0)
    observed_total: int = Field(ge=0)


class ChipLedger(BaseModel):
    """Event-sourced ledger for fictional workshop chips.

    Player stack balances and internal pot balances are stored as accounts.
    Public player balances are the non-internal accounts.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    ledger_id: str = Field(min_length=1)
    account_balances: dict[str, int] = Field(default_factory=dict)
    cashed_out: dict[str, int] = Field(default_factory=dict)
    house_bank: int = Field(default=0, ge=0)
    transactions: tuple[LedgerTransaction, ...] = ()
    allow_credit: bool = False

    def balance(self, account_id: str) -> int:
        """Return an account balance, or zero for an unseen account."""

        return self.account_balances.get(account_id, 0)

    def player_balances(self) -> dict[str, int]:
        """Return non-internal account balances."""

        return {
            account_id: amount
            for account_id, amount in self.account_balances.items()
            if not _is_internal_account(account_id)
        }

    def buy_in(self, account_id: str, amount: int, *, tx_id: str | None = None) -> ChipLedger:
        """Add a player buy-in."""

        return self.apply_event(
            LedgerEvent(kind=LedgerEventKind.BUY_IN, account_id=account_id, amount=amount),
            tx_id=tx_id,
        )

    def rebuy(self, account_id: str, amount: int, *, tx_id: str | None = None) -> ChipLedger:
        """Add a player rebuy."""

        return self.apply_event(
            LedgerEvent(kind=LedgerEventKind.REBUY, account_id=account_id, amount=amount),
            tx_id=tx_id,
        )

    def cash_out(self, account_id: str, amount: int, *, tx_id: str | None = None) -> ChipLedger:
        """Cash chips out of a player stack account."""

        return self.apply_event(
            LedgerEvent(kind=LedgerEventKind.CASH_OUT, account_id=account_id, amount=amount),
            tx_id=tx_id,
        )

    def apply_event(self, event: LedgerEvent, *, tx_id: str | None = None) -> ChipLedger:
        """Apply one event atomically."""

        return self.apply_events([event], tx_ids=[tx_id] if tx_id is not None else None)

    def apply_events(
        self,
        events: list[LedgerEvent] | tuple[LedgerEvent, ...],
        *,
        tx_ids: list[str | None] | tuple[str | None, ...] | None = None,
    ) -> ChipLedger:
        """Apply a batch atomically.

        Validation is performed against local copies first; a failure raises
        ``LedgerError`` and leaves the original ledger untouched.
        """

        if tx_ids is not None and len(tx_ids) != len(events):
            raise LedgerError("tx_ids length must match events length")
        accounts = dict(self.account_balances)
        cashed_out = dict(self.cashed_out)
        transactions = list(self.transactions)
        seen_tx_ids = {tx.tx_id for tx in transactions}
        buyins = sum(tx.amount for tx in transactions if tx.kind is LedgerEventKind.BUY_IN)
        rebuys = sum(tx.amount for tx in transactions if tx.kind is LedgerEventKind.REBUY)
        for index, event in enumerate(events):
            supplied_tx_id = None if tx_ids is None else tx_ids[index]
            tx_id = supplied_tx_id or _default_tx_id(self.ledger_id, len(transactions) + 1, event)
            if tx_id in seen_tx_ids:
                raise LedgerError(f"duplicate transaction id: {tx_id}")
            _apply_event_to_balances(
                event,
                accounts=accounts,
                cashed_out=cashed_out,
                allow_credit=self.allow_credit,
            )
            if event.kind is LedgerEventKind.BUY_IN:
                buyins += event.amount
            elif event.kind is LedgerEventKind.REBUY:
                rebuys += event.amount
            tx = LedgerTransaction(
                **event.model_dump(mode="python"),
                sequence=len(transactions) + 1,
                tx_id=tx_id,
                previous_hash=transactions[-1].entry_hash if transactions else _GENESIS_HASH,
                entry_hash="pending",
            )
            tx = tx.model_copy(update={"entry_hash": _entry_hash(tx)})
            transactions.append(tx)
            seen_tx_ids.add(tx_id)
            _assert_audit_invariant(
                accounts=accounts,
                cashed_out=cashed_out,
                house_bank=self.house_bank,
                buyins=buyins,
                rebuys=rebuys,
            )
        return self.model_copy(
            update={
                "account_balances": _without_zero_balances(accounts),
                "cashed_out": _without_zero_balances(cashed_out),
                "transactions": tuple(transactions),
            }
        )

    def reconcile(self) -> LedgerReconciliation:
        """Replay history, verify the hash chain, and run the chip audit."""

        accounts: dict[str, int] = {}
        cashed_out: dict[str, int] = {}
        errors: list[str] = []
        expected_previous = _GENESIS_HASH
        buyins = 0
        rebuys = 0
        seen_tx_ids: set[str] = set()
        for expected_sequence, tx in enumerate(self.transactions, start=1):
            if tx.sequence != expected_sequence:
                errors.append(
                    f"transaction {tx.tx_id} has sequence {tx.sequence}, "
                    f"expected {expected_sequence}"
                )
            if tx.tx_id in seen_tx_ids:
                errors.append(f"duplicate transaction id: {tx.tx_id}")
            seen_tx_ids.add(tx.tx_id)
            if tx.previous_hash != expected_previous:
                errors.append(f"transaction {tx.tx_id} previous_hash does not match prior entry")
            computed_hash = _entry_hash(tx)
            if tx.entry_hash != computed_hash:
                errors.append(f"transaction {tx.tx_id} entry_hash does not match contents")
            try:
                _apply_event_to_balances(
                    tx,
                    accounts=accounts,
                    cashed_out=cashed_out,
                    allow_credit=self.allow_credit,
                )
            except LedgerError as exc:
                errors.append(f"transaction {tx.tx_id} invalid: {exc}")
            if tx.kind is LedgerEventKind.BUY_IN:
                buyins += tx.amount
            elif tx.kind is LedgerEventKind.REBUY:
                rebuys += tx.amount
            expected_previous = tx.entry_hash
        replayed_accounts = _without_zero_balances(accounts)
        replayed_cashed_out = _without_zero_balances(cashed_out)
        if replayed_accounts != _without_zero_balances(self.account_balances):
            errors.append("stored account balances do not match replayed history")
        if replayed_cashed_out != _without_zero_balances(self.cashed_out):
            errors.append("stored cash-out totals do not match replayed history")
        chips_in_play = sum(replayed_accounts.values())
        cashed_out_total = sum(replayed_cashed_out.values())
        expected_total = buyins + rebuys
        observed_total = chips_in_play + cashed_out_total + self.house_bank
        if observed_total != expected_total:
            errors.append(
                "chip audit failed: chips in play + cashed out + house bank "
                "does not equal buy-ins + rebuys"
            )
        return LedgerReconciliation(
            ok=not errors,
            errors=errors,
            buyins=buyins,
            rebuys=rebuys,
            chips_in_play=chips_in_play,
            cashed_out=cashed_out_total,
            house_bank=self.house_bank,
            expected_total=expected_total,
            observed_total=observed_total,
        )


def hand_settlement_events(
    pre_settlement_state: HoldemTableState,
    completed_summary: Mapping[str, Any],
) -> tuple[LedgerEvent, ...]:
    """Convert the current Hold'em settlement summary into ledger-compatible events."""

    hand = pre_settlement_state.hand
    if hand is None:
        raise LedgerError("pre-settlement state has no hand")
    hand_id = str(hand.hand_id)
    events = [LedgerEvent(kind=LedgerEventKind.HAND_OPENED, hand_id=hand_id)]
    for seat in pre_settlement_state.seats:
        committed_total = int(seat.committed_total)
        if committed_total > 0:
            events.append(
                LedgerEvent(
                    kind=LedgerEventKind.BET_COMMITTED,
                    hand_id=hand_id,
                    account_id=str(seat.seat_id),
                    amount=committed_total,
                )
            )
    for seat_id, amount in _positive_amount_items(completed_summary.get("uncalled_bets", {})):
        events.append(
            LedgerEvent(
                kind=LedgerEventKind.UNCALLED_BET_RETURNED,
                hand_id=hand_id,
                account_id=seat_id,
                amount=amount,
            )
        )
    for seat_id, amount in _positive_amount_items(completed_summary.get("awards", {})):
        events.append(
            LedgerEvent(
                kind=LedgerEventKind.POT_AWARDED,
                hand_id=hand_id,
                account_id=seat_id,
                amount=amount,
            )
        )
    events.append(LedgerEvent(kind=LedgerEventKind.HAND_CLOSED, hand_id=hand_id))
    return tuple(events)


def _apply_event_to_balances(
    event: LedgerEvent,
    *,
    accounts: dict[str, int],
    cashed_out: dict[str, int],
    allow_credit: bool,
) -> None:
    if event.kind in {LedgerEventKind.BUY_IN, LedgerEventKind.REBUY}:
        assert event.account_id is not None
        _add(accounts, event.account_id, event.amount)
    elif event.kind is LedgerEventKind.CASH_OUT:
        assert event.account_id is not None
        _add(accounts, event.account_id, -event.amount)
        _add(cashed_out, event.account_id, event.amount)
    elif event.kind in {
        LedgerEventKind.BLIND_POSTED,
        LedgerEventKind.ANTE_POSTED,
        LedgerEventKind.BET_COMMITTED,
    }:
        assert event.account_id is not None and event.hand_id is not None
        _add(accounts, event.account_id, -event.amount)
        _add(accounts, _pot_account(event.hand_id), event.amount)
    elif event.kind in {
        LedgerEventKind.UNCALLED_BET_RETURNED,
        LedgerEventKind.POT_AWARDED,
    }:
        assert event.account_id is not None and event.hand_id is not None
        _add(accounts, _pot_account(event.hand_id), -event.amount)
        _add(accounts, event.account_id, event.amount)
    elif event.kind is LedgerEventKind.HAND_CLOSED:
        assert event.hand_id is not None
        pot_balance = accounts.get(_pot_account(event.hand_id), 0)
        if pot_balance != 0:
            raise LedgerError(f"hand {event.hand_id} cannot close with pot balance {pot_balance}")
    elif event.kind is LedgerEventKind.HAND_OPENED:
        pass
    if not allow_credit:
        negative_accounts = [
            account_id for account_id, amount in accounts.items() if amount < 0
        ]
        if negative_accounts:
            raise LedgerError(f"negative balances rejected: {', '.join(sorted(negative_accounts))}")


def _assert_audit_invariant(
    *,
    accounts: Mapping[str, int],
    cashed_out: Mapping[str, int],
    house_bank: int,
    buyins: int,
    rebuys: int,
) -> None:
    observed = sum(accounts.values()) + sum(cashed_out.values()) + house_bank
    expected = buyins + rebuys
    if observed != expected:
        raise LedgerError("chip audit invariant failed")


def _entry_hash(tx: LedgerTransaction) -> str:
    payload = tx.model_dump(mode="json", exclude={"entry_hash"})
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"


def _default_tx_id(ledger_id: str, sequence: int, event: LedgerEvent) -> str:
    parts = [ledger_id, str(sequence), event.kind.value]
    if event.hand_id is not None:
        parts.append(event.hand_id)
    if event.account_id is not None:
        parts.append(event.account_id)
    return ":".join(parts)


def _pot_account(hand_id: str) -> str:
    return f"pot:{hand_id}"


def _is_internal_account(account_id: str) -> bool:
    return account_id.startswith(_INTERNAL_PREFIXES)


def _add(mapping: dict[str, int], key: str, delta: int) -> None:
    mapping[key] = mapping.get(key, 0) + delta


def _without_zero_balances(mapping: Mapping[str, int]) -> dict[str, int]:
    return {key: value for key, value in mapping.items() if value != 0}


def _positive_amount_items(value: object) -> list[tuple[str, int]]:
    if not isinstance(value, Mapping):
        return []
    items: list[tuple[str, int]] = []
    for key, amount in value.items():
        int_amount = int(amount)
        if int_amount > 0:
            items.append((str(key), int_amount))
    return items
