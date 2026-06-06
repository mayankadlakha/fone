"""Pot and side-pot construction for Hold'em settlement."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Pot:
    """One main or side pot."""

    amount: int
    eligible_seat_ids: tuple[str, ...]


def build_pots(
    committed_by_seat: dict[str, int],
    *,
    folded_seat_ids: set[str] | None = None,
) -> list[Pot]:
    """Build main and side pots from total committed chips."""

    folded = folded_seat_ids or set()
    positive_levels = sorted({amount for amount in committed_by_seat.values() if amount > 0})
    pots: list[Pot] = []
    previous = 0
    for level in positive_levels:
        contributors = [
            seat_id for seat_id, committed in committed_by_seat.items() if committed >= level
        ]
        amount = (level - previous) * len(contributors)
        eligible = tuple(sorted(seat_id for seat_id in contributors if seat_id not in folded))
        if amount > 0 and eligible:
            pots.append(Pot(amount=amount, eligible_seat_ids=eligible))
        previous = level
    return pots

