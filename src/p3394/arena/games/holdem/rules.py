"""Poker hand evaluation for Texas Hold'em."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from itertools import combinations

from .cards import Card

CATEGORY_NAMES = {
    8: "straight_flush",
    7: "four_of_a_kind",
    6: "full_house",
    5: "flush",
    4: "straight",
    3: "three_of_a_kind",
    2: "two_pair",
    1: "one_pair",
    0: "high_card",
}


@dataclass(frozen=True, order=True)
class HandRank:
    """Comparable five-card poker hand rank."""

    category: int
    tiebreakers: tuple[int, ...]

    @property
    def name(self) -> str:
        """Return a stable category name."""

        return CATEGORY_NAMES[self.category]


@dataclass(frozen=True)
class EvaluatedHand:
    """Best five-card hand and rank from available cards."""

    rank: HandRank
    cards: tuple[Card, ...]

    @property
    def description(self) -> str:
        """Return a compact public-safe description."""

        return self.rank.name


def evaluate_best(cards: list[Card]) -> EvaluatedHand:
    """Evaluate the best five-card poker hand from five to seven cards."""

    if len(cards) < 5:
        raise ValueError("at least five cards are required")
    best: EvaluatedHand | None = None
    for combo in combinations(cards, 5):
        evaluated = EvaluatedHand(
            rank=_rank_five(list(combo)),
            cards=tuple(sorted(combo, reverse=True)),
        )
        if best is None or evaluated.rank > best.rank:
            best = evaluated
    assert best is not None
    return best


def compare_hands(first: list[Card], second: list[Card]) -> int:
    """Compare two hands, returning 1, 0, or -1."""

    left = evaluate_best(first).rank
    right = evaluate_best(second).rank
    return (left > right) - (left < right)


def _rank_five(cards: list[Card]) -> HandRank:
    values = sorted((card.value for card in cards), reverse=True)
    counts = Counter(values)
    groups = sorted(counts.items(), key=lambda item: (item[1], item[0]), reverse=True)
    flush = len({card.suit for card in cards}) == 1
    straight_high = _straight_high(values)
    if flush and straight_high is not None:
        return HandRank(8, (straight_high,))
    if groups[0][1] == 4:
        quad = groups[0][0]
        kicker = max(value for value in values if value != quad)
        return HandRank(7, (quad, kicker))
    if groups[0][1] == 3 and groups[1][1] == 2:
        return HandRank(6, (groups[0][0], groups[1][0]))
    if flush:
        return HandRank(5, tuple(values))
    if straight_high is not None:
        return HandRank(4, (straight_high,))
    if groups[0][1] == 3:
        trips = groups[0][0]
        kickers = sorted((value for value in values if value != trips), reverse=True)
        return HandRank(3, (trips, *kickers))
    pairs = sorted((value for value, count in counts.items() if count == 2), reverse=True)
    if len(pairs) == 2:
        kicker = max(value for value in values if value not in pairs)
        return HandRank(2, (pairs[0], pairs[1], kicker))
    if len(pairs) == 1:
        pair = pairs[0]
        kickers = sorted((value for value in values if value != pair), reverse=True)
        return HandRank(1, (pair, *kickers))
    return HandRank(0, tuple(values))


def _straight_high(values: list[int]) -> int | None:
    unique = sorted(set(values), reverse=True)
    if 14 in unique:
        unique.append(1)
    for index in range(0, len(unique) - 4):
        window = unique[index : index + 5]
        if window[0] - window[-1] == 4 and len(window) == 5:
            return window[0]
    return None


def rank_cards_text(cards: tuple[Card, ...]) -> str:
    """Return compact ranks useful in hand-history text."""

    return " ".join(f"{card.rank}{card.suit}" for card in cards)
