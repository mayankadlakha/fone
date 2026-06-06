"""AI judge interface for the Charades referee runtime."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Protocol

from .deck import normalize_prompt_text


@dataclass(frozen=True)
class JudgeVerdict:
    """Structured judge response consumed by deterministic transitions."""

    decision: str
    confidence: float
    reason_code: str
    matched_phrase: bool = False
    rule_violations: tuple[str, ...] = ()


class CharadesJudge(Protocol):
    """Minimal async judge contract used by the referee service."""

    async def judge_guess(
        self,
        *,
        secret_phrase: str,
        guess: str,
        round_id: str,
        lease_id: str,
    ) -> JudgeVerdict:
        """Return a semantic guess judgment."""

    async def judge_actor_action(
        self,
        *,
        secret_phrase: str,
        action: str,
        round_id: str,
        lease_id: str,
    ) -> JudgeVerdict:
        """Return a rule judgment for an actor action."""


class MalformedJudgeResponseError(ValueError):
    """Raised when a judge implementation returns an invalid response."""


class DeterministicFakeJudge:
    """Deterministic judge for tests and local demos."""

    def __init__(
        self,
        *,
        guess_matches: dict[str, bool] | None = None,
        action_decisions: dict[str, str] | None = None,
        delay_seconds: float = 0.0,
        malformed: bool = False,
    ) -> None:
        self._guess_matches = {
            normalize_prompt_text(key): value for key, value in (guess_matches or {}).items()
        }
        self._action_decisions = dict(action_decisions or {})
        self._delay_seconds = delay_seconds
        self._malformed = malformed

    async def judge_guess(
        self,
        *,
        secret_phrase: str,
        guess: str,
        round_id: str,
        lease_id: str,
    ) -> JudgeVerdict:
        del round_id, lease_id
        if self._delay_seconds:
            await asyncio.sleep(self._delay_seconds)
        if self._malformed:
            raise MalformedJudgeResponseError("malformed judge response")
        normalized_guess = normalize_prompt_text(guess)
        normalized_secret = normalize_prompt_text(secret_phrase)
        matched = self._guess_matches.get(normalized_guess, normalized_guess == normalized_secret)
        return JudgeVerdict(
            decision="accept_guess" if matched else "reject_guess",
            confidence=1.0,
            reason_code="deterministic_match" if matched else "deterministic_reject",
            matched_phrase=matched,
        )

    async def judge_actor_action(
        self,
        *,
        secret_phrase: str,
        action: str,
        round_id: str,
        lease_id: str,
    ) -> JudgeVerdict:
        del secret_phrase, round_id, lease_id
        if self._delay_seconds:
            await asyncio.sleep(self._delay_seconds)
        if self._malformed:
            raise MalformedJudgeResponseError("malformed judge response")
        decision = self._action_decisions.get(action, "accept")
        violations: tuple[str, ...] = ()
        reason_code = "deterministic_accept"
        if decision == "rule_warning":
            violations = ("rule_warning",)
            reason_code = "deterministic_rule_warning"
        elif decision == "disqualify":
            violations = ("answer_leak",)
            reason_code = "deterministic_disqualify"
        return JudgeVerdict(
            decision=decision,
            confidence=1.0,
            reason_code=reason_code,
            rule_violations=violations,
        )


async def judged_with_timeout(
    call,
    *,
    timeout_seconds: float,
) -> JudgeVerdict:
    """Run one judge call and normalize timeout/malformed failures."""

    try:
        verdict = await asyncio.wait_for(call, timeout=timeout_seconds)
    except (TimeoutError, asyncio.TimeoutError, MalformedJudgeResponseError):
        return JudgeVerdict(
            decision="judge_unavailable",
            confidence=0.0,
            reason_code="judge_unavailable",
        )
    if not isinstance(verdict, JudgeVerdict):
        return JudgeVerdict(
            decision="judge_unavailable",
            confidence=0.0,
            reason_code="judge_unavailable",
        )
    if verdict.confidence < 0.0 or verdict.confidence > 1.0 or not verdict.decision:
        return JudgeVerdict(
            decision="judge_unavailable",
            confidence=0.0,
            reason_code="judge_unavailable",
        )
    return verdict
