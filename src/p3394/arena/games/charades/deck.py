"""Built-in prompt deck and prompt hashing helpers."""

from __future__ import annotations

import hashlib
import re

from pydantic import BaseModel, ConfigDict, Field

_PROMPT_HASH_DOMAIN = "p3394.charades.prompt.v1"
_NORMALIZE_RE = re.compile(r"[^a-z0-9]+")


class PromptCard(BaseModel):
    """One prompt card from a Charades prompt deck."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    prompt_id: str = Field(min_length=1)
    phrase: str = Field(min_length=1)
    category: str = Field(default="general", min_length=1)
    difficulty: str = Field(default="medium", min_length=1)


DEFAULT_PROMPT_DECK: tuple[PromptCard, ...] = (
    PromptCard(prompt_id="prompt:moonwalk", phrase="moonwalk", category="action"),
    PromptCard(prompt_id="prompt:making-pizza", phrase="making pizza", category="action"),
    PromptCard(prompt_id="prompt:lost-keys", phrase="lost keys", category="situation"),
    PromptCard(prompt_id="prompt:brushing-teeth", phrase="brushing teeth", category="action"),
)


def normalize_prompt_text(value: str) -> str:
    """Normalize prompt text for exact-match checks and stable hashes."""

    return _NORMALIZE_RE.sub(" ", value.strip().lower()).strip()


def prompt_hash(phrase: str) -> str:
    """Return the stable non-secret prompt hash stored in Charades state."""

    normalized = normalize_prompt_text(phrase)
    digest = hashlib.sha256(f"{_PROMPT_HASH_DOMAIN}\0{normalized}".encode()).hexdigest()
    return f"sha256:{digest}"

