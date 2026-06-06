"""Pydantic models for the per-channel key index (index.yaml).

# Plan: plan/phase-13-asymmetric-keys.md §1 "Key storage location and shape"

``KeyRecord`` is a single key entry in the index.
``KeyIndex`` is the full per-channel index (``channel_id`` + ``keys`` list).

Status state machine (enforced by the store layer, not here):

    [generate]    -->  pending        (or active if first key in channel)
    [rotate]      -->  pending → active; active → retiring; retiring → retired
    [revoke]      -->  any → revoked

Fields:
  kid            ULID string — monotonically increasing, unique, no PII.
  alg            Algorithm identifier (currently only "EdDSA").
  status         One of the five status values.
  created_at     UTC ISO-8601 timestamp.
  not_before     Same as created_at (no distinct nbf per phase decision).
  not_after      Optional hint; not enforced — rotation is operator-driven.
  secret_backend One of "keyring", "sealed-file", "file".
  secret_ref     Opaque reference to the private key in the chosen backend.
  public_pem_path  Relative path from the channel directory to the .public file.
  revocation_reason  Set when status == "revoked".
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "KeyRecord",
    "KeyIndex",
    "KeyStatus",
    "KeyAlg",
    "SecretBackend",
]

# ---------------------------------------------------------------------------
# Type aliases
# ---------------------------------------------------------------------------

KeyStatus = Literal["pending", "active", "retiring", "retired", "revoked"]
KeyAlg = Literal["EdDSA"]
SecretBackend = Literal["keyring", "sealed-file", "file"]

# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


class KeyRecord(BaseModel):
    """A single key entry in the per-channel index.

    ``secret_ref`` is an opaque reference; the private key bytes are never
    stored directly in the index file.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    kid: str = Field(description="ULID — monotonically increasing, unique, no PII.")
    alg: KeyAlg = Field(default="EdDSA", description="Signing algorithm.")
    status: KeyStatus = Field(description="Key lifecycle status.")
    created_at: datetime = Field(description="UTC timestamp of key creation.")
    not_before: datetime = Field(
        description="Key validity start (same as created_at; no distinct nbf in Phase 13)."
    )
    not_after: datetime | None = Field(
        default=None,
        description="Operator-supplied hint for rotation reminder; not enforced.",
    )
    secret_backend: SecretBackend = Field(
        description="Backend that holds the private key."
    )
    secret_ref: str = Field(
        description=(
            "Opaque reference to the private key in the chosen backend. "
            "Schemes: keyring://p3394/keys/<channel-id>/<kid>, "
            "sealed-file:/abs/path, file:<kid>.ed25519"
        )
    )
    public_pem_path: str = Field(
        description=(
            "Relative path from the channel directory to the public key PEM file "
            "(e.g. '01HXX...kid.public')."
        )
    )
    revocation_reason: str | None = Field(
        default=None,
        description="Human-readable reason set when status == 'revoked'.",
    )


class KeyIndex(BaseModel):
    """Per-channel key index — the full contents of a channel's index.yaml.

    ``channel_id`` MUST equal ``manifest.channels[*].id`` for the channel
    this index belongs to.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    channel_id: str = Field(description="MUST equal manifest.channels[*].id.")
    keys: list[KeyRecord] = Field(default_factory=list)
