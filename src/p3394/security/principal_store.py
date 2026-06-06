"""File-backed principal mapping registry for the OpenAPI server.

# Plan: plan/phase-m-auth-uplift.md §"Server-side uplift" §1
# Plan: plan/phase-13-asymmetric-keys.md §"Federated trust via principal-registry extension"

Maps ``channel_unique_id`` (JWT ``sub``, API-key id, mTLS cert subject DN, OS
user) to ``ServicePrincipal(person, org, role)``.

## On-disk format

YAML file at ``~/.p3394/principals.yaml`` (or ``P3394_PRINCIPALS_FILE`` env
var), mode 0600, structured as:

```yaml
principals:
  - channel_unique_id: "alice@example.com"
    principal:
      person: alice
      org: example.com
      role: service
    metadata:
      issuer: https://idp.example.com
    source: jwt-import

  - channel_unique_id: "agent-b-public"
    principal:
      person: operator-b@example.com
      org: org-b
      role: operator
    federated_trust:
      issuer: agent-b-public
      jwks_url: https://b.example.com/.well-known/jwks.json
      jwks_pin_sha256: <hex>
      allowed_algorithms: [EdDSA]
      accepted_audiences:
        - agent-a-public
    source: federated
```

The top-level ``principals:`` key allows future top-level fields (e.g.
``version:``) without breaking existing files.

## Load strategy — load-once-at-startup

The file is read once when ``FilePrincipalMappingRegistry`` is constructed.
Rationale: the load path is synchronous, I/O in the hot per-request lookup
loop is undesirable, and production deployments restart the server to pick up
configuration changes (the same pattern as the manifest file itself). This
choice is documented here so operators know to restart after editing the file.

## Glob matching

Not used in this module. ``RelationshipRule`` uses ``fnmatch``; here every
lookup is an exact ``channel_unique_id`` match.

## Error codes

  PRINCIPALS-FILE-MODE-LOOSE    File permissions are looser than 0600.
  PRINCIPALS-FILE-PARSE-FAIL    YAML parse error or schema validation failure.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from p3394.logging import AUTH, get_logger
from p3394.security.file_mode import FileModeError, check_file_mode, write_mode_600
from p3394.umf import ServicePrincipal

__all__ = [
    "FederatedTrust",
    "FilePrincipalMappingRegistry",
    "PrincipalEntry",
    "PrincipalStoreError",
    "principals_file",
]

_LOG = get_logger(AUTH)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class PrincipalStoreError(Exception):
    """Base class for principal-store I/O errors.

    ``code`` is the domain-specific error code (e.g.
    ``PRINCIPALS-FILE-MODE-LOOSE``). ``message`` is a self-describing
    operator-facing string naming what failed and what to do.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


class FederatedTrust(BaseModel):
    """Federated-trust material for a peer principal entry.

    When present on a ``PrincipalEntry``, this block supplies the inbound-side
    verification context for a peer that signs self-issued JWTs via
    ``private_key_jwt`` auth.

    Fields:
        issuer:              JWT ``iss`` claim we accept from this peer.
                             If omitted at the wire, callers must supply the
                             ``channel_unique_id`` value (the Phase 13 identity
                             convention: ``iss = channel_id``).
        jwks_url:            HTTPS URL of the peer's JWKS endpoint.
        jwks_pin_sha256:     REQUIRED SHA-256 hex digest of the expected JWKS
                             document.  Absent ``federated_trust`` sections are
                             ignored; present sections without a pin are
                             rejected at construction time (FEDERATED-PIN-REQUIRED).
        allowed_algorithms:  Algorithm allowlist for this peer specifically —
                             narrows the global allowlist.  Defaults to
                             ``["EdDSA"]``.
        accepted_audiences:  Which of OUR channel-ids this peer is allowed to
                             call.  MUST be non-empty when present; an empty list
                             is rejected at construction time
                             (FEDERATED-AUDIENCES-EMPTY).

    Plan: plan/phase-13-asymmetric-keys.md §"Federated trust via principal-registry extension".
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    issuer: str | None = Field(
        default=None,
        description=(
            "JWT 'iss' claim this peer asserts.  When None the verifier uses "
            "the parent entry's channel_unique_id as the effective issuer "
            "(Phase 13 identity convention: iss = channel_id)."
        ),
    )
    jwks_url: str = Field(
        description="HTTPS URL of the peer's JWKS endpoint for key discovery."
    )
    jwks_pin_sha256: str = Field(
        description=(
            "SHA-256 hex digest of the expected JWKS document (document-hash pin). "
            "REQUIRED — a federated_trust block without a pin is rejected at "
            "construction time (FEDERATED-PIN-REQUIRED)."
        ),
    )
    allowed_algorithms: list[str] = Field(
        default_factory=lambda: ["EdDSA"],
        description=(
            "Algorithm allowlist for this peer — narrows the global allowlist. "
            "Default ['EdDSA'].  'none' is unconditionally rejected."
        ),
    )
    accepted_audiences: list[str] = Field(
        description=(
            "Which of OUR channel-ids this peer is permitted to call.  "
            "MUST be non-empty (FEDERATED-AUDIENCES-EMPTY)."
        ),
    )

    @field_validator("jwks_pin_sha256", mode="after")
    @classmethod
    def _pin_non_empty(cls, v: str) -> str:
        """FEDERATED-PIN-REQUIRED: jwks_pin_sha256 must be a non-empty string."""
        if not v.strip():
            raise ValueError(
                "FEDERATED-PIN-REQUIRED: federated_trust.jwks_pin_sha256 must be a "
                "non-empty hex string.  A federated_trust block without a JWKS pin "
                "degrades trust to 'whoever owns the DNS name' — set the pin."
            )
        return v.strip().lower()

    @field_validator("allowed_algorithms", mode="after")
    @classmethod
    def _algorithms_no_none(cls, v: list[str]) -> list[str]:
        """'none' must never appear in the per-peer algorithm allowlist."""
        if any(a.lower() == "none" for a in v):
            raise ValueError(
                "FEDERATED-ALG-NONE-FORBIDDEN: 'none' MUST NOT appear in "
                "federated_trust.allowed_algorithms.  Remove 'none' from the list."
            )
        return v

    @model_validator(mode="after")
    def _audiences_non_empty(self) -> FederatedTrust:
        """FEDERATED-AUDIENCES-EMPTY: accepted_audiences must be non-empty."""
        if not self.accepted_audiences:
            raise ValueError(
                "FEDERATED-AUDIENCES-EMPTY: federated_trust.accepted_audiences must "
                "contain at least one channel-id.  An empty list means no inbound "
                "call from this peer would ever be accepted."
            )
        return self

    def effective_issuer(self, channel_unique_id: str) -> str:
        """Return the effective JWT ``iss`` value for this peer.

        When ``issuer`` is explicitly set, return it.  Otherwise fall back to
        ``channel_unique_id`` (the Phase 13 identity convention).
        """
        return self.issuer if self.issuer is not None else channel_unique_id


class PrincipalEntry(BaseModel):
    """One entry in the principal store.

    ``channel_unique_id`` is the key: the value produced by the channel's
    ``extract_channel_unique_id`` hook (JWT ``sub``, API-key id, mTLS
    subject DN, OS user name, etc.).

    ``principal`` is the ``ServicePrincipal(person, org, role)`` tuple that
    the server stamps on inbound messages from this caller.

    ``metadata`` is a free-form dict for operator notes (e.g. issuer URL,
    expiry hint).  Never used by the runtime; purely informational.

    ``source`` records how the entry was created for audit purposes.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    channel_unique_id: str = Field(description="Value produced by the channel's unique-id hook.")
    principal: ServicePrincipal
    metadata: dict[str, str] = Field(
        default_factory=dict,
        description="Free-form operator notes (issuer, expiry hint, etc.).",
    )
    source: Literal["manual", "jwt-import", "cert-import", "federated"] = Field(
        default="manual",
        description="How the entry was created — for audit.",
    )
    federated_trust: FederatedTrust | None = Field(
        default=None,
        description=(
            "Federated-trust material for a peer that signs self-issued JWTs via "
            "private_key_jwt.  When present, the peer's JWKS is fetched and pinned; "
            "inbound JWTs from this peer are verified against the pinned keyset.  "
            "Absent for non-federated entries (the default).  "
            "Phase 13: plan/phase-13-asymmetric-keys.md §6."
        ),
    )


class _PrincipalsFile(BaseModel):
    """Root YAML document shape.

    Wraps the list under a ``principals:`` key so future top-level fields
    (e.g. ``version:``) can be added without breaking existing files.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    principals: list[PrincipalEntry] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# File path resolution
# ---------------------------------------------------------------------------


def principals_file() -> Path:
    """Return the path to the principals YAML file.

    Resolution order:
      1. ``P3394_PRINCIPALS_FILE`` env var — used by tests and CI.
      2. ``~/.p3394/principals.yaml`` — user-scoped default.
    """
    env_override = os.environ.get("P3394_PRINCIPALS_FILE")
    if env_override:
        return Path(env_override).expanduser().resolve()
    return Path.home() / ".p3394" / "principals.yaml"


# ---------------------------------------------------------------------------
# Low-level I/O helpers
# ---------------------------------------------------------------------------


def _load_raw(path: Path) -> _PrincipalsFile:
    """Read and validate *path* as a ``_PrincipalsFile``.

    Raises:
        FileModeError:       If the file's permissions are looser than 0600.
        PrincipalStoreError: On YAML parse or schema validation failure.
    """
    check_file_mode(path, error_code="PRINCIPALS-FILE-MODE-LOOSE")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PrincipalStoreError(
            "PRINCIPALS-FILE-PARSE-FAIL",
            f"PRINCIPALS-FILE-PARSE-FAIL: cannot parse {path}: {exc}. "
            "The file may be corrupted. Check YAML syntax and try again.",
        ) from exc
    if raw is None:
        raw = {}
    try:
        return _PrincipalsFile.model_validate(raw)
    except Exception as exc:
        raise PrincipalStoreError(
            "PRINCIPALS-FILE-PARSE-FAIL",
            f"PRINCIPALS-FILE-PARSE-FAIL: schema validation failed for {path}: {exc}. "
            "Ensure the file matches the expected principals YAML structure.",
        ) from exc


def _save_raw(path: Path, doc: _PrincipalsFile) -> None:
    """Write *doc* to *path* at mode 0600 atomically."""
    content = yaml.dump(
        doc.model_dump(mode="json", exclude_none=True),
        default_flow_style=False,
        allow_unicode=True,
        sort_keys=True,
    )
    write_mode_600(path, content)


# ---------------------------------------------------------------------------
# Public store helpers (used by the CLI)
# ---------------------------------------------------------------------------


def add_entry(entry: PrincipalEntry, *, path: Path | None = None) -> None:
    """Append *entry* to the store.

    If an entry with the same ``channel_unique_id`` already exists, raises
    ``PrincipalStoreError`` with code ``PRINCIPALS-DUPLICATE-ID``.

    The file is created (mode 0600) if it does not yet exist.

    Args:
        entry: The entry to add.
        path:  Override the file path (for tests; default: ``principals_file()``).
    """
    p = path or principals_file()
    doc = _load_raw(p) if p.exists() else _PrincipalsFile()

    for existing in doc.principals:
        if existing.channel_unique_id == entry.channel_unique_id:
            raise PrincipalStoreError(
                "PRINCIPALS-DUPLICATE-ID",
                f"PRINCIPALS-DUPLICATE-ID: an entry for '{entry.channel_unique_id}' "
                f"already exists in {p}. Use 'fone principals edit' to update it.",
            )
    doc.principals.append(entry)
    _save_raw(p, doc)


def update_entry(entry: PrincipalEntry, *, path: Path | None = None) -> None:
    """Replace the existing entry for *entry.channel_unique_id*.

    Raises ``PrincipalStoreError`` with ``PRINCIPALS-NOT-FOUND`` if no
    matching entry exists.

    Args:
        entry: The updated entry (matched by ``channel_unique_id``).
        path:  Override the file path.
    """
    p = path or principals_file()
    if not p.exists():
        raise PrincipalStoreError(
            "PRINCIPALS-NOT-FOUND",
            f"PRINCIPALS-NOT-FOUND: no entry for '{entry.channel_unique_id}' in {p}. "
            "Use 'fone principals add' to create it.",
        )
    doc = _load_raw(p)
    new_list: list[PrincipalEntry] = []
    found = False
    for existing in doc.principals:
        if existing.channel_unique_id == entry.channel_unique_id:
            new_list.append(entry)
            found = True
        else:
            new_list.append(existing)
    if not found:
        raise PrincipalStoreError(
            "PRINCIPALS-NOT-FOUND",
            f"PRINCIPALS-NOT-FOUND: no entry for '{entry.channel_unique_id}' in {p}. "
            "Use 'fone principals add' to create it.",
        )
    doc = _PrincipalsFile(principals=new_list)
    _save_raw(p, doc)


def remove_entry(channel_unique_id: str, *, path: Path | None = None) -> None:
    """Remove the entry with *channel_unique_id* from the store.

    Raises ``PrincipalStoreError`` with ``PRINCIPALS-NOT-FOUND`` if the id
    is not present.

    Args:
        channel_unique_id: The id to remove.
        path:              Override the file path.
    """
    p = path or principals_file()
    if not p.exists():
        raise PrincipalStoreError(
            "PRINCIPALS-NOT-FOUND",
            f"PRINCIPALS-NOT-FOUND: no entry for '{channel_unique_id}' in {p}.",
        )
    doc = _load_raw(p)
    new_list = [e for e in doc.principals if e.channel_unique_id != channel_unique_id]
    if len(new_list) == len(doc.principals):
        raise PrincipalStoreError(
            "PRINCIPALS-NOT-FOUND",
            f"PRINCIPALS-NOT-FOUND: no entry for '{channel_unique_id}' in {p}.",
        )
    doc = _PrincipalsFile(principals=new_list)
    _save_raw(p, doc)


def get_entry(channel_unique_id: str, *, path: Path | None = None) -> PrincipalEntry | None:
    """Return the entry for *channel_unique_id*, or ``None`` if not found.

    Args:
        channel_unique_id: The id to look up.
        path:              Override the file path.
    """
    p = path or principals_file()
    if not p.exists():
        return None
    doc = _load_raw(p)
    for entry in doc.principals:
        if entry.channel_unique_id == channel_unique_id:
            return entry
    return None


def list_entries(*, path: Path | None = None) -> list[PrincipalEntry]:
    """Return all entries in the store (empty list if the file is absent).

    Args:
        path: Override the file path.
    """
    p = path or principals_file()
    if not p.exists():
        return []
    doc = _load_raw(p)
    return list(doc.principals)


def find_by_principal(
    person: str,
    org: str,
    role: str,
    *,
    path: Path | None = None,
) -> list[PrincipalEntry]:
    """Return all entries whose ``principal`` matches ``(person, org, role)``.

    All three fields must match exactly (same-party semantics per TOK-006).

    Args:
        person: The person component to match.
        org:    The org component to match.
        role:   The role component to match.
        path:   Override the file path.
    """
    return [
        e
        for e in list_entries(path=path)
        if e.principal.person == person and e.principal.org == org and e.principal.role == role
    ]


# ---------------------------------------------------------------------------
# FilePrincipalMappingRegistry — runtime class implementing the Protocol
# ---------------------------------------------------------------------------


class FilePrincipalMappingRegistry:
    """File-backed ``PrincipalMappingRegistry`` for non-dev server deployments.

    Loads ``~/.p3394/principals.yaml`` (or ``P3394_PRINCIPALS_FILE``) at
    construction time into an in-memory dict and serves lookups from there.

    **Load-once-at-startup**: the file is not watched for changes after
    construction. Restart the server to pick up edits. This matches the same
    lifecycle as the manifest file.

    When the file is absent, the registry is constructed with zero entries and
    a WARNING is logged. Step 6 will turn the absent-file case into a startup
    abort; here we just warn so this module does not pre-implement Step 6
    policy decisions.

    Conforms to the ``PrincipalMappingRegistry`` Protocol defined in
    ``p3394.adapters.protocols``.

    Args:
        path: Override the file path (for tests; default: ``principals_file()``).
    """

    def __init__(self, *, path: Path | None = None) -> None:
        self._path = path or principals_file()
        self._index: dict[str, ServicePrincipal] = {}
        self._count = 0
        self._source_path = self._path
        self._load()

    def _load(self) -> None:
        """Load the principals file and build the in-memory index."""
        p = self._path
        if not p.exists():
            _LOG.warning(
                "principals: file=%s is absent — registry has 0 entries. "
                "Run 'fone principals add' to populate it.",
                p,
            )
            return
        try:
            entries = list_entries(path=p)
        except (FileModeError, PrincipalStoreError) as exc:
            # Surface the error code in the log so operators can act.
            code = getattr(exc, "code", "PRINCIPALS-LOAD-FAIL")
            _LOG.error(
                "principals: %s — %s",
                code,
                exc,
            )
            # Re-raise so the caller (serve_cmd) can decide whether to abort.
            raise
        for entry in entries:
            self._index[entry.channel_unique_id] = entry.principal
        self._count = len(entries)
        _LOG.info(
            "principals: file=%s entries=%d",
            p,
            self._count,
        )

    @property
    def entry_count(self) -> int:
        """Number of entries loaded from the file."""
        return self._count

    @property
    def source_path(self) -> Path:
        """The file path that was loaded."""
        return self._source_path

    def lookup(
        self,
        channel_unique_id: str,
        *,
        channel_kind: str,
        principal_source: str,
    ) -> ServicePrincipal | None:
        """Return the ``ServicePrincipal`` for *channel_unique_id*, or ``None``.

        Lookup is an O(1) dict access against the in-memory index built at
        construction time.

        Args:
            channel_unique_id: The id produced by the channel's unique-id hook.
            channel_kind:      Ignored (stored for interface parity only).
            principal_source:  Ignored (stored for interface parity only).

        Returns:
            The matching ``ServicePrincipal``, or ``None`` if not found.
        """
        del channel_kind, principal_source
        return self._index.get(channel_unique_id)


# ---------------------------------------------------------------------------
# stdout helpers (shared between CLI and tests)
# ---------------------------------------------------------------------------


def _log_startup_info(registry: FilePrincipalMappingRegistry) -> None:  # pragma: no cover
    """Emit the server-startup principal-source log line (called from serve_cmd)."""
    print(
        f"principals: file={registry.source_path} entries={registry.entry_count}",
        file=sys.stderr,
    )
