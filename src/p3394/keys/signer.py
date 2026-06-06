"""``KeySigner`` ABC and concrete implementations.

# Plan: plan/phase-13-asymmetric-keys.md §X "Hardware-backed signing roadmap"

The signer interface is alg-pluggable: ``sign(claims_bytes) -> bytes`` takes raw
bytes and returns the raw signature bytes.  The caller never holds private key
bytes (only the concrete backend implementation does).

A future ``secret_backend: tpm`` value slots in by implementing ``KeySigner`` and
adding it to ``build_signer()`` without changing any call site.

Phase 13 ships two concrete backends:
  - ``Ed25519Signer``   — loads the private key via the store's secret-backend
                          abstraction (keyring / sealed-file / file).
  - A TPM/hardware seam is intentionally reserved; the interface is already right.

Note: this module only exposes the signer interface.  JWT assembly (claims,
header, signature encoding) lives in the outbound authenticator (Phase 13 item 3).
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from p3394.keys.errors import KeysBackendError
from p3394.keys.index import KeyRecord

__all__ = [
    "KeySigner",
    "Ed25519Signer",
    "build_signer",
]


class KeySigner(ABC):
    """Abstract key signer — alg-pluggable, caller never holds private bytes.

    A future hardware-backed implementation (TPM / YubiKey / Secure Enclave)
    slots in by subclassing this and adding a branch to ``build_signer()``.

    The interface deliberately returns a signature (not a key) so that the
    private key never needs to leave the backend.
    """

    @property
    @abstractmethod
    def kid(self) -> str:
        """Key identifier (ULID string)."""

    @property
    @abstractmethod
    def alg(self) -> str:
        """Algorithm identifier (e.g. ``"EdDSA"``)."""

    @property
    @abstractmethod
    def public_pem(self) -> bytes:
        """Public key in PEM format (SubjectPublicKeyInfo)."""

    @abstractmethod
    def sign(self, data: bytes) -> bytes:
        """Sign *data* and return the raw signature bytes.

        Args:
            data: The bytes to sign.  For JWTs this is the ASCII-encoded
                  ``header.payload`` string.

        Returns:
            Raw signature bytes.  The caller is responsible for encoding
            (e.g. base64url) as required by the wire format.
        """


class Ed25519Signer(KeySigner):
    """Ed25519 signer backed by an ``Ed25519PrivateKey`` instance.

    The private key is resolved once at construction time via the store's
    secret-backend abstraction.  The key object stays in memory for the
    lifetime of this signer instance; callers should not cache signers
    across key rotations.
    """

    def __init__(self, record: KeyRecord, private_key: Ed25519PrivateKey) -> None:
        """Construct from a loaded *record* and an already-resolved *private_key*.

        Use ``build_signer(record)`` to load the key and construct in one call.
        """
        self._record = record
        self._private_key = private_key
        # Compute and cache the public PEM bytes at construction time.
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        self._public_pem = private_key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )

    @property
    def kid(self) -> str:
        return self._record.kid

    @property
    def alg(self) -> str:
        return self._record.alg

    @property
    def public_pem(self) -> bytes:
        return self._public_pem

    def sign(self, data: bytes) -> bytes:
        """Sign *data* with Ed25519 and return the raw 64-byte signature.

        Args:
            data: Bytes to sign.

        Returns:
            64-byte Ed25519 signature.
        """
        return self._private_key.sign(data)


def build_signer(record: KeyRecord) -> KeySigner:
    """Load the private key for *record* and return the appropriate ``KeySigner``.

    This is the single dispatch point for secret backends.  Adding a new backend
    (e.g. ``"tpm"``) only requires adding a branch here; all call sites remain
    unchanged.

    Args:
        record: The ``KeyRecord`` describing the key to load.

    Returns:
        A concrete ``KeySigner`` instance ready to sign.

    Raises:
        KeysBackendError: If the backend cannot supply the private key.
    """
    from p3394.keys.store import _resolve_private_key

    if record.alg == "EdDSA":
        try:
            private_key = _resolve_private_key(record)
        except Exception as exc:
            raise KeysBackendError(
                f"Failed to resolve private key for kid={record.kid!r} "
                f"via backend={record.secret_backend!r}: {exc}"
            ) from exc
        return Ed25519Signer(record, private_key)

    raise KeysBackendError(
        f"Unsupported algorithm '{record.alg}'; only 'EdDSA' is supported in Phase 13."
    )
