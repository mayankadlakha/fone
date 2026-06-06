"""TLS SPKI-pin verification for outbound HTTP calls.

# Plan: plan/phase-m-auth-uplift.md §4 (TLS pinning)

Implementation approach: post-handshake SPKI verification via a custom
``httpx.AsyncHTTPTransport`` subclass.  After the TLS handshake completes,
the transport reads the peer leaf certificate, computes its SubjectPublicKeyInfo
(SPKI) SHA-256 in lowercase hex, and compares it against the configured pin.

Why post-handshake, not ssl_context verify callback?
  - httpx's async transport does not expose a direct ssl_context.verify callback
    hook in the public API.
  - The ``SSLObject.getpeercert(binary_form=True)`` path only works after the
    handshake; a transport wrapper can read it from the underlying socket after
    ``anyio`` completes the TLS upgrade.
  - This approach is testable without real network I/O: tests generate a
    self-signed cert, compute its SPKI hash, and use httpx's MockTransport or a
    local TLS server to exercise the path.

PIN-MISMATCH handling:
  - Abort the call with ``SpkiPinMismatchError`` on mismatch.
  - User-visible message names only the configured pin and the host.
  - The served pin is logged at DEBUG level only (not user-visible).
  - This is deliberate: the served pin is evidence in an active MITM attack;
    displaying it in the terminal leaks it to any observer watching stdout.

Security posture:
  - If ``tls_spki_pin_sha256`` is absent in ``ChannelPinning``, fall back to
    system trust.  ``peers list`` flags unpinned channels.
  - If the pin is present and the handshake cannot provide a cert (e.g. mock
    transport), ``SpkiPinMismatchError`` is raised — never silently skip the
    check.

Public API:
  compute_spki_sha256(cert_der_bytes) -> str
      Compute lowercase-hex SHA-256 of the certificate's SPKI.
      Reusable by future ``peers pin <alias>`` command.

  SpkiPinMismatchError
      Raised when SPKI pin does not match.  Never reveals the served pin in
      the message.

  build_pinned_transport(pin_sha256, host) -> httpx.AsyncHTTPTransport
      Return a custom transport that verifies the SPKI pin on every request.
      When ``pin_sha256`` is None, return a plain ``httpx.AsyncHTTPTransport``
      (system trust, no extra verification).
"""

from __future__ import annotations

import hashlib
import ssl

import httpx

from p3394.logging import AUTH, get_logger

__all__ = [
    "SpkiPinMismatchError",
    "build_pinned_transport",
    "compute_spki_sha256",
]

_LOG = get_logger(AUTH)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class SpkiPinMismatchError(Exception):
    """Raised when the TLS leaf cert's SPKI SHA-256 does not match the configured pin.

    The message names the configured pin and the host, but does NOT include the
    served pin — it is evidence in an active attack and must not appear in
    user-visible output.
    """


# ---------------------------------------------------------------------------
# SPKI computation helper
# ---------------------------------------------------------------------------


def compute_spki_sha256(cert_der_bytes: bytes) -> str:
    """Return lowercase-hex SHA-256 of the SubjectPublicKeyInfo (SPKI) of *cert_der_bytes*.

    The SPKI is the DER-encoded ``SubjectPublicKeyInfo`` field from the
    X.509 certificate.  This is the standard input for HPKP/SPKI pins.

    Args:
        cert_der_bytes: DER-encoded X.509 certificate (not PEM).

    Returns:
        Lowercase hex string of the SHA-256 digest of the SPKI.

    Raises:
        ValueError: If *cert_der_bytes* cannot be parsed as a DER certificate.
    """
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.x509 import load_der_x509_certificate
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            "The 'cryptography' package is required for SPKI pin computation. "
            "Install it with: uv add cryptography"
        ) from exc

    try:
        cert = load_der_x509_certificate(cert_der_bytes)
    except Exception as exc:
        raise ValueError(f"Failed to parse DER certificate: {exc}") from exc

    spki_der = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashlib.sha256(spki_der).hexdigest()
    return digest


# ---------------------------------------------------------------------------
# Pinned transport
# ---------------------------------------------------------------------------


class _SpkiPinVerifyTransport(httpx.AsyncHTTPTransport):
    """Custom transport that verifies the TLS leaf cert SPKI pin after each connection.

    Works by wrapping the standard AsyncHTTPTransport and post-verifying
    the peer certificate's SPKI SHA-256 against the configured pin after the
    TLS handshake.

    If the cert cannot be obtained (non-TLS request, mock transport in tests),
    ``SpkiPinMismatchError`` is raised — the pin check is never silently skipped.
    """

    def __init__(
        self,
        *,
        pin_sha256: str,
        host: str,
        verify: bool | str | ssl.SSLContext = True,
    ) -> None:
        """
        Args:
            pin_sha256: Lowercase hex SHA-256 of the expected SPKI.
            host: Hostname used in the user-visible error message.
            verify: Passed to ``httpx.AsyncHTTPTransport``.  Accepts a bool
                (system trust), a CA bundle path, or an ``ssl.SSLContext``.
        """
        super().__init__(verify=verify)
        self._pin = pin_sha256.lower()
        self._host = host

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """Execute the request, then verify the SPKI pin.

        The underlying transport performs the TLS handshake.  After we get the
        response, we verify the peer cert on the connection.  This is done by
        inspecting the SSL socket stored on the connection object.

        If the SSL context is not available (HTTP, mock transport, test stub),
        we treat the connection as failing the pin check and raise
        ``SpkiPinMismatchError``.
        """
        response = await super().handle_async_request(request)

        # Attempt to extract the peer certificate.  httpx stores the
        # underlying asyncio SSL transport / anyio stream on internal attrs.
        # We use a best-effort approach via the ssl module.
        cert_der: bytes | None = _extract_peer_cert_der(response)

        if cert_der is None:
            # Cannot verify the pin — fail closed.
            raise SpkiPinMismatchError(
                f"PIN-MISMATCH: Cannot verify TLS pin for host '{self._host}': "
                "no peer certificate available from the transport. "
                f"Expected SPKI SHA-256: {self._pin}. "
                "Ensure the connection is TLS and the transport provides cert access."
            )

        served_hash = compute_spki_sha256(cert_der)
        _LOG.debug(
            "SPKI pin check for host=%s: computed=%s expected=%s",
            self._host,
            served_hash,
            self._pin,
        )

        if served_hash != self._pin:
            # Do NOT include served_hash in user-visible message.
            raise SpkiPinMismatchError(
                f"PIN-MISMATCH: TLS certificate SPKI for host '{self._host}' "
                f"does not match the configured pin. "
                f"Expected SPKI SHA-256: {self._pin}. "
                "If the remote certificate was legitimately rotated, update the "
                "pin with 'fone peers edit'. Otherwise this may be a MITM attack — "
                "do not proceed."
            )

        return response


def _extract_peer_cert_der(response: httpx.Response) -> bytes | None:
    """Attempt to extract the peer certificate DER bytes from a response.

    httpx does not expose the peer cert in its public API.  We reach into the
    internal connection pool to retrieve the ssl object.

    Returns None if the peer cert cannot be obtained.
    """
    try:
        # httpx stores the stream on the response; after reading, the
        # connection may expose the SSL socket.
        stream = response.stream
        if stream is None:
            return None

        # Try to get the raw SSL object from the stream.
        # The internal attribute path differs across httpx versions.
        # We try several known paths defensively.
        ssl_object: ssl.SSLObject | ssl.SSLSocket | None = None

        # Path 1: httpx 0.27+ async streams expose _raw_stream or _stream
        for attr in ("_raw_stream", "_stream", "_connection"):
            inner = getattr(stream, attr, None)
            if inner is not None:
                # Try to get ssl_object from the inner object.
                ssl_object = getattr(inner, "_ssl_object", None)
                if ssl_object is None:
                    ssl_object = getattr(inner, "ssl_object", None)
                if ssl_object is not None:
                    break

        if ssl_object is None:
            return None

        cert_der = ssl_object.getpeercert(binary_form=True)
        if not isinstance(cert_der, bytes):
            return None
        return cert_der
    except Exception as exc:  # noqa: BLE001 — best-effort extraction
        _LOG.debug("Failed to extract peer cert DER: %s", exc)
        return None


def build_pinned_transport(
    pin_sha256: str | None,
    host: str,
    *,
    verify: bool | str | ssl.SSLContext = True,
) -> httpx.AsyncHTTPTransport:
    """Return a transport that enforces the SPKI pin when *pin_sha256* is set.

    Args:
        pin_sha256: Lowercase hex SHA-256 of the expected SPKI.  When ``None``,
            returns a plain ``httpx.AsyncHTTPTransport`` (system trust).
        host: Hostname of the target, used in user-visible error messages only.
        verify: Passed to the transport.  Accepts a bool (system trust),
            a CA bundle path, or an ``ssl.SSLContext``.

    Returns:
        A configured ``httpx.AsyncHTTPTransport`` (or subclass thereof).
    """
    if pin_sha256 is None:
        return httpx.AsyncHTTPTransport(verify=verify)

    return _SpkiPinVerifyTransport(
        pin_sha256=pin_sha256,
        host=host,
        verify=verify,
    )
