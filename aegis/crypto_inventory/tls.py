"""Explicit, read-only TLS endpoint handshake assessment.

Connects only to the hostname supplied by the operator. No scanning or probing of ranges.
Operator CLI use only: do not expose this behind an unauthenticated network API without an
explicit host allowlist, since it performs an outbound connection to the supplied host.
"""
from __future__ import annotations
import ipaddress
import socket
import ssl
from typing import Any

def _reject_link_local(host: str, port: int) -> None:
    """Refuse link-local targets (cloud metadata endpoints) before any connection is made."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return  # let create_connection surface the DNS error
    for info in infos:
        address = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
        if address.is_link_local:
            raise ValueError("refusing to connect to a link-local address")

def assess_tls_endpoint(host: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    if not host or any(ch in host for ch in "/\\\r\n"):
        raise ValueError("provide a hostname only, without URL path")
    if not 1 <= port <= 65535 or not 0.1 <= timeout <= 30:
        raise ValueError("port must be 1..65535 and timeout 0.1..30 seconds")
    _reject_link_local(host, port)
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as conn:
            cipher = conn.cipher()
            cert = conn.getpeercert()
            return {
                "host": host,
                "port": port,
                "tls_version": conn.version(),
                "cipher": {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]} if cipher else None,
                "certificate": {
                    "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"),
                    "not_after": cert.get("notAfter"),
                    "subject_alt_names": cert.get("subjectAltName", []),
                },
                "assessment": {
                    "quantum_note": "Classical TLS certificate authentication and key exchange may be quantum-vulnerable; negotiated group/signature details require deeper handshake telemetry.",
                    "status": "initial handshake observation; not a complete TLS configuration audit",
                },
            }
