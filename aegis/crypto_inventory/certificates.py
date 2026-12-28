"""Read-only X.509 certificate metadata extraction.

Only public certificate metadata is parsed, retained and returned. A file carrying a
certificate extension that actually contains private-key material fails to parse and
is skipped without its content being echoed. Requires the optional cryptography package.
"""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CERT_SUFFIXES = {".pem", ".crt", ".cer", ".der"}
MAX_CERT_BYTES = 2_000_000

class CertificateDependencyError(RuntimeError):
    """The optional cryptography package is required for certificate metadata parsing."""

def _cryptography_available() -> bool:
    try:
        import cryptography.x509  # noqa: F401
        return True
    except ImportError:
        return False

def inspect_certificate(path: str | Path) -> dict[str, Any]:
    """Return metadata for one PEM/DER X.509 certificate; never return key material."""
    source = Path(path).expanduser()
    if not source.is_file():
        raise FileNotFoundError(source)
    if source.stat().st_size > MAX_CERT_BYTES:
        raise ValueError("certificate file exceeds the 2 MB safety limit")
    raw = source.read_bytes()
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa
    except ImportError as exc:
        raise CertificateDependencyError(
            "Install optional dependency: pip install 'cryptography>=42'") from exc
    try:
        cert = x509.load_pem_x509_certificate(raw) if b"-----BEGIN CERTIFICATE-----" in raw else x509.load_der_x509_certificate(raw)
    except ValueError as exc:
        raise ValueError(f"not a supported PEM/DER X.509 certificate: {source.name}") from exc

    public_key = cert.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        algorithm, size, vulnerable = "RSA", public_key.key_size, True
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        algorithm, size, vulnerable = f"EC-{public_key.curve.name}", public_key.key_size, True
    elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        algorithm, size, vulnerable = type(public_key).__name__.replace("PublicKey", "").upper(), None, True
    else:
        algorithm, size, vulnerable = type(public_key).__name__, None, None

    now = datetime.now(timezone.utc)
    not_before = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=timezone.utc)
    return {
        "type": "certificate",
        "file": source.name,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number": format(cert.serial_number, "x"),
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "public_key": {"algorithm": algorithm, "size_bits": size, "quantum_vulnerable_candidate": vulnerable},
        "validity": {"not_before": not_before.isoformat(), "not_after": not_after.isoformat(), "expired": not_after < now, "not_yet_valid": not_before > now},
        "signature_hash_algorithm": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None,
        "validation_status": "metadata-only; chain, revocation, hostname and runtime use not checked",
    }

def discover_certificates(target: str | Path) -> list[dict[str, Any]]:
    """Inspect certificate files under a directory, skipping private-key extensions."""
    root = Path(target).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(root)
    candidates = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in CERT_SUFFIXES)
    candidates = [candidate for candidate in candidates
                  if candidate.suffix.lower() in CERT_SUFFIXES and candidate.stat().st_size <= MAX_CERT_BYTES]
    if candidates and not _cryptography_available():
        raise CertificateDependencyError(
            f"{len(candidates)} certificate file(s) found but the optional cryptography package is not "
            "installed; install with: pip install -e '.[crypto-inventory]'")
    results = []
    for candidate in candidates:
        try:
            results.append(inspect_certificate(candidate))
        except (ValueError, OSError):
            continue
    return results
