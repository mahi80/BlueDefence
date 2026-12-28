"""Read-only source/config cryptographic inventory (CBOM) scanner."""
from __future__ import annotations
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 2_000_000
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".tox", "dist", "build"}
SKIP_NAMES = {"id_rsa", "id_ed25519", "known_hosts", "authorized_keys"}
TEXT_SUFFIXES = {".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".kt", ".go", ".rs", ".c", ".h", ".cpp", ".cs", ".rb", ".php", ".yaml", ".yml", ".json", ".toml", ".ini", ".conf", ".cfg", ".properties", ".xml", ".tf", ".tfvars", ".md", ".sh"}

ALGORITHMS = (
    ("RSA", "public-key-encryption/signature", True, re.compile(r"(?<![A-Za-z0-9])RSA(?:[-_ ]?(?:2048|3072|4096|PSS|OAEP))?(?![A-Za-z0-9])", re.I)),
    ("ECDSA", "digital-signature", True, re.compile(r"(?<![A-Za-z0-9])ECDSA(?![A-Za-z0-9])|\bsecp(?:256r1|384r1|521r1)\b|\bprime256v1\b", re.I)),
    ("ECDH", "key-agreement", True, re.compile(r"(?<![A-Za-z0-9])ECDH(?:E)?(?![A-Za-z0-9])|\bx25519\b|\bx448\b", re.I)),
    ("DSA", "digital-signature", True, re.compile(r"(?<!ML[-_])(?<!SLH[-_])(?<![A-Za-z0-9])DSA(?![A-Za-z0-9])", re.I)),
    ("DH", "key-agreement", True, re.compile(r"\b(?:Diffie[- ]Hellman|DHE|FFDHE)\b", re.I)),
    ("ML-KEM", "key-encapsulation", False, re.compile(r"\bML[-_ ]?KEM(?:[-_ ]?(?:512|768|1024))?\b", re.I)),
    ("ML-DSA", "digital-signature", False, re.compile(r"\bML[-_ ]?DSA(?:[-_ ]?(?:44|65|87))?\b", re.I)),
    ("SLH-DSA", "digital-signature", False, re.compile(r"\bSLH[-_ ]?DSA\b", re.I)),
    ("LMS/XMSS", "stateful-hash-signature", False, re.compile(r"\b(?:LMS|XMSS)\b", re.I)),
)

def _iter_files(root: Path):
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        if path.name in SKIP_NAMES or path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
            continue
        if path.suffix.lower() in TEXT_SUFFIXES or path.name in {"Dockerfile", "Makefile"}:
            yield path

def scan_path(target: str | Path) -> dict[str, Any]:
    """Scan a file or directory and return a CBOM candidate document."""
    root = Path(target).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(root)
    files = [root] if root.is_file() else list(_iter_files(root))
    components = []
    for file_path in files:
        if file_path.name in SKIP_NAMES or file_path.is_symlink() or file_path.stat().st_size > MAX_FILE_BYTES:
            continue
        try:
            source = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if not source.strip():
            continue
        display_path = str(file_path.relative_to(root if root.is_dir() else root.parent))
        for line_no, line in enumerate(source.splitlines(), start=1):
            for name, kind, vulnerable, pattern in ALGORITHMS:
                if not pattern.search(line):
                    continue
                fingerprint = hashlib.sha256(f"{display_path}:{line_no}:{name}".encode()).hexdigest()[:16]
                components.append({
                    "bom-ref": f"crypto-{fingerprint}",
                    "type": "cryptographic-asset",
                    "name": name,
                    "cryptoProperties": {"assetType": kind, "quantumVulnerable": vulnerable},
                    "evidence": {"file": display_path, "line": line_no, "summary": f"Matched {name} token at line {line_no}"},
                    "confidence": "low",
                    "validationStatus": "requires-review",
                    "recommendation": "Inventory usage and plan migration to an approved PQC scheme; do not replace automatically." if vulnerable else "Verify implementation, parameter set, library version and interoperability.",
                })
    return {
        "bomFormat": "BlueDefence-CBOM",
        "specVersion": "0.1",
        "serialNumber": "urn:uuid:" + hashlib.sha256(str(root).encode()).hexdigest()[:32],
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool": {"name": "BlueDefence AEGIS Crypto Inventory", "version": "0.1.0"},
            "scope": str(root),
            "limitations": [
                "Static text/config discovery only; not proof of runtime or negotiated cryptography.",
                "Findings require owner validation; a token match may be documentation or dead code.",
                "Private keys and binary files are not inspected.",
            ],
        },
        "components": components,
        "summary": {
            "findings": len(components),
            "quantum_vulnerable_candidates": sum(1 for item in components if item["cryptoProperties"]["quantumVulnerable"]),
            "pqc_candidates": sum(1 for item in components if not item["cryptoProperties"]["quantumVulnerable"]),
        },
    }

def write_cbom(document: dict[str, Any], output: str | Path) -> Path:
    destination = Path(output).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return destination
