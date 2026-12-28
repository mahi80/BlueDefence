from pathlib import Path
import pytest
from aegis.crypto_inventory.scanner import scan_path, write_cbom

def test_scan_finds_classical_and_pqc_candidates(tmp_path: Path):
    (tmp_path / "service.py").write_text("KEY_TYPE = 'RSA-2048'\nSIGNING = 'ECDSA'\nKEM = 'ML-KEM-768'\n", encoding="utf-8")
    result = scan_path(tmp_path)
    names = [item["name"] for item in result["components"]]
    assert names == ["RSA", "ECDSA", "ML-KEM"]
    assert result["summary"] == {"findings": 3, "quantum_vulnerable_candidates": 2, "pqc_candidates": 1}
    assert all(item["validationStatus"] == "requires-review" for item in result["components"])

def test_scanner_does_not_include_source_line_or_secret(tmp_path: Path):
    (tmp_path / "settings.yaml").write_text("private_key: super-secret\nalgorithm: RSA\n", encoding="utf-8")
    result = scan_path(tmp_path)
    assert "super-secret" not in str(result)
    assert "private_key:" not in str(result)
    assert result["components"][0]["evidence"]["line"] == 2

def test_scan_not_skipped_when_target_path_contains_skipped_dir_name(tmp_path: Path):
    target = tmp_path / "build" / "app"
    target.mkdir(parents=True)
    (target / "config.yaml").write_text("signing: RSA\n", encoding="utf-8")
    assert [item["name"] for item in scan_path(target)["components"]] == ["RSA"]
    (target / "dist").mkdir()
    (target / "dist" / "bundle.py").write_text("KEY = 'ECDSA'\n", encoding="utf-8")
    assert [item["name"] for item in scan_path(target)["components"]] == ["RSA"]

def test_scan_recognizes_ecdhe_and_underscored_algorithm_tokens(tmp_path: Path):
    (tmp_path / "nginx.conf").write_text(
        "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\nRSA_PADDING = 'oaep';\nDSA_SIGNING = True;\n",
        encoding="utf-8",
    )
    names = [item["name"] for item in scan_path(tmp_path)["components"]]
    assert names == ["RSA", "ECDH", "RSA", "DSA"]

def test_missing_cryptography_extra_is_reported_not_silent(tmp_path: Path, monkeypatch):
    import aegis.crypto_inventory.certificates as certificates
    (tmp_path / "server.pem").write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    monkeypatch.setattr(certificates, "_cryptography_available", lambda: False)
    with pytest.raises(certificates.CertificateDependencyError, match="cryptography"):
        certificates.discover_certificates(tmp_path)

def test_tls_probe_refuses_link_local_targets():
    from aegis.crypto_inventory.tls import assess_tls_endpoint
    with pytest.raises(ValueError, match="link-local"):
        assess_tls_endpoint("169.254.169.254")

def test_scan_rejects_missing_path(tmp_path: Path):
    try:
        scan_path(tmp_path / "missing")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("expected FileNotFoundError")

def test_write_cbom_creates_parent_directory(tmp_path: Path):
    destination = tmp_path / "reports" / "cbom.json"
    write_cbom({"components": []}, destination)
    assert destination.exists()
