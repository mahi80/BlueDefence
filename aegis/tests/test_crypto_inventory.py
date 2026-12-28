from pathlib import Path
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
