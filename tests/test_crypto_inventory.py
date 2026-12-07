from pathlib import Path

from compliance.crypto_inventory import main, scan, scan_text, summary


def statuses(text: str) -> set[tuple[str, str]]:
    return {(f.algorithm, f.status) for f in scan_text(text, "x")}


def test_detects_broken_algorithms():
    found = statuses("h = hashlib.md5(data)\ncipher = DES.new(key)\nssl_protocols TLSv1 TLSv1.1;\nmode=ECB")
    assert ("MD5", "BROKEN") in found
    assert ("DES/3DES", "BROKEN") in found
    assert ("TLS < 1.2", "BROKEN") in found
    assert ("AES-ECB", "BROKEN") in found


def test_tls12_and_13_are_not_flagged_as_old():
    assert not any(s == "BROKEN" for _, s in statuses('min_tls_version = "TLS1_2"\nssl_protocols TLSv1.2 TLSv1.3;'))


def test_classifies_quantum_vulnerable_and_safe():
    found = statuses('key_type = "RSA-HSM"\ncurve = prime256v1\ncipher = "aes256-gcm96"\ndigest = sha256')
    assert ("RSA", "QUANTUM_VULN") in found
    assert ("ECC", "QUANTUM_VULN") in found
    assert ("AES-256", "QUANTUM_SAFE") in found
    assert ("SHA-2", "QUANTUM_SAFE") in found


def test_weak_rsa_key_size():
    found = statuses("openssl req -newkey rsa:1024 -keyout k.pem")
    assert ("RSA-1024", "BROKEN") in found
    assert not any(a.startswith("RSA-") for a, _ in statuses('key_type = "RSA"\nkey_size = 3072'))


def test_pqc_algorithms_recognised():
    assert ("PQC", "QUANTUM_SAFE") in statuses("kem = ML-KEM-768  # FIPS 203")


def test_summary_readiness(tmp_path: Path):
    (tmp_path / "a.tf").write_text('key_type = "RSA"\n')
    s = summary(scan(tmp_path))
    assert s["pqc_readiness"] == "migration-needed"
    (tmp_path / "b.py").write_text("hashlib.md5(x)\n")
    assert summary(scan(tmp_path))["pqc_readiness"] == "blocked"


def test_cli_exit_codes_and_json(tmp_path: Path):
    (tmp_path / "ok.tf").write_text('cipher = "AES-256-GCM"\n')
    out = tmp_path / "cbom.json"
    assert main([str(tmp_path), "--json", str(out)]) == 0
    assert out.exists()
    (tmp_path / "bad.py").write_text("sha1(x)\n")
    assert main([str(tmp_path)]) == 1
    assert main([str(tmp_path), "--fail-on", "never"]) == 0


def test_skips_vendor_dirs(tmp_path: Path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("md5()")
    assert scan(tmp_path) == []


def test_inline_and_file_suppression():
    assert scan_text("hashlib.md5(x)  # crypto-inventory: ignore - legacy checksum, not security", "x") == []
    assert scan_text("# crypto-inventory: ignore-file\nhashlib.md5(x)", "x") == []
    assert scan_text("hashlib.md5(x)", "x") != []


def test_padding_hash_is_not_a_key_size():
    assert not any(a.startswith("RSA-") for a, _ in statuses("alg = KeyWrapAlgorithm.rsa_oaep_256"))
