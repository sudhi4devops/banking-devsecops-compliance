"""crypto-inventory: ignore-file  (this module defines the detection rules themselves)

Cryptographic inventory scanner (a lightweight CBOM) for post-quantum readiness.

Scans source code, IaC and config for cryptographic algorithms, key sizes and protocol versions,
classifies each finding, and flags what needs to change:

  BROKEN          - must be removed now (MD5, SHA-1 signatures, DES/3DES, RC4, TLS < 1.2, RSA < 2048)
  QUANTUM_VULN    - safe today, but breakable by a large quantum computer (RSA, ECDSA/ECDH, DH):
                    plan migration to ML-KEM (FIPS 203) / ML-DSA (FIPS 204) or hybrid schemes
  QUANTUM_SAFE    - symmetric/hash primitives with adequate size (AES-256, SHA-256+), or PQC algorithms
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

SCAN_SUFFIXES = {
    ".py",
    ".tf",
    ".bicep",
    ".yaml",
    ".yml",
    ".json",
    ".hcl",
    ".cs",
    ".java",
    ".go",
    ".js",
    ".ts",
    ".conf",
    ".cnf",
    ".sh",
    ".cu",
    ".cpp",
    ".h",
    ".toml",
    ".ini",
    ".xml",
}
SKIP_DIRS = {
    ".git",
    "node_modules",
    ".terraform",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    ".tox",
}


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: re.Pattern[str]
    algorithm: str
    status: str
    advice: str


def rx(p: str) -> re.Pattern[str]:
    return re.compile(p, re.IGNORECASE)


RULES = [
    Rule("md5", rx(r"\bmd5\b"), "MD5", "BROKEN", "Replace with SHA-256 or SHA-3"),
    Rule("sha1", rx(r"\bsha-?1\b(?!\d)"), "SHA-1", "BROKEN", "Replace with SHA-256 or stronger"),
    Rule("des", rx(r"\b(3des|triple-?des|des-ede3|tripledes|\bdes\b)"), "DES/3DES", "BROKEN", "Use AES-256-GCM"),
    Rule("rc4", rx(r"\b(rc4|arcfour)\b"), "RC4", "BROKEN", "Use AES-256-GCM or ChaCha20-Poly1305"),
    Rule("ecb", rx(r"\bECB\b"), "AES-ECB", "BROKEN", "Use an AEAD mode (GCM)"),
    Rule(
        "tls-old",
        rx(r"\b(TLS ?1[._]0|TLS ?1[._]1|TLSv1(?:\.1)?\b(?![._]\d)|sslv3|ssl ?3)"),
        "TLS < 1.2",
        "BROKEN",
        "Require TLS 1.2+; prefer TLS 1.3",
    ),
    Rule(
        "rsa",
        rx(r"\bRSA(?:-HSM)?\b"),
        "RSA",
        "QUANTUM_VULN",
        "Plan migration to ML-KEM (key transport) / ML-DSA (signatures), or hybrid",
    ),
    Rule(
        "ecdsa",
        rx(r"\b(ECDSA|ECDH|prime256v1|secp256r1|secp384r1|P-256|P-384|ed25519|x25519)\b"),
        "ECC",
        "QUANTUM_VULN",
        "Plan migration to ML-DSA / ML-KEM hybrids",
    ),
    Rule(
        "dh",
        rx(r"\b(diffie-hellman|DHE|ffdhe\d+)\b"),
        "Diffie-Hellman",
        "QUANTUM_VULN",
        "Use hybrid X25519MLKEM768 key exchange where supported",
    ),
    Rule("aes256", rx(r"\b(aes-?256(?:-gcm)?|aes256-gcm96|A256GCM)\b"), "AES-256", "QUANTUM_SAFE", "Keep"),
    Rule(
        "aes128",
        rx(r"\baes-?128\b"),
        "AES-128",
        "QUANTUM_VULN",
        "Grover halves effective strength: move long-lived data to AES-256",
    ),
    Rule("sha2", rx(r"\bsha-?(256|384|512)\b"), "SHA-2", "QUANTUM_SAFE", "Keep"),
    Rule("pqc", rx(r"\b(ML-KEM|MLKEM|ML-DSA|SLH-DSA|kyber|dilithium|sphincs)"), "PQC", "QUANTUM_SAFE", "Keep"),
]

RSA_SIZE = re.compile(r"(?:rsa[^\n]{0,40}?|key_size\s*=\s*|key_bits\s*=\s*|-newkey\s+rsa:)(\d{3,5})", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule: str
    algorithm: str
    status: str
    advice: str
    snippet: str


def iter_files(root: Path):
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.suffix in SCAN_SUFFIXES and not (SKIP_DIRS & set(path.parts)):
            yield path


IGNORE_LINE = "crypto-inventory: ignore"
IGNORE_FILE = "crypto-inventory: ignore-file"


def scan_text(text: str, file: str) -> list[Finding]:
    findings: list[Finding] = []
    if IGNORE_FILE in text[:500]:
        return findings
    for no, line in enumerate(text.splitlines(), start=1):
        if IGNORE_LINE in line:
            continue
        for rule in RULES:
            if rule.pattern.search(line):
                findings.append(
                    Finding(file, no, rule.id, rule.algorithm, rule.status, rule.advice, line.strip()[:120])
                )
        m = RSA_SIZE.search(line)
        # "rsa_oaep_256" / "RSA-PSS-SHA256" name a padding hash, not a key size
        if (
            m
            and "rsa" in line.lower()
            and not re.search(r"oaep|pss|sha", line, re.IGNORECASE)
            and int(m.group(1)) < 2048
        ):
            findings.append(
                Finding(
                    file,
                    no,
                    "rsa-weak",
                    f"RSA-{m.group(1)}",
                    "BROKEN",
                    "RSA keys must be at least 2048 bits (3072+ for new keys)",
                    line.strip()[:120],
                )
            )
    return findings


def scan(root: Path, exclude: tuple[str, ...] = ()) -> list[Finding]:
    results: list[Finding] = []
    for path in iter_files(root):
        rel = str(path.relative_to(root))
        if any(rel.startswith(e) for e in exclude):
            continue
        try:
            results.extend(scan_text(path.read_text(errors="ignore"), rel))
        except OSError:
            continue
    return results


def summary(findings: list[Finding]) -> dict:
    by_status = Counter(f.status for f in findings)
    by_alg = Counter((f.algorithm, f.status) for f in findings)
    return {
        "total": len(findings),
        "by_status": dict(by_status),
        "algorithms": [{"algorithm": a, "status": s, "occurrences": n} for (a, s), n in sorted(by_alg.items())],
        "pqc_readiness": "blocked"
        if by_status.get("BROKEN")
        else ("migration-needed" if by_status.get("QUANTUM_VULN") else "ready"),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", type=Path)
    ap.add_argument("--json", type=Path, help="write the full inventory (CBOM-style) as JSON")
    ap.add_argument("--fail-on", choices=["BROKEN", "QUANTUM_VULN", "never"], default="BROKEN")
    ap.add_argument("--exclude", nargs="*", default=[], help="path prefixes to skip")
    args = ap.parse_args(argv)

    findings = scan(args.path, tuple(args.exclude))
    report = {"summary": summary(findings), "findings": [asdict(f) for f in findings]}
    if args.json:
        args.json.write_text(json.dumps(report, indent=2))

    s = report["summary"]
    print(f"Crypto inventory: {s['total']} findings, PQC readiness: {s['pqc_readiness']}")
    for row in s["algorithms"]:
        print(f"  {row['status']:<13} {row['algorithm']:<16} x{row['occurrences']}")
    for f in findings:
        if f.status == "BROKEN":
            print(f"  BROKEN  {f.file}:{f.line}  {f.algorithm}: {f.advice}")

    if args.fail_on == "never":
        return 0
    order = {"BROKEN": 2, "QUANTUM_VULN": 1, "QUANTUM_SAFE": 0}
    threshold = order[args.fail_on]
    return 1 if any(order[f.status] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
