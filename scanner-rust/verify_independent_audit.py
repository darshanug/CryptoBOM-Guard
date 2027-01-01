#!/usr/bin/env python3
"""Independent expected-outcome verification for scanner-rust.

Verifies scanner-rust against explicit positive detections and explicit
non-detections (comments, string literals, unrelated Java receivers, modern
TLS_method) for the four fixtures under tests/fixtures/independent_audit/.

Note: The original standalone 71-row answer-key file was not stored inside
%TEMP%/CryptoBOM-Independent-Audit (only the four source files and raw scanner
output JSONs were present). These expectations encode every planted positive
and negative case directly from those fixture files and the documented
audit criteria (including RSA-2048/4096 quantum-vulnerable inventory).
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FIXTURES = ROOT / "tests" / "fixtures" / "independent_audit"
EXPECTED_FILES = {
    "audit_python.py": {
        "positives": [
            (9, "MD5", None, "broken"),
            (10, "SHA-1", None, "broken"),
            (11, "SHA-256", None, "inventory"),
            (12, "SHA-512", None, "inventory"),
            (14, "MD5", None, "broken"),        # alias h.md5
            (15, "MD5", None, "broken"),        # alias digest()
            (17, "RSA", 1024, "quantum-vulnerable"),
            (18, "RSA", 2048, "quantum-vulnerable"),
            (19, "RSA", 4096, "quantum-vulnerable"),
            (21, "AES-ECB", 128, "weak-config"),
            (22, "AES-GCM", 128, "inventory"),
            (23, "AES-GCM", 256, "inventory"),
        ],
        "forbidden_lines": [25, 27],  # comment and print string
    },
    "AuditJava.java": {
        "positives": [
            (7, "MD5", None, "broken"),
            (8, "SHA-1", None, "broken"),
            (9, "SHA-256", None, "inventory"),
            (10, "SHA-512", None, "inventory"),
            (12, "DES", None, "broken"),
            (13, "AES-ECB", None, "weak-config"),
            (14, "AES-GCM", None, "inventory"),
            (15, "AES-CBC", None, "inventory"),
            (17, "RSA", None, "quantum-vulnerable"),
            (18, "Asymmetric key size", 1024, "weak-config"),
            (19, "RSA", 2048, "quantum-vulnerable"),
            (20, "RSA", 4096, "quantum-vulnerable"),
            (23, "DES", None, "broken"),        # variable-resolved algorithm
        ],
        "forbidden_lines": [25, 27, 29, 30],  # comment, println, Fake.getInstance, Fake.initialize
    },
    "audit_go.go": {
        "positives": [
            (22, "MD5", None, "broken"),
            (23, "SHA-1", None, "broken"),
            (24, "SHA-256", None, "inventory"),
            (25, "SHA-512", None, "inventory"),
            (27, "MD5", None, "broken"),        # alias legacy.Sum
            (29, "DES", None, "broken"),
            (30, "3DES", None, "broken"),
            (32, "RSA", 1024, "quantum-vulnerable"),
            (33, "RSA", 2048, "quantum-vulnerable"),
            (34, "RSA", 4096, "quantum-vulnerable"),
            (36, "AES", 128, "inventory"),
            (37, "AES", 256, "inventory"),
            (39, "AES-GCM", 128, "inventory"),
            (40, "AES-GCM", 256, "inventory"),
            (42, "X25519", None, "quantum-vulnerable"),
            (43, "ML-KEM-768", None, "post-quantum"),
        ],
        "forbidden_lines": [45, 47],  # comment and fmt.Println string
    },
    "audit_cpp.cpp": {
        "positives": [
            (10, "MD5", None, "broken"),
            (11, "SHA-1", None, "broken"),
            (12, "SHA-256", None, "inventory"),
            (13, "SHA-512", None, "inventory"),
            (15, "DES", None, "broken"),
            (16, "3DES", None, "broken"),
            (17, "RC4", None, "broken"),
            (19, "AES-ECB", None, "weak-config"),
            (20, "AES-GCM", 128, "inventory"),
            (21, "AES-GCM", 256, "inventory"),
            (22, "AES-CBC", 256, "inventory"),
            (28, "RSA", 1024, "quantum-vulnerable"),
            (29, "RSA", 2048, "quantum-vulnerable"),
            (30, "RSA", 4096, "quantum-vulnerable"),
            (32, "ECC", None, "quantum-vulnerable"),
            (34, "X25519", None, "quantum-vulnerable"),
            (35, "ML-KEM-768", None, "post-quantum"),
            (37, "TLS<1.2 / SSLv3", None, "weak-config"),
            (38, "TLS<1.2 / SSLv3", None, "weak-config"),
        ],
        "forbidden_lines": [39, 41, 43],  # TLS_method(), comment, printf string
    },
}


def find_binary(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit)
    for rel in ("target/release/scanner-rust.exe", "target/debug/scanner-rust.exe", "target/release/scanner-rust", "target/debug/scanner-rust"):
        p = ROOT / rel
        if p.is_file():
            return p
    raise FileNotFoundError("scanner-rust binary not found; build scanner-rust first")


def main() -> int:
    binary = find_binary(sys.argv[1] if len(sys.argv) > 1 else None)
    passed = 0
    failed = 0
    for filename, spec in EXPECTED_FILES.items():
        path = FIXTURES / filename
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
            out_path = Path(tf.name)
        try:
            proc = subprocess.run([str(binary), str(path), "--out", str(out_path)], capture_output=True, text=True)
            if proc.returncode != 0:
                print(f"[FAIL] {filename}: scanner exited {proc.returncode}: {proc.stderr}")
                failed += 1
                continue
            report = json.loads(out_path.read_text(encoding="utf-8"))
        finally:
            out_path.unlink(missing_ok=True)

        if report.get("scan_status") != "complete":
            print(f"[FAIL] {filename}: scan_status={report.get('scan_status')}")
            failed += 1
            continue

        non_imports = {
            (f["line"], f["algorithm"], f["key_size"], f["category"])
            for f in report["findings"]
            if f["category"] != "library-import"
        }
        for exp in spec["positives"]:
            if exp in non_imports:
                passed += 1
            else:
                print(f"[FAIL] {filename}: MISSING expected {exp}")
                failed += 1
        for line in spec["forbidden_lines"]:
            hits = [f for f in non_imports if f[0] == line]
            if not hits:
                passed += 1
            else:
                print(f"[FAIL] {filename}: FALSE POSITIVE on line {line}: {hits}")
                failed += 1

    print(f"Independent challenge check: {passed}/{passed + failed} assertions passed ({failed} failed)")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
