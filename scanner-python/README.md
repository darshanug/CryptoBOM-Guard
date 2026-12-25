# CryptoBOM-Guard - Week 1: Tree-sitter AST Scanner (Python)

Parses Python, Java, Go and C/C++ source with Tree-sitter and reports
cryptographic imports, algorithm calls and key sizes as JSON.

## Setup (Windows / Mac / Linux)
    python -m venv venv
    venv\Scripts\activate          (Mac/Linux: source venv/bin/activate)
    pip install -r requirements.txt

## Run
    python ts_scanner.py samples --out findings.json

Static source-code findings use `source: "static"` and include `host: null`
to match the shared findings format consumed by the CBOM engine.

## Test
    python -m unittest test_scanner -v

## Files
- rules.py       detection rules (add new ones here, one line each)
- ts_scanner.py  Tree-sitter parsing, tree walking, JSON output
- test_scanner.py checks the sample files give the expected findings
- samples/       files with planted weak crypto (answer key)

## Planted weaknesses in samples/
- sample.py:   MD5, SHA-1, DES, AES-ECB, RSA-1024, RSA-2048 (quantum-vulnerable only), ECC, TLSv1
- Sample.java: DES, 3DES, AES-ECB, MD5, SHA-1, RSA + initialize(1024), EC, TLSv1
- sample.go:   MD5, SHA-1, DES, RSA-1024, ECDSA
- sample.cpp:  MD5, DES, AES-ECB, RSA-1024, SHA-1
