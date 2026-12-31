# CryptoBOM-Guard - Week 1: Tree-sitter AST Scanner (Python)

Parses Python, Java, Go and C/C++ source with Tree-sitter and reports
cryptographic imports, algorithm calls and key sizes as JSON.

## Setup (Windows / Mac / Linux)
    python -m venv venv
    venv\Scripts\activate          (Mac/Linux: source venv/bin/activate)
    pip install -r requirements.txt

## Run
    python ts_scanner.py samples --out findings.json

Resource limits and completeness flags (CLI exits `2` on incomplete scans by
default while still writing partial findings JSON):

- `--max-file-bytes` (default `2097152` / 2 MiB, matching `policy-gate`)
- `--max-total-bytes` (default `134217728` / 128 MiB; counts failed/growing reads)
- `--max-visited-entries` (default `50000`)
- `--max-source-files` (default `10000`)
- `--max-depth` (default `64`)
- `--allow-incomplete` (opt-in compatibility flag to exit `0` on incomplete scans)

Filesystem security note: directory traversal uses `os.walk(..., followlinks=False)`
with `onerror`, canonical root containment, Windows reparse-point checks, and
`lstat`/`fstat` regular-file + inode/device checks. Windows Python does not
provide kernel-atomic `O_NOFOLLOW`, so complete TOCTOU prevention is not claimed;
symlink/junction tests use mocks on unprivileged Windows hosts.

Static source-code findings use `source: "static"` and include `host: null`
to match the shared findings format consumed by the CBOM engine.

Every emitted finding is also enriched by the deterministic `cryptobom-risk-v1`
scoring method. The report includes `risk_scoring.methodology` and
`risk_scoring.version`. Each finding retains its common fields and adds:

- `risk_score`: integer from 0 to 100; severity base (critical 90, high 75,
  medium 55, low 30, info 10, unknown/unrecognized 55) plus 15% of the quantum
  exposure component, rounded half-up and capped at 100.
- `risk_level`: critical (80+), high (60–79), medium (35–59), low (15–34),
  or info (0–14).
- `quantum_classification`: `shor-vulnerable` for public-key algorithms
  vulnerable to Shor's algorithm, `grover-impacted` for recognized symmetric
  ciphers and hashes, or `not-assessed` when the finding does not identify an
  algorithm to classify.
- `quantum_exposure_score`: 85 for Shor-vulnerable public-key findings, 30 for
  Grover-impacted symmetric/hash findings, and `null` when not assessed. These
  are triage weights, not cryptographic strength estimates or a migration
  guarantee. The source finding severity remains the scanner's original value.
- `quantum_status`: one of `safe`, `vulnerable`, `broken`, or `unknown`.
  `broken` requires an explicit broken category or a known broken primitive
  (DES, 3DES, RC4, MD5, or SHA-1). `vulnerable` requires a Shor-vulnerable or
  hybrid classical/PQ classification, or an explicit weak-configuration
  category; a Grover-impacted symmetric finding is vulnerable when its reported
  key size is below 256 bits. `safe` requires an explicitly tagged PQC finding
  (`pqc`, `post-quantum`, or `quantum-safe`), a recognized ML-KEM/ML-DSA/SLH-DSA
  algorithm, and low or informational severity. All other findings are
  `unknown`, including generic library imports and incomplete evidence.
- `risk_scoring.quantum_status_methodology` identifies the classification rules
  as `cryptobom-status-v1`; existing risk methodology and version fields remain.
  The project register is in [docs/risk-register.md](../docs/risk-register.md).
- Binary and TLS public-key findings also receive `key_size_status`, which is
  `reported` when a positive numeric asymmetric `key_size` is present and
  `not-reported` when it is absent or incomplete. A TLS cipher's symmetric key
  size is not treated as the key-exchange or certificate key size. Missing
  asymmetric size data does not suppress the algorithm's quantum classification
  or invent a key size.

The same scorer accepts a scanner report object or a bare findings array, so
binary and TLS JSON can be scored without changing its source findings:

    python risk_scoring.py binary-findings.json --out binary-scored.json
    python risk_scoring.py tls-findings.json --out tls-scored.json

TLS findings include `cipher_suite` and `key_exchange` when the suite exposes
the exchange. TLS 1.3 suite names do not reveal the negotiated group, so that
field is omitted for TLS 1.3. Certificate findings expose
`public_key_algorithm` and `key_size` in JSON. The scorer recognizes RSA,
ECDSA/ECDH, Ed25519/Ed448, and X25519/X448 public keys as Shor-vulnerable, and
marks X25519 or NIST-curve plus ML-KEM hybrid groups as `hybrid-pq`.

## Test

Run from inside `scanner-python/` (required because `test_scanner.py` reads the
relative `samples/` directory), then return to the repository root:

    cd scanner-python
    python -m unittest discover -s . -p "test_*.py" -v
    cd ..

For policy-gate and CBOM schema-validation tests in the same virtual
environment, also install `jsonschema` and `pyyaml`:

    pip install jsonschema pyyaml

## Risk Scoring Update (`cryptobom-risk-v2` formula marker)

`risk_scoring.py` preserves `risk_scoring.methodology: "cryptobom-risk-v1"` for
baseline compatibility and adds `risk_formula_version: "cryptobom-risk-v2"`
covering explicit `data_sensitivity` and `retention_years` adjustments, exact
token matching, mixed-TLS classical authentication checks, distinct `AES-128`
(`quantum_exposure_score=50`) vs `AES-256` (`quantum_exposure_score=10`) Grover
margins, invalid key-size rejection (`key_size_status="invalid"`), UTF-8 BOM
CLI input (`utf-8-sig`), and per-service risk aggregation with `risk_reason`
explanations. Unknown metadata remains explicitly `unknown`.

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
