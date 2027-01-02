# Real-World Cryptographic Discovery Assessment

## Test Information

- Date: 30 December 2026
- Target: Python Requests library
- Repository: https://github.com/psf/requests
- Target commit: c184a0aa7339f34552864ca8adcd1b9b5191e9ea
- Method: Static source-code analysis
- Scanner: CryptoBOM-Guard Tree-sitter AST scanner

## Objective

Evaluate cryptographic discovery and CBOM generation
against an independent open-source software repository
rather than intentionally planted project fixtures.

## Reproduction

From the CryptoBOM-Guard repository root, using an
environment with the AST scanner dependencies installed:

    git clone https://github.com/psf/requests.git requests-target
    git -C requests-target checkout c184a0aa7339f34552864ca8adcd1b9b5191e9ea
    python scanner-python/ts_scanner.py requests-target --out requests-findings.json
    python cbom/cbom_engine.py requests-findings.json
    python cbom/schema_validator.py cbom/cbom-output.json
    python schema-validation/validate_cbom.py cbom/cbom-output.json

For actual testing, keep the target repository and
generated findings outside the project repository.

## Verified Results

| Metric | Result |
|---|---:|
| Source files scanned | 37 |
| Total findings | 12 |
| High-severity scanner findings | 3 |
| Informational findings | 9 |
| MD5 calls | 1 |
| SHA-1 calls | 2 |
| Valid findings | 12 |
| Invalid findings | 0 |
| Duplicate findings | 0 |

Both CycloneDX 1.6 schema validators passed.

## Manual Source Review

File: src/requests/auth.py

### MD5 - Line 179

The MD5 call supports legacy HTTP Digest Authentication.
MD5 is also selected when the challenge does not
specify an algorithm.

### SHA-1 - Line 187

The SHA-1 call supports the legacy SHA authentication
algorithm option.

### SHA-1 - Line 237

SHA-1 is used to derive a client nonce from inputs
including random bytes, time and the server nonce.

Its security implications differ from the authentication
digest calls and require contextual analysis.

## Risk Assessment

All three calls received a scanner risk score of 80/100
under the current cryptobom-risk-v1 methodology.

These scores are algorithm-based triage indicators,
not confirmed exploitability ratings.

The usedforsecurity=False argument does not establish
that the surrounding operation is secure.

## Limitations

- Algorithm detection does not prove exploitability.
- Runtime algorithm selection was not tested.
- Dependencies and deployed network traffic were not scanned.
- Data sensitivity and retention are not included in
  the current scoring methodology.
- Service ownership was not established.
- No exploitation or unauthorized network testing occurred.
- No changes were made to the Requests source code.
- No automatic remediation was applied.
- This experiment does not establish detection recall
  or complete cryptographic coverage.

## Conclusion

CryptoBOM-Guard successfully processed an independent
open-source repository, identified actual cryptographic
calls, generated supporting evidence and produced a
schema-valid CycloneDX 1.6 CBOM.

The experiment demonstrates practical static cryptographic
discovery and interoperability while highlighting the
need for contextual security assessment.

## Supporting Evidence

- [Raw scanner findings](requests-findings.json)
- [Validated CycloneDX 1.6 CBOM](requests-cbom.json)
- [Dashboard screenshots](screenshots/)

The original combined dashboard dataset was restored
after the independent Requests demonstration.

The three high-severity detections represent actual
cryptographic algorithm calls, not confirmed exploitable
vulnerabilities.

---

## Native Rust AST Scanner Evaluation (2 January 2027)

*Historical Python scanner results above are preserved verbatim.*

Both public open-source repositories were shallow-cloned into temporary directories, scanned with the final native Rust + Tree-sitter AST scanner (`scanner-rust`), and deleted afterward (never executed or committed).

### Summary Comparison

| Repository | Pinned Commit | Files Scanned | Skipped | Parse Errors | Findings | Breakdown |
|---|---|---:|---:|---:|---:|---|
| **`psf/requests`** | `c184a0aa7339f34552864ca8adcd1b9b5191e9ea` | `37` | `0` | `0` | **`14`** | `9` library imports, `1` `MD5`, `2` `SHA-1`, `1` `SHA-256`, `1` `SHA-512` (`3` high, `11` info) — `+2` inventory detections (`SHA-256`, `SHA-512`) vs historical Python scan (`12`) |
| **`pallets/itsdangerous`** | `672971d66a2ef9f85151e53283113f33d642dabd` | `15` | `0` | `0` | **`5`** | `4` library imports, `1` `SHA-1` (`broken/high` at `src/itsdangerous/signer.py:45`) |

### Representative Verified Findings
- `psf/requests`: `src/requests/__init__.py:131,141` (`library-import`), `src/requests/auth.py:10` (`library-import`), `:179` (`MD5`, `broken/high`), `:187` (`SHA-1`, `broken/high`), `:195` (`SHA-256`, `inventory/info`).
- `pallets/itsdangerous`: `src/itsdangerous/signer.py:4,5` (`library-import`), `:45` (`SHA-1`, `broken/high`), `tests/test_itsdangerous/test_serializer.py:1` (`library-import`), `tests/test_itsdangerous/test_signer.py:1` (`library-import`).

### Reproduction Commands

    git clone --depth 50 https://github.com/psf/requests.git /tmp/requests
    git -C /tmp/requests checkout c184a0aa7339f34552864ca8adcd1b9b5191e9ea
    ./scanner-rust/target/release/scanner-rust /tmp/requests

    git clone --depth 1 https://github.com/pallets/itsdangerous.git /tmp/itsdangerous
    ./scanner-rust/target/release/scanner-rust /tmp/itsdangerous

### Limitations
- Raw JSON output files were not retained in-repo for these ephemeral runs (summary metrics and representative findings recorded directly from stdout).
- Cryptographic algorithm detection does **not** prove exploitability or runtime reachability.
- These two Python repository tests do **not** establish universal recall across all languages or codebases.
