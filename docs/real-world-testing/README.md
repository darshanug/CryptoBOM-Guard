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
