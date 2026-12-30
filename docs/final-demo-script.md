# CryptoBOM-Guard - Final Demonstration

## 1. Project Introduction

CryptoBOM-Guard discovers cryptographic assets, generates a
standardized inventory, assesses quantum exposure and supports
cryptographic governance and migration planning.

## 2. Team Responsibilities

Member 1: AST scanning and quantum risk scoring.
Member 2: Binary scanning, policy gate and schema validation.
Member 3: TLS fingerprinting, remediation and discovery audit.
Member 4: CBOM engine, dashboard, integration and documentation.

## 3. Scanner Demonstrations

Each scanner owner demonstrates the corresponding scanner
using authorized, controlled test fixtures.

Show the generated JSON reports and explain the evidence.

## 4. Combined Inventory Demonstration

From the repository root:

    python cbom/cbom_engine.py findings-local.json binary-scanner/examples/cbom/binary-fixtures.json tls-fingerprinter/tls-findings.json

Verified baseline:

- Static findings: 47
- Binary findings: 13
- TLS findings: 1
- Unique findings: 61
- Invalid findings: 0
- Duplicate findings: 0
- Cryptographic asset entries: 43
- Scanner observations: 23

These inputs are previously generated scanner reports.

## 5. Schema Validation

    python cbom/schema_validator.py
    python schema-validation/validate_cbom.py cbom/cbom-output.json

Both validators accepted the baseline CycloneDX 1.6 inventory.

## 6. Dashboard Demonstration

    Copy-Item cbom/examples/combined-cbom.json dashboard/public/cbom.json -Force
    cd dashboard
    npm run dev

Demonstrate:

- Inventory summary
- Algorithm and severity filters
- Scanner evidence
- Cryptographic dependency graph
- Quantum assessment coverage
- Quantum Readiness Score
- Historical risk and readiness snapshots
- Top Risky Services
- Remediation recommendation coverage

Explain unavailable metrics honestly when upstream metadata
is incomplete.

## 7. Remediation Demonstration

From the remediation-bot directory:

    go run . -input sample-findings.json

Demonstrate the generated configuration previews for Nginx,
Apache, Go and Java.

The baseline dry run processed four sample findings
successfully.

Configuration generation does not establish successful
deployment or vulnerability resolution.

Any GitHub pull request demonstration must use an authorized
test repository and verified publishing configuration.

## 8. CI/CD Policy Gate

Member 2 demonstrates:

- A controlled deprecated-cryptography change that fails.
- A compliant change that passes.
- The GitHub Actions policy check.

## 9. Testing Evidence

Verified December 30, 2026:

- CBOM engine: 162 passing tests
- Dashboard: 99 passing tests
- Policy gate: 68 passing tests
- Independent schema validator: 12 passing tests
- TLS fingerprinter: 7 passing top-level tests
- Remediation engine: 24 passing top-level tests
- AST scanner and risk scoring: 23 passing tests
- Binary scanner: 67 passing Windows tests
- Dashboard lint and production build: passed
- Combined CBOM schema validation: passed

The binary scanner Windows regression has been resolved.
All 67 applicable Windows tests passed after integration.

## 10. Discovery Audit

The preliminary controlled discovery audit reported
37 detections across 37 expected positive cases.

This is not a general real-world accuracy measurement.
Additional official mock testing detected 8/8 source algorithm-file combinations. Five TLS configuration entries were manually verified. Full automated answer-key coverage remains unverified.

## 11. Conclusion

CryptoBOM-Guard provides an integrated foundation for
cryptographic visibility, quantum risk assessment and
crypto-agility governance.

Present remaining limitations and pending requirements
without claiming unverified capabilities.

## 12. Additional Final Review Evidence

### Combined Dashboard Dataset

Use the published risk-enriched combined CBOM for the
dashboard demonstration.

The baseline contains 61 findings, 43 cryptographic asset
entries and 23 scanner observations.

### Automated Remediation

The mocked GitHub API integration test independently passed
all eight publishing operations.

This does not establish successful live GitHub PR publishing.

### Policy Gate

- Weak change: https://github.com/darshanug/CryptoBOM-Guard/pull/16
- Compliant change: https://github.com/darshanug/CryptoBOM-Guard/pull/17

Both demonstration PRs must remain unmerged.

### Independent Real-World Assessment

Python Requests repository:

- 37 source files scanned.
- 12 findings identified.
- 3 legacy algorithm calls manually examined.
- 9 informational library-import observations.
- Both CycloneDX 1.6 validators passed.

See [Real-World Testing](real-world-testing/README.md).

### Recorded Automated Tests

462 passing tests across separate module test runs,
counting Go top-level tests and the Windows binary suite.

### Remaining Acceptance Gaps

- Data sensitivity and retention-based risk scoring.
- Complete service ownership and criticality mapping.
- Live remediation PR verification.
- AST scanner output reuse in the policy gate.
- Required CI branch protection verification.
- Complete automated discovery answer-key coverage.

Present these limitations transparently during the review.
