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

Primary dataset for the final demonstration (risk-enriched, 141 findings,
94 CycloneDX 1.6 components, identical SHA-256 hash in both locations):

- `cbom/examples/combined-cbom.json`
- `dashboard/public/cbom.json`

This dataset combines fresh AST/binary scans, historical TLS capture evidence
(`weak-tls-lab/tls10.pcap`), and explicitly labelled controlled acceptance
fixtures (`[DEMO]`).

Historical baseline reproduction command (`0effc5f`, previously generated
reports — **61 unique findings, 43 assets, 23 observations**, superseded by
the 141-finding dataset above):

    python cbom/cbom_engine.py findings-local.json binary-scanner/examples/cbom/binary-fixtures.json tls-fingerprinter/tls-findings.json

## 5. Schema Validation

`cbom/schema_validator.py` expects `cbom/cbom-output.json`, whereas
`schema-validation/validate_cbom.py` accepts a file path argument:

    Copy-Item cbom/examples/combined-cbom.json cbom/cbom-output.json -Force
    python cbom/schema_validator.py
    python schema-validation/validate_cbom.py cbom/examples/combined-cbom.json

Both validators accepted the CycloneDX 1.6 inventory.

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

Final release verification (`integration/final-release`, `dc05cbe`, 30 December 2026):

- CBOM engine: 162 passing tests
- Dashboard: 102 passing tests (lint & production build passed; `npm audit`: 0 vulnerabilities)
- Policy gate: 74 passing tests (includes 6 AST integration tests)
- Binary scanner: 67 passing Windows tests (Clippy & formatting passed)
- AST scanner and risk scoring (`cd scanner-python`): 60 passing tests
- Remediation engine: 25 passing top-level tests (`go vet` passed)
- Independent schema validator: 12 passing tests
- TLS fingerprinter: 7 passing top-level tests (`go vet` passed)
- **Total: 509 passing tests, 0 failures** (prior `0effc5f` baseline: 462)

Python dependency note: `jsonschema 4.19.2` and `PyYAML 6.0.3` were installed
into the existing AST virtual environment.

## 10. Discovery Audit

Official 19-case mock-repository audit (`samples/mock-repo/ANSWER_KEY.md`):

- **13** automated AST active-usage detections (Python 4/4, Java 4/4, Go 3/3, C++ 2/2)
- **1** automated AST header-presence detection (`#include <openssl/des.h>`, `library-import`)
- **5** manually verified Nginx configuration entries (`samples/mock-repo/configs/tls.conf`)
- **0** missed active source-code calls (**19/19 accounted for**)

Independent 71-case AST audit: **71/71 pass** (historical baseline: 37 pass / 34 fail).
These controlled tests are not a general real-world accuracy measurement.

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

The updated `fix/final-audit-corrections` dataset contains
141 findings (0 invalid) and 94 CycloneDX 1.6 components
(prior `0effc5f` baseline: 61 findings, 43 assets, 23 observations).

### Automated Remediation

The mocked GitHub API integration test independently passed
all eight publishing operations.

This does not establish successful live GitHub PR publishing.

### Policy Gate

- Weak change: https://github.com/darshanug/CryptoBOM-Guard/pull/16
- Compliant change: https://github.com/darshanug/CryptoBOM-Guard/pull/17

Both demonstration PRs must remain unmerged.

### Independent Real-World Assessment (Historical)

*Historical assessment conducted prior to the latest AST scanner and
`cryptobom-risk-v2` updates; not rerun with the latest scanner.*

Python Requests repository:

- 37 source files scanned.
- 12 findings identified.
- 3 legacy algorithm calls manually examined.
- 9 informational library-import observations.
- Both CycloneDX 1.6 validators passed.

See [Real-World Testing](real-world-testing/README.md).

### Recorded Automated Tests

509 passing tests across separate module test runs
(prior `0effc5f` baseline: 462), counting Go top-level tests
and the Windows binary suite.

### Remaining Acceptance Gaps

- Live remediation PR verification (mocked/dry-run verified only).
- Remote GitHub Actions verification and required CI branch protection.
- Authoritative production service ownership, Tier-0 criticality, sensitivity and retention metadata (demo entries are explicitly labelled `[DEMO]`).
- Five Nginx configuration weaknesses in `samples/mock-repo/configs/tls.conf` were manually verified, not automated AST detections.
- Updated dashboard screenshot capture (pending final demonstration evidence).
- Presentation, final rehearsal, team approval and submission.

Present these limitations transparently during the review.
