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

Primary dataset for the final demonstration (31 December 2026,
`integration/security-final`, **56 findings, 0 invalid, 44 cryptographic
components**, `scan_status: unverified`, identical SHA-256
`11193912C5424A2FB3E45EA26814DC1B51B5133C37789CC44AFA832369931620`):

- `cbom/examples/combined-cbom.json`
- `dashboard/public/cbom.json`

Composition: fresh AST (`40` findings from `samples/mock-repo`, `status=complete`),
fresh binary (`13` findings), TLS **PCAP replay** (`1` finding from
`weak-tls-lab/tls10.pcap`, not a live capture), and controlled acceptance
demonstration fixtures (`2` findings, labelled `[DEMO]`).

Dashboard metrics: 44 assets, 65 graph nodes, 73 graph links, readiness
classification coverage `29/44 (65.9%)`, Quantum Readiness Score `N/A`,
quantum exposure coverage `39/44 (88.6%)`, `payment-service` (demo) `100 Critical`,
`nginx` `68 High`, `modern-tls-service` (demo) `34 Low`.

*Historical baselines retained for traceability: `0effc5f` had 61 findings / 43
assets / 462 tests; `dc05cbe` had 141 findings / 94 components / 509 tests.*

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

**549/549 passing tests** (31 December 2026, `integration/security-final`):
`cbom` 167, `dashboard` 114, `scanner-python` 82, `policy-gate` 75,
`binary-scanner` 67 (Windows), `remediation-bot` 25 (Go),
`schema-validation` 12, `tls-fingerprinter` 7 (Go).
*Historical totals: `0effc5f` (462), `dc05cbe` (509).*

### Remaining Acceptance Gaps

- Python/Tree-sitter AST implementation instead of originally proposed Rust AST.
- Official 19-case mock audit: 13 automated active-usage detections, 1 header-presence detection, 5 manually verified configuration weaknesses.
- Latest TLS evidence is PCAP replay, not a fresh live capture.
- Live remediation PR verification (mocked/dry-run verified only).
- Authoritative production service ownership, Tier-0 criticality, sensitivity, and retention metadata remain pending (controlled `[DEMO]` metadata must not be represented as production evidence).
- Production policy allow-list correction and regression verification pending.
- Remote CI and branch protection reported by team members, awaiting independent evidence verification.
- Updated dashboard screenshots captured (`docs/demo-evidence/final/`); final team approval, presentation, rehearsal, and submission remain pending.

Present these limitations transparently during the review.
