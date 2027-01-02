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

Primary dataset for the final demonstration (2 January 2027, merged on `main`
@ `b7d4544`, **59 findings, 0 invalid, 45 cryptographic assets, 19 scanner
observations, 62.9 average risk**, `scan_status: unverified`, Quantum Readiness
Score **`N/A`** with `30/45` classified):

- `cbom/examples/combined-cbom.json`
- `dashboard/public/cbom.json`
- **Windows CRLF checkout SHA-256:** `FE260B258685AE047C1451C1112B5DBBE61CB5998C3358909F2167AFE0F3E5BF`
- **Git LF blob SHA-256:** `15F709A77361DF97C2C277FC6E5864770209E62E03CA394F93B657C86E1AA114`
- **Git blob SHA-1:** `3c0b3de5c6981beb579ee97b6ec7109c012d32c9`

Composition: fresh native Rust AST (`40` findings from `samples/mock-repo`,
`status=complete`), binary scanner (`13` findings), Member 3 post-fix TLS
(`1` finding, `X25519MLKEM768`, residual `RSA-2048` `68 high`), and automated
`policy-gate` config findings (`5` findings via `cbom/config_adapter.py`,
`source: "config"`). Native CycloneDX 1.6 graph: `5` applications, `6`
libraries, `14` dependency nodes, `55` dependency edges, `0` dangling
references.

*Historical baselines retained for traceability: `0effc5f` had 61 findings / 43
assets / 462 tests; `dc05cbe` had 141 findings / 94 components / 509 tests;
`integration/security-final` (31 Dec 2026) had 56 findings / 44 assets / 549
tests / SHA-256 `11193912C5424A2FB3E45EA26814DC1B51B5133C37789CC44AFA832369931620`.*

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

**625/625 fresh passing tests** (2 January 2027, `main` @ `b7d4544` / `cfdc057`):
`cbom` 179, `dashboard` 119, `policy-gate` 101, `scanner-python` 82,
`binary-scanner` 67 (Windows), `remediation-bot` 34 (Go),
`tls-fingerprinter` 17 (Go), `scanner-rust` 14 (native Tree-sitter),
`schema-validation` 12.
*Historical totals: `0effc5f` (462), `dc05cbe` (509), `4aeccd9`/`4a7fb16` (549), `146f645`/`5e4477a` (569), `0258851` (623).*

### Remaining Acceptance Gaps

- Official 19-case mock audit is now **19/19 automated** (`13` active-usage Rust AST + `1` AST header presence + `5` automated `policy-gate` config detections).
- Full-inventory Quantum Readiness Score remains **`N/A`** (`30/45` classified, `scan_status: unverified`); numeric `33.3% → 50.0%` readiness and trend updates are verified separately on controlled snapshots.
- Authoritative production service ownership, Tier-0 criticality, sensitivity, and retention metadata remain pending (controlled `[DEMO]` metadata must not be represented as production evidence).
- `nginx` remediation template is runtime-verified; `apache`, `go`, and `java` templates are generation/syntax-verified only (no live Apache/Go/Java TLS servers).
- Final Review presentation slides, viva, social media video, and GitHub Projects board updates remain external submission deliverables.

Present these limitations transparently during the review.
