# CryptoBOM-Guard - Final Acceptance Checklist

Assessment date: 30 December 2026
Baseline commit: aab26be

## Requirements Traceability

| Milestone | Requirement | Status | Evidence |
|---|---|---|---|
| Week 1 | AST scanning across Python, Java, Go and C++ | Partial alignment | scanner-python/README.md; Python instead of proposed Rust |
| Week 1 | Passive TLS fingerprinting | Partial verification | tls-fingerprinter/; docs/discovery-audit.md |
| Week 2 | Binary and container signature scanning | Verified | docs/MEMBER2_MODULES.md |
| Week 2 | CycloneDX 1.6 CBOM generation | Verified | cbom/examples/combined-cbom.json |
| Mid-review | Strict schema validation | Verified | Both schema validators passed |
| Mid-review | Complete mock discovery coverage | Partial | docs/discovery-audit.md |
| Week 3 | Quantum risk scoring | Partial | Algorithm scoring integrated; sensitivity and retention incomplete |
| Week 3 | Automated remediation PR | Partial | Mock API workflow passed; live PR unverified |
| Week 4 | Changed-file CI policy gate | Implemented | policy-gate/; demonstration PRs 16 and 17 |
| Week 4 | React and D3 dashboard | Implemented | dashboard/; docs/demo-evidence/ |
| Week 4 | Quantum Readiness Score | Partial | Calculation implemented; incomplete classifications |
| Week 4 | Service dependency and remediation progress | Partial | Service mappings and verified remediation outcomes incomplete |
| Final | Documentation | Ready for review | README.md; docs/final-demo-script.md |
| Final | Combined demonstration | Pending rehearsal | docs/final-demo-script.md |
| Final | Presentation slides | Pending | Team preparation required |

## Verified Evidence

- 61 combined scanner findings.
- 43 cryptographic asset entries.
- 23 scanner observations.
- Zero invalid or duplicate findings in the baseline.
- Both CycloneDX 1.6 validators passed.
- 462 passing tests across separate module test runs.
- 37/37 original controlled positive discovery cases.
- 8/8 additional mock source algorithm-file combinations.
- Five TLS configuration entries manually verified.
- Eight mocked GitHub publishing operations verified.
- Independent assessment of the Python Requests repository.

## Outstanding Acceptance Items

| Item | Responsible member |
|---|---|
| Data sensitivity and retention scoring | Member 1 |
| Authoritative service ownership and criticality mapping | Team |
| AST output reuse in policy gate | Member 2 |
| Required CI branch protection | Repository owner |
| Live remediation PR evidence | Member 3 |
| Full automated discovery answer-key coverage | Scanner owners |
| Dashboard refresh verification | Member 4 |
| Final security and consolidated testing | Team |
| Final demonstration and slides | Team |

## Scope and Limitations

The acceptance assessment is based on available implementation,
test results and documented evidence. It is not a certification
of production readiness or exhaustive discovery accuracy.

Historical progress reports remain unchanged.

The original project document and member task sheets define
the acceptance scope. Additional features and cloud deployment
are not required for this finalization exercise.

## Final Approval

- [ ] Outstanding requirements reviewed by owners.
- [x] Final integrated test run completed.
- [x] Dashboard refresh manually verified.
- [x] Basic repository security screening completed.
- [ ] Demonstration rehearsed.
- [ ] Presentation slides prepared.
- [ ] Team approval obtained.
- [ ] Final submission completed.

## Dashboard Automatic Refresh Verification

Date: 30 December 2026

The dashboard was tested using two existing validated CBOM
datasets while the development server was running.

| Metric | Combined dataset | Requests dataset |
|---|---:|---:|
| Unique findings | 61 | 12 |
| Cryptographic asset entries | 43 | 3 |
| Scanner observations | 23 | 9 |

The dashboard updated without manual browser refresh.

The original dataset was restored and its SHA-256 hash
matched the backup.

Result: PASS.

This verifies dynamic CBOM loading, not remediation success.
The two datasets represent different scan targets.

## Final Repository Security Screening

Date: 30 December 2026

- No tracked files matched the selected sensitive-file patterns.
- No selected GitHub token, AWS access key or private-key
  patterns were detected in HEAD.
- No unresolved merge conflict markers were detected.
- Integration diff whitespace checks passed.
- Crypto policy gate and Rust binary scanner workflows exist.

Result: PASS for the selected repository screening checks.

This screening does not establish the absence of all secrets,
historical credential exposure or software vulnerabilities.
Required GitHub branch protection remains unverified.

## Consolidated Final Regression Testing

Date: 30 December 2026

| Module | Passed | Failed |
|---|---:|---:|
| CBOM engine | 162 | 0 |
| React dashboard | 99 | 0 |
| Policy gate | 68 | 0 |
| Rust binary scanner (Windows) | 67 | 0 |
| Remediation bot | 24 | 0 |
| AST scanner and risk scoring | 23 | 0 |
| Independent schema validation | 12 | 0 |
| TLS fingerprinter | 7 | 0 |
| Total | 462 | 0 |

Result: PASS across all eight module test suites.

Additional verification:

- Dashboard lint and production build passed.
- npm audit reported zero vulnerabilities.
- Rust formatting and Clippy checks reported no errors.
- Go vet and build commands reported no errors.
- Both CycloneDX 1.6 validators passed.

### AST Test Execution Correction

The initial AST test run from the repository root produced
six failures and one error because the test suite uses
a relative samples directory.

Re-running from scanner-python resolved the issue.
All 23 tests passed with exit code 0.

No scanner implementation or test expectations were changed.

The test count uses Go top-level tests and the applicable
Windows binary scanner tests.

Passing automated tests does not establish complete project
requirements coverage or production security.

## Phase 4 Audit Corrections & Final Verification (fix/final-audit-corrections)

Date: 30 December 2026 (baseline `0effc5f`)

### Key Corrections Completed

- **AST Scanner (Python/Tree-sitter, disclosed deviation from originally proposed Rust AST)**:
  - Fixed Java `KeyPairGenerator` regex escaping regression in `_java_generator_bindings`.
  - Captured Java `RSA-2048` and `RSA-4096` key sizes as `quantum-vulnerable` inventory (`java-keysize-inventory`) while keeping `< 2048` as `weak-config` (`java-keysize`).
  - Added receiver validation for all Java `getInstance` rules, import-alias resolution (Python/Go), scoped variable-to-literal resolution (Python/Java/Go) with reassignment/shadowing protection, and inventory/PQC rules (`SHA-256`, `SHA-512`, `AES-GCM`, `AES-CBC`, Go `AES`, `X25519`, `ML-KEM`).
  - Independent 71-case audit: **71/71 pass (0 fail)** (up from baseline 37 pass / 34 fail).
- **Risk Scoring (`cryptobom-risk-v2` formula marker)**:
  - Integrated `data_sensitivity` and `retention_years` adjustments (leaving unknown values `unknown`), exact token matching (eliminating `UNIVERSAL`/`RSA` substring false positives), mixed-TLS classical auth exposure detection (`ML-KEM-768` + `RSA` cert → `shor-vulnerable`), invalid key-size detection (`key_size_status="invalid"`), malformed-report `ValueError` rejection, UTF-8 BOM CLI support (`utf-8-sig`), and per-service risk aggregation with `risk_reason` explanations.
  - Distinct AES Grover exposure margins: `AES-128` (`quantum_exposure_score=50`, `risk_score=38`, `medium`, `vulnerable`) vs `AES-256` (`quantum_exposure_score=10`, `risk_score=32`, `low`, `unknown`).
- **CI/CD Policy Gate (`policy-gate/policy_gate.py`)**:
  - Integrated Tree-sitter AST scanning directly into changed-file and `--staged` enforcement, plus optional `--ast-findings <json>`, honoring `allowlist` mandatory justifications, exclusions, deduplication, and exit codes (`0`/`1`/`2`).
- **CBOM Engine & Dashboard**:
  - Added `X25519`, `X448`, `ED25519`, `ED448`, `ML-KEM-*`, `ML-DSA-*`, and hybrid groups to `cbom/processor.py`.
  - Added `hybrid-pq` and `post-quantum` to `cbom/risk_metadata.py`.
  - Forwarded `risk_formula_version`, `risk_reason`, `data_sensitivity`, and `retention_years` through `cbom/generator.py` and `dashboard/src/utils/cbomParser.js`.
  - Surfaced `riskLevel`, `driverAlgorithm`, and `driverReason` in `serviceRisks.js` / `TopRiskyServices.jsx`.
  - Added `hybrid-pq` and `post-quantum` to `quantumMetrics.js` and `QuantumReadiness.jsx` chart, legend, counts, and coverage calculations.

### Updated Consolidated Test Counts

| Module | Passed | Failed |
|---|---:|---:|
| CBOM engine (`cbom`) | 162 | 0 |
| React dashboard (`dashboard`) | 102 | 0 |
| Policy gate (`policy-gate`, incl. 6 AST integration tests) | 74 | 0 |
| Rust binary scanner (`binary-scanner`, Windows) | 67 | 0 |
| AST scanner & risk scoring (`scanner-python`) | 60 | 0 |
| Remediation bot (`remediation-bot`, Go) | 25 | 0 |
| Independent schema validation (`schema-validation`) | 12 | 0 |
| TLS fingerprinter (`tls-fingerprinter`, Go) | 7 | 0 |
| **Total** | **509** | **0** |

### Fresh 3-Scanner Pipeline & External Blockers

- Fresh pipeline generated **141 findings** (`ast_samples=47`, `ast_audit=86`, `binary=5`, `tls=1` from `weak-tls-lab/tls10.pcap`, `demo=2` controlled acceptance fixtures), **0 invalid**, **94 CycloneDX 1.6 components**, `89/94` with `risk_formula_version` (remaining 5 are child native asset components).
- Both CycloneDX 1.6 validators (`cbom/schemas/bom-1.6.schema.json` and `schema-validation/validate_cbom.py`) returned **OK**.
- Remediation bot dry-run generated Nginx hardening preview for `DEMO-VULN-001` (`TLS 1.0 enabled`) and skipped `DEMO-SAFE-001` (`ML-KEM-768`).
- **Remaining external/non-local blockers**: Live GitHub PR creation (mocked verification only) and repository branch-protection enforcement remain pending authorization; final team ownership metadata, demo rehearsal, and slides remain pending.
