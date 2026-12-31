# CryptoBOM-Guard - Final Acceptance Checklist

Assessment date: 30 December 2026
Baseline commit: aab26be

## Requirements Traceability

| Milestone | Requirement | Status | Evidence |
|---|---|---|---|
| Week 1 | AST scanning across Python, Java, Go and C++ | Implemented (disclosed deviation) | `scanner-python/README.md`; Python/Tree-sitter instead of proposed Rust AST |
| Week 1 | Passive TLS fingerprinting | Verified (controlled capture) | `tls-fingerprinter/`; `docs/discovery-audit.md` |
| Week 2 | Binary and container signature scanning | Verified | `docs/MEMBER2_MODULES.md`; 67 Windows tests passed |
| Week 2 | CycloneDX 1.6 CBOM generation | Verified | `cbom/examples/combined-cbom.json` & `dashboard/public/cbom.json` (141 findings, 94 components, identical SHA-256) |
| Mid-review | Strict schema validation | Verified | Both `cbom/schema_validator.py` (using `cbom/cbom-output.json`) and `schema-validation/validate_cbom.py` passed |
| Mid-review | Official 19-case mock discovery audit | 19/19 accounted (partial automated coverage) | Verified accounting: 13 automated active-usage + 1 header-presence + 5 manually verified config entries (`docs/discovery-audit.md` §11) |
| Week 3 | Quantum risk scoring (sensitivity, retention, per-service) | Implemented & locally verified | `scanner-python/risk_scoring.py` (`cryptobom-risk-v2`); demo metadata is not production ownership |
| Week 3 | Automated remediation PR | Partial | Mock API & dry-run verified; live PR unverified |
| Week 4 | Changed-file CI policy gate with AST integration | Implemented & locally verified | `policy-gate/`; 74 tests pass; remote GitHub Actions run & branch protection pending |
| Week 4 | React and D3 dashboard | Implemented & locally verified | `dashboard/`; 102 tests, lint & build pass; manual browser verification tracked separately |
| Week 4 | Quantum Readiness Score | Implemented | Correctly returns `N/A` when safety classifications are incomplete (22 `unknown` entries in current dataset) |
| Week 4 | Service dependency and remediation progress | Partial | Controlled `[DEMO]` mappings used; authoritative production ownership pending |
| Final | Documentation | Updated for review | `README.md`; `docs/final-demo-script.md`; `docs/discovery-audit.md` |
| Final | Combined demonstration | Pending rehearsal | `docs/final-demo-script.md` |
| Final | Presentation slides | Pending | Team preparation required |

## Historical Baseline Evidence (`aab26be` / `0effc5f`)

*Superseded by the final `integration/final-release` (`dc05cbe`) verification below; retained for traceability.*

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
- Historical independent assessment of the Python Requests repository (not rerun with the latest scanner).

## Outstanding Acceptance Items

| Item | Status | Responsible member |
|---|---|---|
| Data sensitivity, retention scoring & per-service aggregation | Implemented & locally verified | Member 1 |
| AST integration in policy gate | Implemented & locally verified | Member 2 |
| Authoritative production service ownership & criticality mapping | Pending | Team |
| Remote GitHub Actions verification & required branch protection | Pending | Repository owner |
| Live remediation PR evidence | Pending | Member 3 |
| Presentation, final rehearsal, team approval & submission | Pending (9 updated dashboard screenshots captured in `docs/demo-evidence/final/`) | Team |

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

## Consolidated Final Regression Testing (Historical Baseline `0effc5f`)

*Superseded by the 509-test final release run recorded below.*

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

### Fresh 3-Scanner Pipeline & Independent Member 4 Verification

- Published combined dataset: **141 findings** (`ast_samples=47`, `ast_audit=86`, `binary=5`, `tls=1` historical capture from `weak-tls-lab/tls10.pcap`, `demo=2` controlled acceptance fixtures), **0 invalid**, **94 CycloneDX 1.6 components**, `89/94` with `risk_formula_version` (remaining 5 are child native asset components).
- `cbom/examples/combined-cbom.json` and `dashboard/public/cbom.json` have identical SHA-256 hashes.
- Both CycloneDX 1.6 validators passed (`schema-validation/validate_cbom.py` accepts a file path; `cbom/schema_validator.py` passed after copying the combined CBOM to `cbom/cbom-output.json`).
- Quality checks passed: Rust Clippy, Rust formatting, Go vet (both modules), dashboard lint & production build, and `npm audit` (0 known vulnerabilities).
- Python dependency note: initial dependency-related failures were resolved by installing `jsonschema 4.19.2` and `PyYAML 6.0.3` into the existing AST virtual environment. AST tests must be run from `scanner-python/`.
- Remediation bot dry-run generated an Nginx hardening preview for the actual TLS finding (`TLS-127-0-0-1-8444-002F`, normalized host `127.0.0.1`, port `8444`, `[CONTROLLED DEMO METADATA: service=nginx]`) and skipped the safe `ML-KEM-768` fixture.
- Independent regression verification was performed on commit `dc05cbe` with **509 passing tests, 0 failures** across all eight module suites.
- **Remaining external/non-local blockers**: Remote GitHub Actions verification, live GitHub PR creation (mocked/dry-run only), required branch protection, authoritative production service ownership metadata, updated dashboard screenshot capture, presentation, final rehearsal, team approval, and submission. Production/cloud deployment is outside the original required project scope.

## Final Acceptance Verification (`integration/security-final`, 31 December 2026)

*Latest recorded pre-release integrated results (`integration/pre-release-merge`, based on `4a7fb16`). Prior `0effc5f` (462 tests), `dc05cbe` (509 tests), and `4aeccd9`/`4a7fb16` (549 tests) records are preserved as historical baselines.*

### Final Pre-Release Integrated Test Suite Counts (569/569 Passed)

| Module | Passed | Failed |
|---|---:|---:|
| CBOM engine (`cbom`) | 167 | 0 |
| React dashboard (`dashboard`) | 114 | 0 |
| Policy gate (`policy-gate`) | 83 | 0 |
| AST scanner & risk scoring (`scanner-python`) | 82 | 0 |
| Binary scanner (`binary-scanner`, Windows) | 67 | 0 |
| Remediation bot (`remediation-bot`, Go) | 31 | 0 |
| TLS fingerprinter (`tls-fingerprinter`, Go) | 13 | 0 |
| Schema validation (`schema-validation`) | 12 | 0 |
| **Total** | **569** | **0** |

Additional integrated checks passed (exit `0`): full-repository policy gate (`331` candidate files, `252` scanned, `46` excluded, `33` binary skipped, `0` violations, `0` errors), Rust `cargo fmt --check` & `cargo clippy --all-targets -- -D warnings`, Go `go vet ./...` (both modules), dashboard `eslint`, `vite build`, `npm audit --audit-level=low` (`0` vulnerabilities), fresh `npm ci` + `vite preview` HTTP `200`, both CycloneDX 1.6 validators, and `TLS -> Remediation -> CBOM -> Validators` E2E check.

### Pipeline, CBOM & Dashboard Evidence

- **Independent AST audit**: 71/71 pass.
- **Fresh AST scan** (`samples/mock-repo`): 8 files, 40 findings, 0 skipped, 0 parse errors, `scan_status: complete`.
- **Binary scanner**: 13 findings (`samples/mock-repo/binary_fixtures`).
- **TLS PCAP replay** (`weak-tls-lab/tls10.pcap`, not a live capture): 1 finding (`TLS 1.0 enabled`, `TLS_RSA_WITH_AES_128_CBC_SHA`).
- **Controlled risk demonstration**: 2 findings (`payment-service [Tier-0 DEMO]`: `100 Critical`; `modern-tls-service [DEMO]`: `34 Low`).
- **Combined CBOM**: 56 findings, 0 invalid, 44 cryptographic components, `scan_status: unverified` (not all contributing sources emit unified scan-completeness metadata). Both CycloneDX 1.6 validators passed.
- **Published CBOM SHA-256** (`cbom/examples/combined-cbom.json` & `dashboard/public/cbom.json`, verified identical): `11193912C5424A2FB3E45EA26814DC1B51B5133C37789CC44AFA832369931620`.
- **Dashboard metrics**: 44 assets, 17 observations, 65 graph nodes, 73 graph links, average risk `61.8` (`39` scored, `5` unscored), readiness classification coverage `29/44 (65.9%)`, Quantum Readiness Score `N/A`, quantum exposure coverage `39/44 (88.6%)`, MD5 filter `7 of 44`, remediation recommendation coverage `1/44 (2.3%)` (actual Nginx recommendation content and live remediation are not shown in the screenshots), `payment-service` (controlled demo) `100 Critical`, `nginx` `68 High`, `modern-tls-service` (controlled demo) `34 Low`.
- **Dashboard screenshot evidence**: 9 approved final screenshots captured and documented in `docs/demo-evidence/README.md` (`docs/demo-evidence/final/`), preserving the 8 historical `30 December 2026` baseline screenshots.

### Outstanding Limitations & Pending Items

- Python/Tree-sitter AST implementation instead of originally proposed Rust AST.
- Official 19-case mock audit: 13 automated active-usage detections, 1 header-presence detection, 5 manually verified configuration weaknesses (no claim of 100% automated discovery or complete quantum safety).
- Member 3 evidence clearly separates historical captures (`evidence/historical-tls10/`), recreated labs (`evidence/recreated-lab/`), and current integrated verification (`TLS -> Remediation -> CBOM` E2E pass); the published CBOM uses `weak-tls-lab/tls10.pcap` replay.
- Remediation includes Member 3's test-repo PR `#2` evidence (sample findings), mocked API tests, and dry-run previews; generated remediation proposals do **not** establish deployed production fixes.
- Line-scoped policy allow-list updated for integrated `remediation-bot/main.go` (`[279, 280]`, RC4 `[280]`) and `tls-fingerprinter/main.go` (`[463, 466, 475, 478]`), plus exact file exemptions for 14 inspected Member 3 data/evidence files (full-repo policy gate: `331` candidate files, `0` violations, `0` errors; weak calls remain blocked in all 7 production files).
- Five Member 2 remote GitHub Actions CI runs independently verified via GitHub REST API (`52740938098` `failure` on weak demo, `52740938044` `success`, `52741088289` `success` on clean demo, `52741088249` `success`, `52940731208` `success` on `09f6639`); PRs `#16`/`#17` are closed/unmerged. Required branch protection remains unverified.
- No separate `27/27` binary/container remediation cross-check commit is present in this repository.
- Controlled demonstration metadata (`[DEMO]`) is not authoritative production metadata.
- Final team approval, presentation, rehearsal, and submission pending.
