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

## Final Release Verification (`integration/final-release-v2`, 1 January 2027)

*Prior `0effc5f` (462), `dc05cbe` (509), `4aeccd9` (549), and `5e4477a` (569) records remain preserved as historical baselines.*

### Fresh Integrated Test Suite Counts — Phase 20 Final Release Freeze (`2 January 2027`, **625 / 625 Freshly Passed, 0 Failed**)

| Module | Passed | Failed | Checks |
|---|---:|---:|---|
| CBOM engine (`cbom`) | 179 | 0 | Fresh `unittest discover` (`0.47s`) |
| React dashboard (`dashboard`) | 119 | 0 | Fresh `npm test`, `eslint` OK, `vite build` (`841ms`) OK, `npm audit` (`0` vulnerabilities) |
| Policy gate (`policy-gate`, incl. Rust backend & TLS 1.0/1.1 rules) | 101 | 0 | Fresh `unittest discover` (`29.08s`) |
| AST scanner & risk scoring (`scanner-python`) | 82 | 0 | Fresh `unittest discover` (`1.30s`) |
| Binary scanner (`binary-scanner`, Windows) | 67 | 0 | Fresh `cargo test --locked` (`24` unit + `43` CLI) |
| Remediation bot (`remediation-bot`, Go) | 34 | 0 | Fresh `go vet` + `go test -v` |
| TLS fingerprinter (`tls-fingerprinter`, Go) | 17 | 0 | Fresh `go vet` + `go test -v` |
| Native Rust AST scanner (`scanner-rust`) | 14 | 0 | Fresh `cargo fmt --check`, `cargo clippy --locked -D warnings`, `cargo test --locked`, `71/71` reconstructed audit |
| Schema validation (`schema-validation`) | 12 | 0 | Fresh `unittest discover` (`4.23s`) |
| **Fresh Total (all 9 modules)** | **625** | **0** | **`SECRET_HITS=0`, `XSS_HITS=0`, `BOM_IN_GENERATED_INPUTS=0`** |

### Final Published CBOM & Evidence (SHA-256 Verified Identical)

- **Files:** `cbom/examples/combined-cbom.json` & `dashboard/public/cbom.json`
- **SHA-256:** `FE260B258685AE047C1451C1112B5DBBE61CB5998C3358909F2167AFE0F3E5BF`
- **Composition:** `59` findings (`40` native Rust AST + `13` binary + `1` Member 3 post-fix TLS + `5` automated `policy-gate` config findings via `cbom/config_adapter.py`), all scanner inputs scored with `risk_scoring.py`.
- **Assets & coverage:** `45` crypto assets (`40/45` scored, `30/45 (66.7%)` classified: `23` broken, `7` vulnerable, `10` unknown, `5` unscored TLS native child assets); `5` apps, `6` libs, `14` dep nodes, `55` dep edges; `scan_status: unverified`; Quantum Readiness Score `N/A`.
- **Reproducible configs:** `cbom/config/final-ownership-map.json` and `cbom/config/final-lifecycle.json` (`TLS-127-0-0-1-8460-002F` genuine `rescan_verified` citing `after/tls10.log` explicit TLS 1.0 rejection; residual `RSA-2048` risk `68 high`; PR `#3` merge status not assumed).
- **Both CycloneDX 1.6 validators:** `SUCCESS: Valid CycloneDX 1.6 CBOM` / `OK`.
- **Cross-platform Rust AST CI (`53116405089`):** `windows-latest` `success`, `ubuntu-latest` `success`.
- **Independent AST audit & parity:** `71/71` assertions passed; `173/173` exact Python/Rust parity.

### Remaining Limitations

- Live 5-second automatic refresh and runtime dashboard acceptance were **verified on 2 January 2027** via isolated headless Chrome (`5` automatic `GET /cbom.json` polls without reload: published `N/A` → `33.3%` → `50.0%` → restored `59`/`45`/`19`/`N/A`; `0` console errors, `0` failed network requests). Updated visual screenshot refresh of the `1 January 2027` CBOM in `docs/demo-evidence/final/` remains optional.
- Windows stdlib lacks atomic `O_NOFOLLOW` + POSIX inode/dev `fstat` identity verification (mitigated via pre/post-open metadata checks, reparse-point filtering, containment, and bounded reads).
- Controlled `[DEMO]` ownership metadata is not authoritative production CMDB ownership.
- Raw trailing spaces (`Server Name (SNI): `) in Member 3's 6 captured console logs under `evidence/member3-final/` are preserved verbatim.
- **Docker provenance attestation warning (non-fatal):** When scanning BuildKit OCI archives, the binary scanner logs a non-fatal stderr warning for the in-toto/SLSA provenance attestation blob (`docs/evidence/docker-e2e-verification.md`). All expected 10/10 findings still match (`missed=0 extra=0`, exit `0`).
- **Extensionless configuration files:** Policy gate TLS 1.0/1.1 configuration rules are extension-scoped; extensionless config files without matching extensions are outside current rule coverage.
- **Binary/container 27-row audit vs Member 3 artifact:** Freshly reproduced `27/27` exact fixture-row matches across `expected_findings_binary_fixtures.json` (`13/13`), `expected_findings_weak_image_classic.json` (`7/7`), and `expected_findings_weak_image_oci.json` (`7/7`), overlapping on `weak_service.elf` (not 27 unique vulnerabilities). Afifa's separately reported remediation cross-check artifact remains unlocated.
- **TLS metadata limitations:** Optional fields may be absent; certificate validity/verification come from active inspection; TLS 1.2 negotiated groups are not currently collected; the lab self-signed/IP-SAN certificate verification failure is preserved accurately.
- **Remediation bot UTF-8 BOM:** `remediation-bot` uses Go `encoding/json` and rejects UTF-8 BOM JSON inputs (unlike `scanner-python/risk_scoring.py`).
- Required GitHub branch protection, Final Review presentation slides, and PR `#21` merge approval remain pending.
