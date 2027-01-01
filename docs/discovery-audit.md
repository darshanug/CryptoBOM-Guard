# CryptoBOM-Guard – Discovery Audit Report

## 1. Objective

The Discovery Audit evaluates whether the project's cryptographic scanners can identify known cryptographic weaknesses in controlled test cases.

The audit covers three detection layers:
- Source code scanning – Member 1
- Binary scanning – Member 2
- Live TLS scanning – Member 3

The project target is 100% detection of the known weaknesses in the defined test set. This result must not be interpreted as general real-world scanner accuracy.

## 2. Source Code Scanner Audit

Scanner: AST Scanner (Member 1)

Test method:
- Scanned the supplied sample source files.
- Executed the scanner's unit tests.
- Compared detected findings against the deliberately planted weaknesses in the sample files.

Results:

| Language | Expected | Detected |
|----------|----------|----------|
| Python   | 8        | 8        |
| Java     | 9        | 9        |
| Go       | 5        | 5        |
| C++      | 5        | 5        |
| Total    | 27       | 27       |

Additional results:
- 6 unit tests passed.
- 4 source files scanned.
- 47 findings reported, including 27 security findings and 20 library-import findings.

Detection rate for planted weaknesses: 27/27 = 100%.

Note: The 47 reported findings are not the same as the 27 planted weakness test cases. The separate mock.json fixture contains 42 findings and was checked for report consistency; it is not an independent answer key.

## 3. Binary Scanner Audit

Scanner: Binary Signature Engine (Member 2)

Two controlled tests were performed.

### A. Byte-signature detection

| Signature | Expected | Detected |
|-----------|----------|----------|
| AES       | 1        | 1        |
| SHA-1     | 1        | 1        |
| SHA-256   | 1        | 1        |
| RSA OID   | 1        | 1        |
| DES       | 1        | 1        |
| Total     | 5        | 5        |

A clean file was also tested and produced no findings.

### B. ELF symbol detection

A test ELF executable was compiled with references to four OpenSSL symbols.

| Symbol | Algorithm | Result |
|--------|-----------|--------|
| MD5_Init | MD5 | Detected |
| SHA1_Init | SHA-1 | Detected |
| EVP_des_cbc | DES | Detected |
| RSA_generate_key | RSA | Detected |

All four expected symbols were detected.

Additional result:
- 3 Rust unit tests passed.

Combined controlled positive test cases: 9/9 = 100%.

Issue identified:
The repository's signatures.json contains a UTF-8 BOM that caused JSON parsing to fail. The BOM was removed only from the temporary audit copy. The original repository file was not modified.

Limitation:
These tests validate selected byte patterns and ELF symbol imports. They do not establish detection accuracy across arbitrary real-world binaries.

## 4. TLS Fingerprinter Audit

Scanner: TLS Fingerprinter (Member 3)

Test method:
- Created a controlled local TLS 1.2 server.
- Configured it with a legacy cipher suite, AES128-SHA.
- Captured the local network traffic using tcpdump.
- Processed the resulting PCAP with the TLS Fingerprinter.
- Checked the generated JSON finding.

Expected result:
- Detect the TLS handshake.
- Identify TLS 1.2.
- Identify the legacy cipher suite.
- Produce a cryptographic finding.

Actual result:
- TLS handshake records detected.
- TLS 1.2 identified.
- Legacy cipher suite identified as TLS_RSA_WITH_AES_128_CBC_SHA.
- JSON finding generated with algorithm AES and key size 128.

Controlled TLS test: passed.

The certificate's RSA-2048 public-key size and the cipher's AES-128 encryption key size are separate properties.

Limitation:
This validates one controlled weak-TLS configuration. It does not establish detection accuracy across different TLS servers or network environments.

## 5. Initial Consolidated Controlled Test Results

| Detection layer | Expected positive cases | Detected |
|-----------------|-------------------------|----------|
| Source code     | 27                      | 27       |
| Binary          | 9                       | 9        |
| Live TLS        | 1                       | 1        |
| Total           | 37                      | 37       |

Observed detection rate on these controlled positive test cases:

37/37 x 100 = 100%

This is a preliminary controlled-test result, not a measurement of general real-world accuracy. The test cases differ in scope and methodology, and the audit has not yet covered a broad collection of real-world applications, binaries, or TLS endpoints.

## 6. Outstanding Work and Limitations

- Coordinate with the respective scanner owners to confirm the final test fixtures and expected findings.
- Report and resolve the signatures.json UTF-8 BOM issue.
- Expand testing with additional representative samples.
- Record any missed detections and false positives.
- Perform consolidated review with all team members.
- Verify results before declaring the Discovery Audit complete.

## 7. Current Audit Status

Source-code scanner: Controlled audit completed.
Binary scanner: Controlled audit completed.
TLS fingerprinter: Initial controlled weak-TLS test completed; subsequent TLS capture mapping is documented in Section 8C.
Consolidated report: Preliminary; final evidence review pending.

## 8. Additional Official Mock Repository Validation

Date: 30 December 2026

### A. Official source-code answer-key test

The official mock repository was obtained from the project's member2-final-report branch and scanned using the AST scanner.

Results:

| Metric | Result |
|--------|--------|
| Source files scanned | 4 |
| Total findings | 19 |
| Security findings | 12 |
| Supplementary library-import findings | 7 |
| Planted algorithm-file combinations | 8 |
| Combinations detected | 8 |

The eight expected combinations were MD5 and SHA-1 in each of the Python, Java, Go and C++ source files.

All eight combinations were detected (8/8 = 100%).

The 12 security findings represent detected source-code call sites. They are not 12 independent planted weakness categories.

### B. TLS configuration answer-key validation

The official mock repository contains configs/tls.conf, an intentionally weak TLS configuration.

Expected weaknesses identified:

| Configuration | Expected weakness |
|---------------|-------------------|
| TLSv1 | Legacy TLS 1.0 enabled |
| TLSv1.1 | Legacy TLS 1.1 enabled |
| DES-CBC3-SHA | Weak legacy cipher |
| RC4-SHA | Weak stream cipher |
| MD5 | Weak hash algorithm |

The configuration was manually inspected and all five expected weak configuration entries were present.

Result: 5/5 expected entries confirmed by manual inspection.

This result represents answer-key verification, not automated scanner detection.

### C. Controlled TLS capture mapping

Three existing PCAP files were inspected using tcpdump.

| Capture | Endpoint | Protocol evidence | Service identity |
|---------|----------|-------------------|------------------|
| weak_tls.pcap | 127.0.0.1:8443 | TLS 1.2; AES128-SHA | OpenSSL, verified from lab script |
| tls10.pcap | 127.0.0.1:8444 | TLS 1.0 ServerHello; cipher 0x002f | OpenSSL association historical; source unavailable |
| go-tls10.pcap | 127.0.0.1:8445 | TLS 1.0 ServerHello; cipher 0x002f | Go association historical; source unavailable |

The two TLS 1.0 captures contain successful handshake exchanges. Their ServerHello legacy version is 0x0301 and cipher suite is 0x002f (TLS_RSA_WITH_AES_128_CBC_SHA).

The packet captures establish TLS handshake and protocol evidence, but do not independently establish the server implementation (OpenSSL or Go) on ports 8444 and 8445.

The 8443 service is directly documented by the controlled lab script, which starts OpenSSL s_server with TLS 1.2 and AES128-SHA.

### D. Automated remediation PR workflow evidence

A local mocked GitHub API integration test was added to the remediation-bot test suite.

Test: TestPublishFilesCompletesMockGitHubPRWorkflow

The test successfully exercised eight API operations:
- Retrieve base branch SHA.
- Create remediation branch.
- Retrieve base commit tree.
- Upload file blob.
- Create Git tree.
- Create commit.
- Update branch reference.
- Create pull request.

Verification:
- Full remediation-bot Go test suite passed.
- Mock GitHub workflow test passed.
- go vet ./... passed.
- Main remediation executable built successfully.

The mock returned pull request number 42 and a test URL. This was the earlier local simulation, not a live GitHub pull request. A separate live GitHub publishing run was subsequently completed and is documented in Section 8G.

### E. Updated limitations

- The official mock-repository source scan is a separate test run from the earlier 27/27 source audit.
- The TLS configuration answer key was manually inspected; automated configuration scanner detection was not established.
- Server implementation on ports 8444 and 8445 remains independently unverified.
- The mocked GitHub workflow does not prove live GitHub publishing (see Section 8G for the separate test-repository live PR run using supplied fixtures).
- The results are controlled-test evidence and not general real-world detection accuracy.

### G. Live GitHub remediation PR validation

Date: 31 December 2026 (incorporated from Afifa's commits `ae11ea9` and `3b0d12d`)

A live GitHub publishing run successfully created:

- Pull request: https://github.com/Afifafirdous/cryptobom-remediation-test/pull/2
- Branch: `remediation/demo-20261231-110431`
- Generated configuration files: 4 (Nginx, Apache, Go and Java)
- Structured recommendations: `recommendations.json`
- Total uploaded files: 5
- Findings processed: 4
- Successful generations: 4
- Skipped findings: 0

The safe-service test was also repeated. The unsupported TLS finding was skipped, publishing stopped, and the pull-request count remained unchanged (2 before, 2 after).

Evidence:
- `evidence/automated-pr/pr-2.json`
- `evidence/automated-pr/publish.log`
- `evidence/automated-pr/safe-service-test.log`

Limitation: The live PR demonstration used supplied fixture findings. It validates live GitHub publishing and generated remediation artifacts, but does not establish that the four PR findings originated directly from a fresh scanner run or that any production fix was deployed. No separate `27/27` binary/container remediation cross-check commit is present in this repository.

## 9. Updated Audit Status

Source-code scanner: Earlier controlled audit completed; official mock-repository answer-key test detected 8/8 planted algorithm-file combinations.

Binary scanner: Earlier controlled audit completed.

TLS fingerprinter: Controlled TLS 1.2 service verified; two additional TLS 1.0 captures inspected. Official TLS configuration answer key manually verified.

Automated remediation PR workflow: Local mocked API integration test passed; separate live test-repository PR `#2` demonstrated using supplied fixtures (Section 8G).

Consolidated report: Evidence collected; final review and outstanding validation remain pending.

## 10. Independent Integration Verification

Date: 30 December 2026

Verified by Member 4 on Windows using the final integration
working tree containing Member 3 commit 9cd3ea0.

- Remediation engine: 24 top-level tests passed.
- Mock GitHub PR workflow: independently passed.
- TLS fingerprinter: 7 top-level tests passed.
- Go vet and executable builds: no errors reported.

The mocked pull request number 42 and example.test URL
are simulation evidence, not an actual GitHub pull request.

The documentation merge conflict was resolved by retaining
the updated discovery audit supplied by Member 3.

## 11. Official 19-Case Mock-Repository Discovery Audit (`fix/final-audit-corrections`)

Date: 30 December 2026 (baseline `0effc5f`)

Scanned `samples/mock-repo` (`8` source files, `40` total findings) against `samples/mock-repo/ANSWER_KEY.md` (**19** planted source/config weaknesses):

| Category | Count | Details |
|---|---:|---|
| Automated AST active-usage detections | 13 | Python 4/4 (`MD5`, `SHA-1`, `RSA-1024`, `RC4` via `algorithms.ARC4`), Java 4/4 (`MD5`, `SHA-1`, `DES`, `RSA-1024`), Go 3/3 (`MD5`, `SHA-1`, `TLS<1.2 / SSLv3` via `tls.Config.MinVersion: tls.VersionTLS10`), C++ 2/2 (`MD5`, `SHA-1`) |
| Automated AST header/library presence only | 1 | `cpp_service/legacy_crypto.cpp:3` (`#include <openssl/des.h>` reported as `category: "library-import"`, not active `DES` usage) |
| Manually verified config tokens (non-AST) | 5 | `samples/mock-repo/configs/tls.conf`: `TLSv1`, `TLSv1.1`, `DES-CBC3-SHA`, `RC4-SHA`, `MD5` (verified by direct config inspection; `samples/*` is excluded by `policy-gate/policy.yaml`) |
| Missed active source-code calls | 0 | All 13 active source-code weaknesses detected |
| **Total accounted for** | **19** | **13 automated active + 1 header presence + 5 manual config** |

Additional checks:
- `scanner-python/samples/` planted-weakness check: **27/27** non-import detections + **20** library imports (**47** total).
- Independent 71-case AST audit (`%TEMP%\CryptoBOM-Independent-Audit`): **71/71 pass** (baseline: 37 pass / 34 fail).
- `binary_fixtures/build_fixtures.py` produced 7 additional `SHA-256` inventory detections.
- Fresh `policy-gate`: **74/74**, `scanner-python`: **60/60**, `remediation-bot`: **25/25**.

## 12. Phase 19 Final Verification Addendum (`integration/final-release-v2`, 2 January 2027)

*Historical sections above are preserved verbatim.*

- **Current official 19-entry mock answer-key coverage:** **19/19 accounted and automated** (`13` automated active-usage Rust AST detections + `1` AST header-presence detection for `cpp_service/legacy_crypto.cpp:3` `#include <openssl/des.h>` + `5` automated `policy-gate` detections on `samples/mock-repo/configs/tls.conf`: `TLS1.0`, `TLS1.1`, `DES`, `RC4`, `MD5` when `samples/*` exclusion is omitted). Fresh `scanner-rust.exe samples/mock-repo`: `9` files, `40` findings, `status=complete`, `skipped=0`, `parse_errors=0`.
- **Reconstructed 71-assertion AST audit:** `71/71` passed (`scanner-rust/verify_independent_audit.py`). Note: the original standalone 71-row answer-key file was not stored inside `%TEMP%/CryptoBOM-Independent-Audit`; the 71 assertions encode explicit positive and negative expectations reconstructed directly from the four fixture source files.
- **Python/Rust finding parity:** `173/173` exact matches (`samples/mock-repo` `40`, `scanner-python/samples` `47`, audit fixtures `86`).
- **Fresh 27-row binary/container fixture audit (`binary-signature-engine.exe`):**
  - `binary_fixtures/` directory scan: `exit=0`, `13/13` matched (`missing=0`, `extra=0`).
  - `weak_image_classic.tar`: `exit=0`, `7/7` matched (`missing=0`, `extra=0`).
  - `weak_image_oci.tar`: `exit=0`, `7/7` matched (`missing=0`, `extra=0`).
  - **Total:** **`27/27` exact fixture-row matches** across the three answer-key JSON files (`weak_service.elf` appears in all three sets — these are 27 fixture-row expectations across overlapping representations, **not** 27 unique vulnerabilities). Distinct from Member 3's separately reported but unlocated remediation cross-check artifact.
- **Separate Docker E2E verification:** `10/10` exact match (`missed=0`, `extra=0`, exit `0`; non-fatal BuildKit in-toto/SLSA provenance attestation warning documented in `docs/evidence/docker-e2e-verification.md`).
- **Remediation bot handling of binary findings:** Dry-run on `BIN-001` (`MD5`, `source: "binary"`) correctly emitted `REVIEW REQUIRED: Review MD5 usage and replace security-sensitive digest operations` instead of auto-modifying a binary.
- **Live isolated headless Chrome verification (Phase 19 & Phase 20):** Published CBOM overview (`59` findings, `45` crypto assets, `19` observations, `62.9` avg risk, `N/A` readiness), D3 graph (`64` SVG nodes, `61` edges/paths; node click/mouseover verified), services, `X25519MLKEM768` TLS metadata, `TLS1.0` config finding, and `TLS-127-0-0-1-8460-002F` lifecycle rendered with **`0` console errors and `0` failed network requests**. Interactive controls verified live: MD5 search filter (`input[aria-label="Search assets"]` → `Showing 10 of 45`, rows `64 → 29`, reset → `64`), severity filter (`critical` → `21` rows, reset → `64`), and `40` expandable evidence panels (`X25519MLKEM768`, `active_inspection`, `valid`, `failed`, `IP SANs`). Live 5-second auto-refresh verified across **`5` automatic `GET /cbom.json` polls without page reload**: published (`N/A`) → controlled 3-asset snapshot (`33.3%`) → controlled 2-asset snapshot (`50.0%` + Trend) → restored published (`59`/`45`/`19`/`N/A`).
- **Remaining limitations:** Full-inventory Quantum Readiness remains `N/A` (`30/45` classified, `scan_status: unverified`); TLS 1.2 negotiated groups are not collected; extensionless config files remain outside extension-scoped `policy-gate` rules; `remediation-bot` rejects UTF-8 BOM inputs; Apache/Go/Java templates are generation-verified only (`nginx` runtime-verified); authoritative production CMDB ownership is out of scope.
