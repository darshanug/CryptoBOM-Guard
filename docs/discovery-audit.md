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
TLS fingerprinter: Initial controlled weak-TLS test completed; subsequent TLS capture mapping and Go service validation are documented in Sections 8C and 8F.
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
- The mocked GitHub workflow does not prove live GitHub publishing.
- The results are controlled-test evidence and not general real-world detection accuracy.

### F. Additional Go TLS service-mapping validation

Date: 31 December 2026

A controlled Go TLS server was started on 127.0.0.1:8447. Its implementation and running process were verified independently.

The TLS Fingerprinter processed a packet capture and identified:
- Negotiated protocol: TLS 1.2
- Cipher suite: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
- Key exchange: ECDHE
- Encryption: AES-128-GCM
- Certificate public key: RSA-2048

The verified endpoint-to-service mapping was applied through the Remediation Bot.

Result:
- Finding processed: TLS-127-0-0-1-8447-C02F
- Service mapped: go
- Structured recommendation generated.
- Remediation status: skipped.
- Reason: Go template supports listener port 443 only; the controlled service used port 8447.

Evidence is stored in evidence/go-tls/.

This verifies TLS fingerprinting and service mapping. It does not demonstrate successful remediation of the port-8447 service.

## 9. Updated Audit Status

Source-code scanner: Earlier controlled audit completed; official mock-repository answer-key test detected 8/8 planted algorithm-file combinations.

Binary scanner: Earlier controlled audit completed; 9/9 selected controlled positive test cases detected.

TLS fingerprinter: Controlled weak-TLS captures verified, including TLS 1.0, TLS 1.2 and TLS 1.3 with hybrid X25519MLKEM768 negotiation. A running Go TLS service on port 8447 was independently verified, fingerprinted and successfully mapped to the Go remediation service. The resulting recommendation was skipped because the Go template supports port 443 only. The five weak settings in the mock TLS configuration remain manually verified, not automatically detected.

Automated remediation PR workflow: Mock GitHub API workflow passed, including branch creation, commit creation and pull-request creation simulation. All four publishing security regression tests passed. A live GitHub PR was subsequently created on 31 December 2026: PR #2, Automated TLS remediation. It contains four generated service configuration files and recommendations.json. The demonstration used supplied fixture findings; scanner-to-PR provenance was not established.

Evidence: Go TLS integration evidence is stored in evidence/go-tls/; mock PR workflow and security test output is stored in evidence/automated-pr/test-results.txt.

Consolidated report: Evidence collected and updated. Final team review and any remaining validation are pending. Results remain limited to the defined controlled test cases.

## Status on 31 Dec 2026
The five weak settings in samples/mock-repo/configs/tls.conf are still verified manually only. The 100% automated detection target is not yet met.


### G. Live GitHub remediation PR validation

Date: 31 December 2026

A live GitHub publishing run successfully created:

- Pull request: https://github.com/Afifafirdous/cryptobom-remediation-test/pull/2
- Branch: remediation/demo-20261231-110431
- Generated configuration files: 4 (nginx, Apache, Go and Java)
- Structured recommendations: recommendations.json
- Total uploaded files: 5
- Findings processed: 4
- Successful generations: 4
- Skipped findings: 0

The safe-service test was also repeated. The unsupported TLS finding was skipped, and because no configurations were generated, publishing was blocked. The pull-request count remained unchanged (2 before, 2 after).

A subsequent mixed-report regression test confirmed that a skipped finding does not block publishing when another finding generates a valid configuration. A separate test confirms that publishing is blocked when no configurations are generated. See the Remediation Bot test `TestPublishingBlockReason`.

Evidence:
- evidence/automated-pr/pr-2.json
- evidence/automated-pr/publish.log
- evidence/automated-pr/safe-service-test.log

Limitation: The live PR demonstration used supplied fixture findings. It validates live GitHub publishing and generated remediation artifacts, but does not establish that the four PR findings originated directly from a fresh scanner run.

## OCI re-check (1 Jan 2027)
The release-branch binary scanner matched 7/7 expected OCI findings. An earlier 0-finding result came from the older scanner on the review branch. Evidence: evidence/member3-final/oci-audit.

## CBOM integration validation (1 Jan 2027)

The release-branch CBOM generator successfully processed one supplied hybrid TLS 1.3 finding and generated a valid CycloneDX 1.6 document (1 valid, 0 invalid).

Preserved fields include the TLS protocol, cipher suite, key exchange, encryption algorithm representation, certificate subject/issuer and key details, service, severity, and risk metadata. The algorithm value AES is represented as the generated component name, not as a separate property.

The following input metadata was not preserved in the generated CBOM: negotiated group and ID, offered cipher suites and IDs, supported groups and IDs, certificate metadata source, certificate validity and verification status/error, and key_size_status.

Limitation: The test input's service value (nginx) was manually supplied. This test validates CBOM generation and field preservation, not automatic service mapping. Evidence: evidence/member3-final/cbom-integration.
