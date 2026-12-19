# CryptoBOM-Guard – Discovery Audit Report

## 1. Objective

The Discovery Audit evaluates whether the project's cryptographic scanners
can identify known cryptographic weaknesses in controlled test cases.

The audit covers three detection layers:
- Source code scanning – Member 1
- Binary scanning – Member 2
- Live TLS scanning – Member 3

The project target is 100% detection of the known weaknesses in the
defined test set. This result must not be interpreted as general
real-world scanner accuracy.

## 2. Source Code Scanner Audit

Scanner: AST Scanner (Member 1)

Test method:
- Scanned the supplied sample source files.
- Executed the scanner's unit tests.
- Compared detected findings against the deliberately planted
  weaknesses in the sample files.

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
- 47 findings reported, including 27 security findings and
  20 library-import findings.

Detection rate for planted weaknesses: 27/27 = 100%.

Note: The 47 reported findings are not the same as the 27 planted
weakness test cases. The separate mock.json fixture contains 42
findings and was checked for report consistency; it is not an
independent answer key.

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

A test ELF executable was compiled with references to four
OpenSSL symbols.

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
The repository's signatures.json contains a UTF-8 BOM that caused
JSON parsing to fail. The BOM was removed only from the temporary
audit copy. The original repository file was not modified.

Limitation:
These tests validate selected byte patterns and ELF symbol imports.
They do not establish detection accuracy across arbitrary real-world
binaries.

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

The certificate's RSA-2048 public-key size and the cipher's
AES-128 encryption key size are separate properties.

Limitation:
This validates one controlled weak-TLS configuration. It does not
establish detection accuracy across different TLS servers or
network environments.

## 5. Consolidated Controlled Test Results

| Detection layer | Expected positive cases | Detected |
|-----------------|-------------------------|----------|
| Source code     | 27                      | 27       |
| Binary          | 9                       | 9        |
| Live TLS        | 1                       | 1        |
| Total           | 37                      | 37       |

Observed detection rate on these controlled positive test cases:

37/37 x 100 = 100%

This is a preliminary controlled-test result, not a measurement of
general real-world accuracy. The test cases differ in scope and
methodology, and the audit has not yet covered a broad collection
of real-world applications, binaries, or TLS endpoints.

## 6. Outstanding Work and Limitations

- Coordinate with the respective scanner owners to confirm the
  final test fixtures and expected findings.
- Report and resolve the signatures.json UTF-8 BOM issue.
- Expand testing with additional representative samples.
- Record any missed detections and false positives.
- Perform consolidated review with all team members.
- Verify results before declaring the Discovery Audit complete.

## 7. Current Audit Status

Source-code scanner: Controlled audit completed.
Binary scanner: Controlled audit completed.
TLS fingerprinter: Weak-TLS test completed.
Consolidated report: Preliminary; team review and further validation pending.

