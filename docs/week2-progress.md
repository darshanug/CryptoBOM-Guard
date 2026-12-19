# Week 2 Progress – Team Support and Discovery Audit

## Objective
Test TLS findings with the shared CBOM engine, prepare weak-TLS test traffic, and evaluate the AST scanner against known test cases.

## 1. PCAP Capture and TLS Findings

- Captured HTTPS traffic using tcpdump.
- Processed the captured PCAP with the TLS Fingerprinter.
- Inspected ClientHello and ServerHello information, including supported TLS versions, cipher suites and supported groups.
- Generated findings using the team's common JSON structure.

## 2. TLS-to-CBOM Integration Testing

- Tested the TLS findings JSON with Member 4's CBOM engine in a separate clone of the repository.
- The engine accepted one TLS finding with no invalid or duplicate findings.
- Confirmed that the finding was processed as a symmetric AES algorithm entry.
- Generated a CycloneDX 1.6 CBOM.
- Successfully validated the generated CBOM against the CycloneDX 1.6 schema.
- Ran the CBOM engine test suite: 29 tests passed.

Note: This was a separate-clone integration test, not a merged or live integration between the two branches.

## 3. Weak-TLS Test Environment

- Created a local TLS 1.2 test server using OpenSSL.
- Configured the server to use the legacy AES128-SHA cipher for testing.
- Generated a local self-signed certificate for the test environment.
- Captured the client-server exchange into a PCAP file.
- Verified that the TLS Fingerprinter detected the TLS handshake and the TLS_RSA_WITH_AES_128_CBC_SHA cipher suite.
- Fixed host identification so findings without SNI can use the destination IP address.
- Fixed port reporting so findings show the actual server port instead of assuming port 443.
- Fixed ServerHello TLS version detection to fall back to the legacy version when the supported_versions extension is absent; verified TLS 1.2 as 0x0303.
- Reprocessed the weak-TLS PCAP after the fix and confirmed the correct negotiated version and cipher suite.
- Revalidated the resulting finding with the CBOM engine: 1 valid finding, CycloneDX 1.6 schema validation successful, and all 29 CBOM tests passed.
- Tested the resulting TLS finding with the CBOM engine; it was accepted and produced a schema-valid CycloneDX 1.6 CBOM.

Note: The local certificate, private key and PCAP captures are test artifacts and are not intended for source control.

## 4. Discovery Audit – AST Scanner Testing

- Retrieved the AST scanner implementation from the teammate's feature branch without switching or modifying the current project branch.
- Set up an isolated Python virtual environment for testing.
- Ran the scanner's unit tests: all 6 tests passed.
- Scanned four sample source files covering Python, Java, Go and C++.
- The scanner produced 47 findings:
  - 27 security-related findings.
  - 20 informational library-import findings.
- Compared the security findings against the expected cases in the scanner's test suite. All 27 expected cases matched.
- Confirmed that the scan output contained no duplicate findings.
- Inspected the supplied mock JSON fixture: its declared and actual totals matched at 42 findings across 8 unique file paths, with no duplicate findings.

Audit scope and qualification:
- The 27/27 comparison covers planted cases represented in the scanner's tests; it is not an independent measurement of general scanner accuracy.
- The mock JSON is a scanner-output fixture, not an independent ground-truth answer key.
- The four sample source files were scanned; the complete eight-file mock repository was not independently scanned.

## Known Limitations and Pending Work

- The TLS Fingerprinter still needs TCP stream reassembly for handshakes split across packets.
- Some TLS finding severity values remain unknown.
- The CBOM integration was tested using a separate clone and has not yet been merged into a shared workflow.
- Discovery Audit testing covered the available sample files and scanner test expectations, not a full independent ground-truth evaluation.
- Full dashboard and end-to-end integration remain pending.

## Status

The planned PCAP testing, CBOM compatibility checks and weak-TLS lab work were completed. Discovery Audit testing was performed against the available scanner samples and test expectations, with the scope limitations documented above.
