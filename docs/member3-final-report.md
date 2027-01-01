# Member 3 Final Report (31 Dec 2026)

**Branch for review:** `afifa/remediation-review`

## Completed, with evidence

- **TLS fingerprinter:** Lab captures tested for TLS 1.0, 1.1, 1.2 and TLS 1.3. A real TLS 1.3 handshake negotiated `X25519MLKEM768` with `TLS_AES_128_GCM_SHA256`. Live capture saves findings, and live/offline results matched on the finding, differing only in certificate fields.
- **Malformed PCAP handling:** Tested 5 malformed PCAP cases and 300 random corruptions with no crash or timeout.
- **Remediation:** Demonstrated automated GitHub PR creation using sample findings: https://github.com/Afifafirdous/cryptobom-remediation-test/pull/2. The hybrid TLS finding was safely skipped because it had no target service; no configuration or PR was generated for it.
- **Configuration validation:** Nginx and Apache syntax checks, Go vet and Java compilation passed. Fixed an invalid Apache cipher directive.
- **End-to-end integration:** A TLS 1.0 lab finding was processed through nginx remediation and CycloneDX 1.6 CBOM generation. The output validated successfully. Fixed a host mismatch that had blocked CBOM processing.
- **Hybrid TLS CBOM integration:** The actual X25519MLKEM768 TLS 1.3 capture was parsed and accepted by the CBOM engine. The generated CycloneDX 1.6 output passed schema validation. Identified that the existing CBOM property mapping omitted `negotiated_group`; verified a one-field mapping correction in an isolated engine copy. Shared engine integration remains pending review.
- **Discovery audit:** Binary fixtures 13/13, classic container fixtures 7/7 and OCI fixtures 7/7; 27/27 total findings accounted for, including 14 container-layer source items.

## Open items and limitations

- Five `tls.conf` weaknesses were verified manually only. Automated detection remains to be coordinated with Shivaprasad.
- Work has not yet been reconciled with the integration/final-release branch.
- TLS findings do not currently include a target service name. A service was added manually for the TLS 1.0 CBOM/remediation integration test.
- TLS findings currently use severity `unknown`; this is preserved by the remediation engine and does not establish that the finding is safe.
- A skipped finding can stop PR publishing for the whole report.
- Offered cipher suites are displayed in console output but are not currently included in the structured JSON findings.
- The original captures associated with ports 8444/8445 are historical; their original service identities were not verified. Recreated lab tests are documented separately.
- The hybrid TLS 1.3 test verified the negotiated group and cipher from the PCAP. Certificate metadata was not verified in that particular test because the temporary server had stopped before the scanner's active certificate inspection.

## Additional checks

- GitHub publishing is refused while dry-run mode is enabled.
- Findings with severity `info` do not generate remediation; severity `unknown` is preserved and remains eligible for remediation evaluation.
- Final regression checks passed: TLS Fingerprinter tests, build and vet; Remediation Bot main-package tests, build and vet.
- The Remediation Bot main package builds successfully. A broad `go build ./...` also attempts to build the `generated-preview` and `templates` directories, which contain template/source files without standalone `main()` functions.
- The hybrid TLS finding reports `X25519MLKEM768` in both `key_exchange` and `negotiated_group`.

## Recreated lab (`evidence/recreated-lab`)

- The generated nginx configuration negotiated `X25519MLKEM768` with TLS 1.3 on port 8450 using a lab certificate.
- Ports 8444 and 8445 were recreated as TLS 1.0 nginx servers and detected by the fingerprinter. These tests do not verify the original historical servers.

## Hybrid TLS 1.3 evidence

Evidence is available under `evidence/member3-final/hybrid-tls13/`:

- `README.md`
- `hybrid-mlkem.pcap`
- `scanner-output.txt`
- `tls-findings.json`
- `cbom-output.json`
- `cbom-integration-test.md`

The CBOM mapping correction was tested only in an isolated copy; it has not been applied to the shared CBOM engine.

## Hybrid end-to-end run (evidence/member3-final/hybrid-e2e)
- TLS 1.0 lab service -> scan -> risk 68 (high) -> PR https://github.com/Afifafirdous/cryptobom-remediation-test/pull/3 -> config applied -> TLS 1.3 with X25519MLKEM768, TLS 1.0 rejected.
- Mixed report: the unsupported finding was skipped and the valid finding was still published.
- Risk remains 68 after the change because the RSA certificate is still quantum-vulnerable.
