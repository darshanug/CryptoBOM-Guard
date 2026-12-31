# Member 3 final report (31 Dec 2026)
Branch for review: afifa/remediation-review

## Completed, with evidence
- TLS fingerprinter: lab captures for TLS 1.0, 1.2 and 1.3 (X25519MLKEM768). Live capture now saves findings; live and offline results matched on the finding, differing only in certificate fields.
- Malformed PCAP: 5 cases and 300 random corruptions, no crash or timeout.
- Remediation: real PR https://github.com/Afifafirdous/cryptobom-remediation-test/pull/2 (sample findings). Safe hybrid finding created no PR.
- Configs: nginx and Apache syntax tests, go vet and javac passed. Fixed an invalid Apache cipher directive.
- End to end: TLS 1.0 lab finding -> nginx remediation -> CycloneDX 1.6 CBOM, validated. Fixed a host mismatch that blocked CBOM processing.
- Discovery audit: binary 13/13, classic container 7/7, OCI 7/7, 14 source items accounted for.

## Open items and limitations
- Five tls.conf weaknesses are verified manually only; detection to be coordinated with Shivaprasad.
- Not yet reconciled with integration/final-release.
- TLS findings carry no service name; it was added by hand for the CBOM test.
- TLS findings have severity "unknown".
- One skipped finding stops PR publishing for the whole report.
- Offered cipher suites appear in console output, not in JSON.
- Ports 8444/8445: historical captures, service identity not verified.
