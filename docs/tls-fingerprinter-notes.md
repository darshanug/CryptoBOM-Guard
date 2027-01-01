# TLS Fingerprinter: verification notes (31 Dec 2026)

## Limitations
- TLS 1.3 encrypts the certificate, so passive capture cannot read it.
- Offline mode may actively connect to the host to inspect the certificate. That reflects the server at analysis time, not necessarily at capture time.
- Live mode does not perform active certificate inspection.
- Optional metadata fields (`offered_cipher_suites`, `offered_cipher_suite_ids`, `supported_groups`, `supported_group_ids`, `negotiated_group`, `negotiated_group_id`, `certificate_dns_names`) may be absent depending on capture type and TLS version.
- Certificate validity and verification statuses (`certificate_validity_status`, `certificate_verification_status`, `certificate_verification_error`) come from active inspection rather than passive PCAP capture.
- TLS 1.2 negotiated groups are not currently collected.
- The lab certificate verification failure (`x509: cannot validate certificate for 127.0.0.1 because it doesn't contain any IP SANs`) is preserved accurately rather than suppressed.

## Results
- Live vs offline (port 8447, TLS 1.2): same finding ID; differences only in certificate source, validity and verification fields.
- Malformed PCAP: 5 hand-made cases and 300 random corruptions of one TLS 1.2 capture; no crash or timeout.
- Ports 8444/8445 (historical TLS 1.0): original servers unavailable, service identity not independently verified.
- Offered cipher suites, supported groups, and `certificate_dns_names` (when present) are serialized in JSON findings and preserved as namespaced CycloneDX 1.6 properties without inflating negotiated cryptographic asset counts.
