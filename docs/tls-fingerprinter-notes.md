# TLS Fingerprinter: verification notes (31 Dec 2026)

## Limitations
- TLS 1.3 encrypts the certificate, so passive capture cannot read it.
- Offline mode may actively connect to the host to inspect the certificate. That reflects the server at analysis time, not necessarily at capture time.
- Live mode does not perform active certificate inspection.

## Results
- Live vs offline (port 8447, TLS 1.2): same finding ID; differences only in certificate source, validity and verification fields.
- Malformed PCAP: 5 hand-made cases and 300 random corruptions of one TLS 1.2 capture; no crash or timeout.
- Ports 8444/8445 (historical TLS 1.0): original servers unavailable, service identity not independently verified.
- Offered cipher suites (from ClientHello) are shown in console output only; the JSON findings record the negotiated suite.
