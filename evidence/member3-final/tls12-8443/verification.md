# TLS 1.2 Service Verification

Date: 1 January 2027
Service: Controlled local OpenSSL test server
Address: 127.0.0.1:8443

## Server configuration
- Protocol: TLS 1.2
- Cipher: AES128-SHA
- Certificate subject: CN=localhost

## Handshake verification
- OpenSSL client handshake: successful
- Negotiated protocol: TLS 1.2
- Negotiated cipher: AES128-SHA
- Certificate: self-signed and expired (19 December 2026)

## Packet capture
- Interface: loopback (lo)
- Packets captured: 14
- Packets dropped: 0

## Fingerprinter verification
- Detected protocol: TLS 1.2
- Detected cipher: TLS_RSA_WITH_AES_128_CBC_SHA
- Encryption: AES-128-CBC
- MAC: SHA-1
- Key exchange: RSA
- Certificate metadata: extracted from PCAP
- Certificate public key: RSA 2048

Active certificate inspection failed because the test server had been stopped before the scanner's follow-up connection. Certificate metadata was successfully extracted from the captured handshake.

## Evidence
- tls12-8443.pcap
- scanner-output.txt
- tls-findings.json
