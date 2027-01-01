# Controlled TLS 1.0 Service Verification

Date: 31 December 2026
Environment: Localhost test services
Certificate: CN=localhost (self-signed, expired)

## Port 8444
- Bind address: 127.0.0.1
- Protocol negotiated: TLS 1.0
- Cipher: AES128-SHA
- Handshake: Successful
- Capture: 14 packets, 0 dropped
- Scanner: TLS 1.0 and selected cipher detected
- Certificate: RSA 2048, CN=localhost, extracted from PCAP

## Port 8445
- Bind address: 127.0.0.1
- Protocol negotiated: TLS 1.0
- Cipher: AES128-SHA
- Handshake: Successful
- Capture: 14 packets, 0 dropped
- Scanner: TLS 1.0 and selected cipher detected
- Certificate: RSA 2048, CN=localhost, extracted from PCAP

## Certificate inspection limitation
Active certificate inspection failed because the scanner's active TLS client did not support TLS 1.0. Certificate metadata was successfully extracted from both packet captures.

## Evidence directories
- tls10-8444/
- tls10-8445/

The test servers were bound to localhost only.
