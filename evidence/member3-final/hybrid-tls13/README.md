# TLS 1.3 Hybrid Key Exchange Verification

## Test environment
- Runtime: Go 1.26.8
- Capture interface: Linux loopback (lo)
- Test endpoint: 127.0.0.1:9443

## Runtime handshake
Both client and server completed a TLS 1.3 handshake.

- Negotiated group: X25519MLKEM768
- Cipher suite: TLS_AES_128_GCM_SHA256

## Passive PCAP verification
- Packets captured: 13
- TLS records detected: 5
- Handshake records detected: 2
- ClientHello supported group: 0x11ec (X25519MLKEM768)
- ServerHello negotiated group: 0x11ec (X25519MLKEM768)
- Selected cipher: 0x1301 (TLS_AES_128_GCM_SHA256)

## Structured finding
The generated JSON preserves the TLS version, cipher suite,
key exchange, negotiated group, encryption algorithm and port.

## Certificate limitation
Active certificate inspection was unavailable because the
temporary test server had exited before the scanner attempted
a new connection. Certificate metadata was not verified in
this test.

## Evidence files
- hybrid-mlkem.pcap: captured handshake
- tls-findings.json: structured scanner finding
- scanner-output.txt: scanner execution output
