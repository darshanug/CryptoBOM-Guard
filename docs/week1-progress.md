# Week 1 Progress – TLS Fingerprinter

## Objective
Develop a Go-based TLS fingerprinter capable of inspecting TLS traffic from PCAP files and live network interfaces.

## Work Completed

- Set up the Go development environment in WSL2 and initialized the TLS Fingerprinter Go module.
- Implemented offline PCAP file reading and TCP/TLS packet detection using gopacket.
- Implemented TLS ClientHello parsing, including:
  - Supported TLS versions
  - Cipher suites
  - Server Name Indication (SNI)
  - Supported groups
- Implemented ServerHello parsing to identify negotiated TLS versions and selected cipher suites.
- Added certificate inspection to retrieve certificate subject, issuer, SANs, validity, signature algorithm, public key algorithm and key size.
- Added live packet capture using libpcap.
- Added support for exporting TLS findings in the team's common JSON format.

## Testing and Results

- Tested PCAP parsing with a sample capture containing 20 packets.
- Detected TCP traffic, TLS records and handshake records.
- Successfully extracted ClientHello information, including SNI and supported TLS parameters.
- Tested certificate inspection against example.com.
- Tested live packet capture on the eth0 interface.

## Deliverables

- Go TLS Fingerprinter implementation.
- PCAP parsing and live capture support.
- TLS handshake and certificate inspection.
- Common JSON findings output.
- Member 3 work plan.

## Known Limitations

- TCP stream reassembly is not implemented; handshake data must be available within an individual captured packet.
- Certificate inspection uses a separate active TLS connection rather than extracting certificates directly from the PCAP.
- Cipher suite coverage is limited to the mappings currently implemented.
- Some finding severity values remain unknown.

## Status

Week 1 implementation and initial testing completed.
