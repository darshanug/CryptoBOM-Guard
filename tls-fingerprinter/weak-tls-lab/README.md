# Weak TLS Test Lab

## Purpose

This lab creates a local TLS 1.2 server using the legacy AES128-SHA
cipher suite. It is intended for testing the TLS Fingerprinter against
a deliberately weak TLS configuration.

## Requirements

- OpenSSL
- tcpdump (optional, for packet capture)
- Go TLS Fingerprinter

## Run the Test

From this directory:

```bash
chmod +x run-test.sh
./run-test.sh