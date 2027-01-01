# Week 4 – Member 3 Demo Guide

## Overview

This guide demonstrates the TLS Fingerprinter, CBOM compatibility testing and Auto-Remediation Bot.

## Prerequisites

- Ubuntu/WSL2
- Go and Python 3
- Repository branch: feature/tls-fingerprinter
- Weak TLS PCAP capture included in tls-fingerprinter/weak-tls-lab/

## 1. TLS Fingerprinter

Navigate to the scanner:

    cd ~/CryptoBOM-Guard/tls-fingerprinter

Run the offline PCAP analysis:

    go run main.go weak-tls-lab/weak_tls.pcap

Observed results:

- 24 total packets.
- 7 TLS records.
- 4 TLS handshake records.
- ClientHello and ServerHello detected.
- TLS 1.2 legacy version: 0x0303.
- Selected cipher: TLS_RSA_WITH_AES_128_CBC_SHA.
- Findings saved to tls-findings.json.

The finding reports AES with a 128-bit key and severity unknown. The scanner extracts cryptographic information but does not calculate risk scores.

Live capture is also supported:

    sudo go run main.go -live eth0

## 2. CBOM Compatibility Test

This test uses a temporary copy of the teammate's CBOM branch. It does not modify their files or prove that a live integrated pipeline exists.

From the repository root:

    cd ~/CryptoBOM-Guard
    mkdir -p /tmp/cryptobom-week4-test
    git archive origin/feature/cbom-engine cbom | tar -x -C /tmp/cryptobom-week4-test
    cp tls-fingerprinter/tls-findings.json /tmp/cryptobom-week4-test/cbom/sample-inputs/member3-tls-findings.json
    cd /tmp/cryptobom-week4-test/cbom
    python3 cbom_engine.py sample-inputs/member3-tls-findings.json
    python3 schema_validator.py

Previously observed results:

- 1 finding loaded and validated.
- 0 invalid findings.
- 0 duplicates.
- CycloneDX 1.6 schema validation successful.
- AES algorithm, source, host, key size and severity preserved.

## 3. Remediation Bot

Navigate to the bot:

    cd ~/CryptoBOM-Guard/remediation-bot

Test the actual TLS scanner output:

    go run . -input ../tls-fingerprinter/tls-findings.json

Expected behaviour: the finding is safely skipped because it does not contain an explicit target service or actionable remediation issue.

### Synthetic remediation demonstration

The following test input is synthetic, not actual scanner output.

Create the test input:

    cat > /tmp/member3-remediation-demo.json <<'JSON'
    {
      "findings": [
        {
          "id": "DEMO-001",
          "source": "tls",
          "host": "test.example.com",
          "port": 443,
          "algorithm": "AES",
          "key_size": 128,
          "severity": "high",
          "service": "nginx",
          "issue": "TLS 1.0 protocol detected",
          "evidence": "Synthetic test finding"
        }
      ]
    }
    JSON

Run the bot:

    go run . -input /tmp/member3-remediation-demo.json

Expected behaviour: one finding successfully processed and a proposed Nginx configuration displayed in dry-run mode.

The bot generates proposed configuration changes. It does not deploy them or modify running servers.

## 4. Automated Tests

Run the complete test suite:

    go test -v ./...

Run the multi-service regression matrix:

    go test -v -run TestServiceRemediationMatrix ./...

The regression matrix covers Nginx, Apache, Go and Java for legacy TLS protocol and weak-cipher remediation scenarios.

Additional checks:

    go vet ./...
    go build -o /tmp/remediation-bot .

## 5. Limitations

- TCP stream reassembly is not implemented; handshake parsing has packet-level limitations.
- Certificate inspection uses a separate active TLS connection, not certificate extraction directly from the offline PCAP.
- TLS finding severity remains unknown; no risk score is calculated by the fingerprinter.
- The actual TLS finding lacks service and issue metadata, so the bot skips it rather than guessing.
- Synthetic inputs are used to test remediation generation across services.
- Generated configurations are proposals, not deployed configurations.
- Nginx, Apache and Java runtime configuration validation has not been completed.
- CBOM compatibility was tested using a temporary copy of the teammate's branch.
- Live dashboard and Quantum Risk Engine integration are not claimed.

## Demonstration Outcome

The tests demonstrate TLS analysis of a controlled weak-TLS capture, compatibility of its findings with the tested CBOM input format, safe handling of incomplete remediation metadata, and service-specific configuration generation using synthetic test findings.
