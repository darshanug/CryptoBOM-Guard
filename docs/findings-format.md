# Common Cryptographic Findings Format

## Purpose

This document defines a proposed common JSON format
for collecting cryptographic findings from different
scanner modules in CryptoBOM-Guard.

The standardized format will help the CBOM engine
process and integrate findings from multiple sources.

## Supported Scanner Modules

- AST Source Code Scanner
- Binary Signature Scanner
- TLS Fingerprinter

## JSON Field Definitions

| Field | Type | Description |
|---|---|---|
| source | String | Scanner generating the finding |
| file | String or null | Path of the affected file |
| host | String or null | Network endpoint |
| line | Integer or null | Source code line number |
| algorithm | String | Detected cryptographic algorithm |
| library | String or null | Cryptographic library name |
| key_size | Integer or null | Cryptographic key size in bits |
| severity | String | Preliminary security risk level |

## Accepted Source Values

- static
- binary
- tls

## Accepted Severity Values

- critical
- high
- medium
- low
- info
- unknown

## Format Rules

1. All scanner outputs must use valid JSON.
2. All findings must be stored inside the findings array.
3. Each finding must contain the defined fields.
4. Unavailable or non-applicable information must use null.
5. Key sizes must be represented in bits.
6. Unknown severity must be marked as unknown.
7. Sensitive credentials and private keys must not be included.

## Integration Workflow

Scanner Output
-> Common JSON Format
-> CBOM Engine
-> Quantum Risk Scoring
-> Dashboard

## Sample Findings

Refer to common-findings.json for example findings.

The sample findings are illustrative and do not
represent actual scan results.

## Development Status

Week 1: Proposed common findings format and documentation.

Week 2: Integration with the CycloneDX CBOM engine.

Week 3: Quantum risk score integration.

## Maintainer

Member 4 - CBOM Engine and Dashboard

## Review Status

Pending review and approval by the scanner module developers.