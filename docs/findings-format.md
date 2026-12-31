# Common Cryptographic Findings Format

## Purpose

Define the shared JSON input contract used by the AST scanner,
binary scanner, TLS fingerprinter and CBOM engine.

## Required Fields

| Field | Type |
|---|---|
| source | String |
| file | String or null |
| host | String or null |
| line | Positive integer or null |
| algorithm | Non-empty string |
| library | String or null |
| key_size | Positive integer or null |
| severity | String |

## Accepted Sources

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

## Optional Integration Fields

| Field | Type |
|---|---|
| service | Non-empty string or null |
| repository | Non-empty string or null |
| evidence | Non-empty string or null |
| risk_score | Number from 0 to 100 or null |
| risk_level | Supported risk level or null |
| quantum_classification | Supported classification or null |
| quantum_exposure_score | Number from 0 to 100 or null |
| risk_methodology | Non-empty string or null |
| quantum_status | safe, vulnerable, broken, unknown or null |
| recommendation | Non-empty string or null |

Supported risk levels are critical, high, medium, low and info.

Supported quantum exposure classifications are shor-vulnerable,
grover-impacted and not-assessed.

## Example

    {
      "findings": [
        {
          "source": "static",
          "file": "sample.py",
          "host": null,
          "line": 10,
          "algorithm": "RSA",
          "library": "cryptography",
          "key_size": 2048,
          "severity": "unknown"
        }
      ]
    }

This example is illustrative.

## Validation Rules

1. Reports must contain a findings array.
2. Every finding must contain all required fields.
3. Unknown or unavailable information must not be invented.
4. Key sizes are measured in bits.
5. Risk scores must be finite numbers within the accepted range.
6. Boolean values are not valid numeric risk scores.
7. Missing risk scores do not represent zero risk.
8. Sensitive credentials and private keys must not be included.

## Integration Workflow

    Scanner reports
        -> Optional upstream risk enrichment
        -> CBOM normalization and validation
        -> CycloneDX inventory generation
        -> Dashboard visualization

## Compatibility

Legacy binary warning severity can be normalized to unknown
while preserving the original severity as evidence.

The current native binary report uses accepted severity values.

## Verification

The integrated CBOM engine successfully processed 61 findings
from all three scanner modules on December 30, 2026.

Final upstream metadata coverage and team approval remain
separate acceptance requirements.

## Maintainer

Member 4 - CBOM Engine and Dashboard
