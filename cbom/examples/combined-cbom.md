# Combined Scanner CBOM Example

## Purpose

This example demonstrates the integration of AST,
binary and TLS scanner reports with risk scoring
and CycloneDX 1.6 CBOM generation.

## Input Distribution

| Scanner | Findings |
|---|---:|
| AST | 47 |
| Binary | 13 |
| TLS | 1 |
| Total | 61 |

## Validation Results

- Valid findings: 61
- Invalid findings: 0
- Duplicate findings removed: 0
- Cryptographic asset entries: 43
- Scanner observations: 23

## Native Asset Distribution

- Algorithms: 40
- Protocols: 1
- Certificates: 1
- Related cryptographic material: 1

## Schema Validation

Both repository validators accepted the generated
CBOM against CycloneDX 1.6.

    python cbom/schema_validator.py cbom/examples/combined-cbom.json
    python schema-validation/validate_cbom.py cbom/examples/combined-cbom.json

## Limitations

This example uses scanner reports from controlled
project samples and fixtures.

It does not represent a production environment.

Service ownership remains incomplete. Missing risk
or quantum safety classifications must not be
interpreted as safe assets.

Remediation availability does not establish that
a configuration change has been deployed.

The finding count is not a measurement of overall
scanner detection accuracy.
