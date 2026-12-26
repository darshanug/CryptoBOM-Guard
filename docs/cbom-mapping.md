# CryptoBOM-Guard — CBOM Mapping Documentation

## 1. Overview

The CBOM Engine converts cryptographic findings from static source code scanners, binary scanners and TLS fingerprinters into the standardized CycloneDX 1.6 JSON format.

## 2. Input Sources

- Static AST Scanner
- Binary Signature Scanner
- TLS Fingerprinter

## 3. Processing Workflow

1. Load findings from JSON input files.
2. Validate the common findings format.
3. Merge findings from multiple input sources.
4. Remove exact duplicate findings.
5. Classify cryptographic algorithms.
6. Generate CycloneDX cryptographic asset components.
7. Validate the generated CBOM against the CycloneDX 1.6 schema.

## 4. Field Mapping

| Input Field | CycloneDX Output |
|---|---|
| algorithm | components[].name |
| source | cryptobom-guard:source |
| file | cryptobom-guard:file |
| host | cryptobom-guard:host |
| line | cryptobom-guard:line |
| library | cryptobom-guard:library |
| key_size | cryptobom-guard:key_size |
| severity | cryptobom-guard:severity |
| service | cryptobom-guard:service |
| repository | cryptobom-guard:repository |
| evidence | cryptobom-guard:evidence |
| risk_score | cryptobom-guard:risk_score |

The custom fields are stored in the component properties array.

The service, repository, evidence and risk_score mappings are proposed extensions pending integration verification and team confirmation.

## 5. Cryptographic Asset Structure

Each generated component contains:

- Component type: cryptographic-asset
- Unique BOM reference
- Algorithm name
- Crypto properties with asset type set to algorithm
- Custom properties containing discovery information

## 6. Algorithm Classification

The engine supports basic classification into:

- Asymmetric cryptography
- Symmetric cryptography
- Hash algorithms
- Post-quantum cryptography
- Unknown algorithms

## 7. Risk Score Integration

The proposed risk score range is 0–100.

Risk scores will be supplied by the Quantum Risk Engine during Week 3. The CBOM Engine does not independently calculate quantum risk.

Missing or null risk scores indicate that assessment is pending.

## 8. Validation

The generated CBOM is validated against the official CycloneDX 1.6 JSON schema.

Current local testing results:

- Total sample findings: 3
- Valid findings: 3
- Invalid findings: 0
- Automated tests: 15 passed
- CycloneDX schema validation: Passed

## 9. Security Considerations

Scanner findings must not contain passwords, private keys, access tokens or other sensitive credentials.

## 10. Current Limitations

- Testing currently uses simulated scanner findings.
- Integration with actual scanner outputs is pending.
- Additional tests for optional properties and risk scores are pending verification.
- Detailed protocol, certificate and key asset mapping is not yet implemented.
- Independent schema validation by Member 2 is pending.

## 11. Module Ownership

Member 4 — CBOM Engine, React Dashboard and Project Documentation.

## Week 3 — Quantum Risk Score Support

The CBOM Engine accepts risk scores calculated by the Quantum Risk Engine.

### Risk Score Mapping

| Input Field | CycloneDX Property | Accepted Values |
|---|---|---|
| risk_score | cryptobom-guard:risk_score | Numeric value from 0 to 100 |
| evidence | cryptobom-guard:evidence | Non-empty string |
| severity | cryptobom-guard:severity | Supported severity levels |

### Missing Risk Scores

Missing or null risk scores indicate that risk assessment is unavailable. They must not be interpreted as zero.

### Responsibility Separation

The Quantum Risk Engine calculates risk scores. The CBOM Engine validates and preserves these scores without independently calculating them.

### Regression Testing

Risk property tests cover numeric scores, decimal scores, zero scores, missing scores, null scores, and evidence preservation.

### Integration Status

Compatibility with the actual Quantum Risk Engine output must be verified before final integration.

The current 0–100 scoring range is the CBOM Engine's existing input contract.