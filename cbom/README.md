# CryptoBOM-Guard - CBOM Engine

## Purpose

The CBOM engine combines static, binary and TLS scanner findings
into a standardized CycloneDX 1.6 cryptographic inventory.

## Processing Pipeline

    JSON inputs
        -> Normalization
        -> Validation
        -> Duplicate removal
        -> Algorithm classification
        -> Native cryptographic asset generation
        -> CycloneDX schema validation

## Main Files

| File | Responsibility |
|---|---|
| cbom_engine.py | Command-line processing pipeline |
| normalizer.py | Scanner format normalization |
| validator.py | Common finding validation |
| processor.py | Classification and duplicate removal |
| generator.py | CycloneDX document generation |
| native_assets.py | Native cryptographic asset relationships |
| risk_metadata.py | Risk and safety metadata validation |
| schema_validator.py | CycloneDX schema validation |

## Supported Metadata

- Scanner source, location and evidence
- Algorithm and key size
- Service and repository mapping
- Binary signature and container layer evidence
- TLS protocol and cipher suite
- Certificate and public-key metadata
- Risk scores and methodology
- Quantum safety classifications
- Remediation recommendations

Missing optional information is not fabricated.

## Installation

From the repository root:

    python -m pip install -r cbom/requirements.txt

## Generate Combined CBOM

    python cbom/cbom_engine.py findings-local.json binary-scanner/examples/cbom/binary-fixtures.json tls-fingerprinter/tls-findings.json

## Validate Output

    python cbom/schema_validator.py

## Run Tests

    python -m unittest discover -s cbom -p "test_*.py" -v

## Output

    cbom/cbom-output.json

## Verified Baseline

December 30, 2026:

- 61 unique scanner findings
- 43 cryptographic asset entries
- 23 scanner observations
- Zero invalid findings
- 149 automated tests passed
- CycloneDX 1.6 schema validation passed

## Limitations

Inventory entries are evidence-based representations, not
necessarily unique deployed cryptographic objects.

Complete risk assessment, service mapping and remediation
results depend on upstream module information.

## References

- ../docs/findings-format.md
- ../docs/cbom-mapping.md

## Module Owner

Dev Kumar Prajapat - Member 4
