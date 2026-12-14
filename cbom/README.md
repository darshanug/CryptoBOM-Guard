# Cyclone CBOM Engine

This module is responsible for collecting and normalizing cryptographic findings from source code scanners, binary scanners, and TLS fingerprinting tools.

## Objectives

- Collect cryptographic findings
- Remove duplicate findings.
- Generate a standarized CycloneDX 1.6 CBOM report.
- Support quantum risk score integration.

- ## Technologies

- Python
- JSON
- CycloneDX 1.6

## Development Status

Week 1: Initial module setup.
Week 2: CBOM engine development.

## Usage

Run the CBOM engine and validation tests from the `cbom/` directory:

```bash
python cbom_engine.py
python test_generator.py
python test_validator.py
```

## Output

The engine writes the normalized CycloneDX 1.6 report to `cbom-output.json`.
