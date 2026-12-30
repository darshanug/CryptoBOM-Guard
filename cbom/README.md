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

# CryptoBOM-Guard — CBOM Engine

## Overview

The CBOM Engine normalizes cryptographic findings from static scanners, binary scanners and TLS fingerprinters into CycloneDX 1.6 JSON format.

## Features

- Common JSON input validation
- Multiple scanner input processing
- Duplicate finding removal
- Cryptographic algorithm classification
- CycloneDX CBOM generation
- Schema validation
- Automated testing

## Requirements

- Python 3
- jsonschema

## Installation

Run from the project root:

`python -m pip install -r cbom/requirements.txt`

## Generate CBOM

`python cbom/cbom_engine.py`

## Process Multiple Scanner Inputs

`python cbom/cbom_engine.py cbom/sample-inputs/static-findings.json cbom/sample-inputs/binary-findings.json cbom/sample-inputs/tls-findings.json`

## Validate CBOM

`python cbom/schema_validator.py`

## Run Automated Tests

`python -m unittest discover -s cbom -p "test_*.py" -v`

## Output

The generated CBOM is saved at:

`cbom/cbom-output.json`

## Documentation

Refer to:

- `docs/findings-format.md`
- `docs/cbom-mapping.md`

## Current Limitations

- Integration with actual scanner outputs is pending.
- Risk scores will be supplied by the Quantum Risk Engine in Week 3.
- Independent schema validation by Member 2 is pending.

## Module Owner

Dev Kumar Prajapat — Member 4

CBOM Engine, React Dashboard and Project Documentation.

## Week 2 Status

All Week 2 CBOM Engine deliverables, schema validation, and unit tests are complete.