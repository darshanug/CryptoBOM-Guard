# CycloneDX CBOM Schema Validation

`validate_cbom.py` validates a CBOM JSON file against the official CycloneDX 1.7 JSON schema using Python's `jsonschema` library. Validation is fully offline: the unmodified official schema files are bundled in `schemas/`.

## Requirements

- Python 3.10+
- `jsonschema` 4.18+ (which installs `referencing`)

```sh
python3 -m pip install "jsonschema>=4.18"
```

## Usage

From the repository root:

```sh
python3 schema-validation/validate_cbom.py path/to/cbom.json
```

| Result | Output | Exit code |
|---|---|---|
| Valid CBOM | `OK` | 0 |
| Schema violation(s) | `INVALID: N schema error(s)` followed by one `JSON path: message` line per error | 1 |
| Missing/unreadable file, invalid UTF-8/JSON, or bad arguments | Error message on stderr | 2 |

## Tests

From the repository root:

```sh
python3 -m unittest discover -s schema-validation -p "test_*.py" -v
```

`test_validate_cbom.py` embeds one valid CBOM sample and one invalid CBOM sample, and checks the valid, schema-invalid, missing-file, broken-JSON, and usage-error paths.

## Bundled schemas

`schema-validation/schemas/` contains the official CycloneDX JSON schema files, downloaded unmodified from <https://github.com/CycloneDX/specification/tree/master/schema> on 2026-12-22 (CycloneDX 1.7, Apache-2.0):

- `bom-1.7.schema.json` — primary CBOM schema
- `spdx.schema.json`
- `jsf-0.82.schema.json`
- `cryptography-defs.schema.json`
