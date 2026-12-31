# CBOM Schema Validation Report

## Scope
Validate the team CBOM example against the official CycloneDX JSON schema using the repository validator.

## Validation Target
- Source: `team/feature/cbom-engine` commit `728543a28503600b71ca213f514ad31afe90843c`
- File: `cbom/examples/cbom.json` (blob `1e250ee7033b0057a7ce03d86cbdaa179716c935`)
- Extracted file SHA-256: `282a1cc0469c668fb507e8c5a5af5078c786871ad6b34362e360c3c4bd6cf4dd` (4722 bytes)
- CBOM `specVersion`: `1.6`

## Tooling
- Validator: `schema-validation/validate_cbom.py`
- Python: `Python 3.14.4`
- Libraries: `jsonschema 4.19.2`, `referencing 0.36.2`
- Schema: bundled official CycloneDX 1.6 JSON schema `schema-validation/schemas/1.6/bom-1.6.schema.json` (SHA-256 `3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93`)
- Command: `python3 schema-validation/validate_cbom.py <extracted cbom/examples/cbom.json>`
- Spec version resolution: read from the CBOM's `specVersion` field (`1.6`); no `--spec-version` override was needed.

## Validation Record

| Date | CBOM Version/Build | Schema Version | Result | Notes |
|---|---|---|---|---|
| 2026-12-30 | `cbom/examples/cbom.json` at `team/feature/cbom-engine` commit `728543a28503600b71ca213f514ad31afe90843c` | CycloneDX 1.6 (`bom-1.6.schema.json`) | PASS | Validator printed `OK`; exit code 0 |

## Result and Errors
- Result: `OK`
- Exit code: `0`
- Schema errors: none

```text
OK
```
