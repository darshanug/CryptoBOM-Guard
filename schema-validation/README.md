# CycloneDX CBOM Schema Validation

`validate_cbom.py` validates a CBOM JSON file against the official CycloneDX 1.6 or 1.7 JSON schema using Python's `jsonschema` library. Validation is fully offline: the unmodified official schema files are bundled in `schemas/`.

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
python3 schema-validation/validate_cbom.py --spec-version 1.6 path/to/cbom.json
```

By default the validator reads `specVersion` from the CBOM and validates against the matching bundled schema. Supported versions are **1.6** and **1.7**. Use `--spec-version 1.6` or `--spec-version 1.7` to override the version read from the file (for example, when the document's version field is missing or wrong).

| Result | Output | Exit code |
|---|---|---|
| Valid CBOM | `OK` | 0 |
| Schema violation(s) | `INVALID: N schema error(s)` followed by one `JSON path: message` line per error | 1 |
| Missing/unreadable file, invalid UTF-8/JSON, missing or unsupported `specVersion` (or `--spec-version`), or bad arguments | Error message on stderr listing the supported versions where relevant | 2 |

## Tests

From the repository root:

```sh
python3 -m unittest discover -s schema-validation -p "test_*.py" -v
```

`test_validate_cbom.py` embeds one valid CBOM sample and one invalid CBOM sample. It checks valid and invalid CBOMs for 1.6 and 1.7, schema errors with JSON paths, unknown and missing `specVersion` errors (exit 2 with supported versions listed), the `--spec-version` override and its unsupported-value error, plus the existing missing-file, broken-JSON, and usage-error paths.

## Bundled schemas

`schema-validation/schemas/` contains the official CycloneDX JSON schema files, downloaded unmodified from <https://github.com/CycloneDX/specification> (Apache-2.0). The CycloneDX 1.6 files were downloaded from the `1.6` tag on 2026-12-26; the CycloneDX 1.7 files were downloaded from `master` on 2026-12-22.

### CycloneDX 1.6 (`schemas/1.6/`)

Downloaded from `https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/<file>`:

- `bom-1.6.schema.json` — primary CBOM schema (`3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93`)
- `spdx.schema.json` — SPDX license identifiers referenced by `bom-1.6.schema.json` (`baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e`)
- `jsf-0.82.schema.json` — JSF signature schema referenced by `bom-1.6.schema.json` (`8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae`; byte-identical to the top-level 1.7 copy)

The 1.6 files live in a version subdirectory because its `spdx.schema.json` has the same `$id` as the 1.7 one but different content. `bom-1.6.schema.json` does not reference `cryptography-defs.schema.json`.

### CycloneDX 1.7 (`schemas/`)

- `bom-1.7.schema.json` — primary CBOM schema (`73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce`)
- `spdx.schema.json` (`4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359`)
- `jsf-0.82.schema.json` (`8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae`)
- `cryptography-defs.schema.json` (`0f551d632ed351ffdadfec6f3f4c0583d80f5d21fe9e7abeea310578f0fd3eb5`)
