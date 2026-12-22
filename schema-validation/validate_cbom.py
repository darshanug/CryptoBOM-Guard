#!/usr/bin/env python3
"""Validate a CycloneDX CBOM JSON file against the official CycloneDX 1.7 schema.

Usage:
    python3 validate_cbom.py path/to/cbom.json

Exit codes:
    0  CBOM is valid against the schema (prints "OK")
    1  CBOM violates the schema (prints each error with its JSON path)
    2  Missing/unreadable file, invalid JSON, or invalid arguments
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import jsonschema
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

SCHEMA_DIR = Path(__file__).resolve().parent / "schemas"
PRIMARY_SCHEMA = SCHEMA_DIR / "bom-1.7.schema.json"


def load_validator() -> jsonschema.Draft7Validator:
    """Load the bundled official CycloneDX 1.7 schema and its companion schemas."""
    resources = []
    for path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        contents = json.loads(path.read_text(encoding="utf-8"))
        resources.append(
            (contents["$id"], Resource.from_contents(contents, default_specification=DRAFT7))
        )
    registry = Registry().with_resources(resources)
    schema = json.loads(PRIMARY_SCHEMA.read_text(encoding="utf-8"))
    return jsonschema.Draft7Validator(schema, registry=registry)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate a CycloneDX CBOM JSON file against the official CycloneDX 1.7 JSON schema."
    )
    parser.add_argument("cbom", type=Path, help="path to the CBOM JSON file to validate")
    args = parser.parse_args(argv)

    try:
        raw = args.cbom.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        print(f"ERROR: {args.cbom} is not valid UTF-8: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"ERROR: cannot read {args.cbom}: {exc.strerror or exc}", file=sys.stderr)
        return 2

    try:
        cbom = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(
            f"ERROR: {args.cbom} is not valid JSON: {exc.msg} "
            f"(line {exc.lineno}, column {exc.colno})",
            file=sys.stderr,
        )
        return 2

    try:
        validator = load_validator()
    except (OSError, json.JSONDecodeError, KeyError) as exc:
        print(f"ERROR: cannot load bundled CycloneDX schemas: {exc}", file=sys.stderr)
        return 2

    errors = sorted(
        validator.iter_errors(cbom),
        key=lambda err: (tuple(str(part) for part in err.absolute_path), err.message),
    )

    if not errors:
        print("OK")
        return 0

    print(f"INVALID: {len(errors)} schema error(s) in {args.cbom}:")
    for error in errors:
        print(f"  {error.json_path}: {error.message}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
