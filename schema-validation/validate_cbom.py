#!/usr/bin/env python3
"""Validate a CycloneDX CBOM JSON file against the official CycloneDX schema.

Usage:
    python3 validate_cbom.py [--spec-version 1.6|1.7] path/to/cbom.json

The schema version is read from the CBOM's specVersion field unless
--spec-version is given.

Exit codes:
    0  CBOM is valid against the schema (prints "OK")
    1  CBOM violates the schema (prints each error with its JSON path)
    2  Missing/unreadable file, invalid JSON, invalid arguments, or missing or
       unsupported specVersion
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
# Each schema set is (directory, primary schema filename). The 1.6 companion
# schemas live in a subdirectory because spdx.schema.json differs from 1.7's.
SCHEMA_SETS = {
    "1.6": (SCHEMA_DIR / "1.6", "bom-1.6.schema.json"),
    "1.7": (SCHEMA_DIR, "bom-1.7.schema.json"),
}
SUPPORTED_SPEC_VERSIONS = tuple(SCHEMA_SETS)


def load_validator(spec_version: str) -> jsonschema.Draft7Validator:
    """Load the bundled official CycloneDX schema and companions for spec_version."""
    schema_dir, primary_schema = SCHEMA_SETS[spec_version]
    resources = []
    for path in sorted(schema_dir.glob("*.schema.json")):
        contents = json.loads(path.read_text(encoding="utf-8"))
        resources.append(
            (contents["$id"], Resource.from_contents(contents, default_specification=DRAFT7))
        )
    registry = Registry().with_resources(resources)
    schema = json.loads((schema_dir / primary_schema).read_text(encoding="utf-8"))
    return jsonschema.Draft7Validator(schema, registry=registry)


def resolve_spec_version(cbom: object, override: str | None) -> str | None:
    """Pick the schema version from --spec-version or the CBOM's specVersion."""
    supported = ", ".join(SUPPORTED_SPEC_VERSIONS)
    if override is not None:
        if override in SCHEMA_SETS:
            return override
        print(
            f"ERROR: unsupported --spec-version {override!r}; "
            f"supported versions: {supported}",
            file=sys.stderr,
        )
        return None
    if not isinstance(cbom, dict) or "specVersion" not in cbom:
        print(
            f"ERROR: CBOM is missing specVersion; supported versions: {supported} "
            "(or pass --spec-version to override)",
            file=sys.stderr,
        )
        return None
    version = cbom["specVersion"]
    if not isinstance(version, str) or version not in SCHEMA_SETS:
        print(
            f"ERROR: unsupported specVersion {version!r}; "
            f"supported versions: {supported} "
            "(or pass --spec-version to override)",
            file=sys.stderr,
        )
        return None
    return version


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate a CycloneDX CBOM JSON file against the official CycloneDX "
            "1.6 or 1.7 JSON schema."
        )
    )
    parser.add_argument("cbom", type=Path, help="path to the CBOM JSON file to validate")
    parser.add_argument(
        "--spec-version",
        help="override the schema version read from the CBOM (supported: 1.6, 1.7)",
    )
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

    spec_version = resolve_spec_version(cbom, args.spec_version)
    if spec_version is None:
        return 2

    try:
        validator = load_validator(spec_version)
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
