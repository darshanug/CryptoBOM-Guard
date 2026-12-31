#!/usr/bin/env python3
"""Check generated CBOM example outputs with the team CBOM engine modules.

Usage:
    python check_with_team_validator.py <team-checkout> [output.json ...]

<team-checkout> is a checkout of the team's feature/cbom-engine branch (either
the repository root or its cbom/ directory). The script loads validator.py and
processor.py from that checkout and validates every finding in each report.
When no report paths are given, the three generated example reports next to
this script are checked.

This script uses only the Python standard library. The team's schema_validator
and generator modules are not imported because schema validation requires the
third-party jsonschema package.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path

DEFAULT_REPORTS = (
    "binary-fixtures.json",
    "weak-image-oci.json",
    "weak-image-classic.json",
)


def locate_cbom_dir(checkout: Path) -> Path:
    candidates = (checkout, checkout / "cbom")
    for candidate in candidates:
        if (candidate / "validator.py").is_file() and (
            candidate / "processor.py"
        ).is_file():
            return candidate.resolve()
    raise SystemExit(
        f"error: could not find validator.py and processor.py under {checkout} "
        "(pass the team/feature/cbom-engine checkout root or its cbom directory)"
    )


def load_team_modules(cbom_dir: Path):
    sys.path.insert(0, str(cbom_dir))
    validator = importlib.import_module("validator")
    processor = importlib.import_module("processor")

    validator_file = Path(getattr(validator, "__file__", "")).resolve()
    processor_file = Path(getattr(processor, "__file__", "")).resolve()
    if validator_file.parent != cbom_dir or processor_file.parent != cbom_dir:
        raise SystemExit(
            "error: imported validator/processor from an unexpected location: "
            f"{validator_file}, {processor_file}"
        )
    return validator, processor


def check_report(path: Path, validator, processor) -> tuple[int, int, int, list[str]]:
    with path.open("r", encoding="utf-8-sig") as handle:
        report = json.load(handle)

    if not isinstance(report, dict):
        return 0, 0, 0, ["JSON root must be an object"]
    if not isinstance(report.get("findings"), list):
        return 0, 0, 0, ["JSON object must contain a 'findings' array"]

    findings = report["findings"]
    errors: list[str] = []
    for index, finding in enumerate(findings, start=1):
        valid, message = validator.validate_finding(finding)
        if not valid:
            errors.append(f"finding {index}: {message}")

    if errors:
        return len(findings), 0, 0, errors

    # Exercise the processor module as the CBOM engine would after validation.
    unique = processor.remove_duplicates(findings)
    processor.summarize_algorithms(unique)
    for finding in findings:
        processor.classify_algorithm(finding["algorithm"])

    return len(findings), len(findings), len(unique), []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate generated CBOM outputs with the team feature/cbom-engine "
            "validator and processor modules."
        )
    )
    parser.add_argument(
        "team_checkout",
        type=Path,
        help="Path to a checkout of team/feature/cbom-engine (root or cbom dir)",
    )
    parser.add_argument(
        "reports",
        nargs="*",
        type=Path,
        help=(
            "Generated JSON reports to check (defaults to the three example "
            "reports next to this script)"
        ),
    )
    args = parser.parse_args(argv)

    cbom_dir = locate_cbom_dir(args.team_checkout)
    validator, processor = load_team_modules(cbom_dir)

    if args.reports:
        reports = args.reports
    else:
        script_dir = Path(__file__).resolve().parent
        reports = [script_dir / name for name in DEFAULT_REPORTS]

    all_ok = True
    total_findings = 0
    total_accepted = 0
    for report_path in reports:
        if not report_path.is_file():
            print(f"FAIL {report_path}: file not found", file=sys.stderr)
            all_ok = False
            continue
        try:
            total, accepted, unique_count, errors = check_report(
                report_path, validator, processor
            )
        except (OSError, json.JSONDecodeError) as error:
            print(f"FAIL {report_path}: {error}", file=sys.stderr)
            all_ok = False
            continue

        total_findings += total
        total_accepted += accepted
        if errors:
            all_ok = False
            print(
                f"FAIL {report_path}: {accepted}/{total} findings accepted",
                file=sys.stderr,
            )
            for message in errors:
                print(f"  {message}", file=sys.stderr)
        else:
            print(
                f"OK {report_path}: {accepted}/{total} findings accepted "
                f"({unique_count} unique after processor deduplication)"
            )

    print(f"Total: {total_accepted}/{total_findings} findings accepted")
    if not all_ok:
        print("RESULT: FAIL", file=sys.stderr)
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
