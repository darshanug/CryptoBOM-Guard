import argparse
import json
from pathlib import Path

from validator import validate_finding
from remediation_mapper import merge_recommendations
from generator import generate_cbom, save_cbom
from ownership import apply_ownership, load_ownership_map
from processor import remove_duplicates, summarize_algorithms


BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "common-findings.json"
OUTPUT_FILE = BASE_DIR / "cbom-output.json"


def load_findings_with_status(file_path, allow_incomplete=False):
    """Read a scanner JSON file once and return (findings, scan_status)."""
    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("JSON root must be an object.")

    if "findings" not in data:
        raise ValueError("Missing findings field.")

    if not isinstance(data["findings"], list):
        raise ValueError("Findings must be a list.")

    raw_status = data.get("scan_status")
    if raw_status == "incomplete":
        if not allow_incomplete:
            raise ValueError(
                f"Incomplete scanner report rejected: {file_path} "
                "(pass --allow-incomplete to ingest partial findings)."
            )
        status = "incomplete"
    elif raw_status == "complete":
        status = "complete"
    else:
        # Historical reports omitting scan_status remain compatible but unverified.
        status = "unverified"

    return data["findings"], status


def load_findings(file_path, allow_incomplete=False):
    findings, _ = load_findings_with_status(
        file_path, allow_incomplete=allow_incomplete
    )
    return findings


def load_multiple_findings_with_status(file_paths, allow_incomplete=False):
    """Load multiple reports in a single pass and return (combined_findings, combined_status)."""
    combined_findings = []
    statuses = []

    for file_path in file_paths:
        findings, status = load_findings_with_status(
            file_path, allow_incomplete=allow_incomplete
        )
        statuses.append(status)

        print(f"Loaded {len(findings)} findings from {file_path}")

        combined_findings.extend(findings)

    if "incomplete" in statuses:
        combined_status = "incomplete"
    elif statuses and all(s == "complete" for s in statuses):
        combined_status = "complete"
    else:
        combined_status = "unverified"

    return combined_findings, combined_status


def load_multiple_findings(file_paths, allow_incomplete=False):
    findings, _ = load_multiple_findings_with_status(
        file_paths, allow_incomplete=allow_incomplete
    )
    return findings


def main():
    parser = argparse.ArgumentParser(
        description="CryptoBOM-Guard CBOM Engine"
    )

    parser.add_argument(
        "inputs",
        nargs="*",
        type=Path,
        help="Scanner JSON input files"
    )

    parser.add_argument(
        "--recommendations",
        type=Path,
        help="Structured remediation recommendation report"
    )

    parser.add_argument(
        "--ownership-map",
        type=Path,
        help="Explicit JSON mapping of source prefixes and TLS host:port endpoints to services/owners"
    )

    parser.add_argument(
        "--lifecycle",
        type=Path,
        help="Optional JSON file containing validated remediation lifecycle records"
    )

    parser.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="Allow ingestion of partial findings from reports with scan_status='incomplete'"
    )

    args = parser.parse_args()
    input_files = args.inputs or [INPUT_FILE]

    try:
        findings, combined_status = load_multiple_findings_with_status(
            input_files, allow_incomplete=args.allow_incomplete
        )

        valid_findings = []
        invalid_count = 0

        for index, finding in enumerate(findings, start=1):

            if not isinstance(finding, dict):
                print(f"Finding {index}: Invalid data type")
                invalid_count += 1
                continue

            valid, message = validate_finding(finding)

            if valid:
                valid_findings.append(finding)
            else:
                invalid_count += 1
                print(f"Finding {index}: {message}")

        print(f"\nTotal Findings: {len(findings)}")
        print(f"Valid Findings: {len(valid_findings)}")
        print(f"Invalid Findings: {invalid_count}")

        if invalid_count:
            print("ERROR: Invalid findings detected.")
            return 1

        # Remove duplicate findings
        unique_findings = remove_duplicates(valid_findings)

        duplicate_count = len(valid_findings) - len(unique_findings)

        print(f"Duplicate Findings Removed: {duplicate_count}")
        print(f"Unique Findings: {len(unique_findings)}")

        if args.recommendations:
            with args.recommendations.open(encoding="utf-8-sig") as file:
                recommendations = json.load(file)
            unique_findings = merge_recommendations(
                unique_findings, recommendations
            )
            print("Remediation recommendations processed.")

        if args.ownership_map:
            ownership_map = load_ownership_map(args.ownership_map)
            unique_findings = apply_ownership(unique_findings, ownership_map)
            print("Explicit ownership mappings applied.")

        # Classify cryptographic algorithms
        summary = summarize_algorithms(unique_findings)

        print("\nAlgorithm Summary:")

        for category, count in summary.items():
            print(f"{category}: {count}")

        # Generate and save CycloneDX CBOM
        cbom = generate_cbom(unique_findings, include_dependencies=True)
        cbom.setdefault("metadata", {}).setdefault("properties", []).append({
            "name": "cryptobom-guard:scan_status",
            "value": combined_status,
        })
        if args.lifecycle:
            with args.lifecycle.open(encoding="utf-8-sig") as file:
                lifecycle_data = json.load(file)
            if not isinstance(lifecycle_data, list):
                raise ValueError("--lifecycle JSON must be a list of lifecycle records")
            cbom["metadata"]["properties"].append({
                "name": "cryptobom-guard:remediation_lifecycle",
                "value": json.dumps(lifecycle_data, sort_keys=True),
            })
            print(f"Remediation lifecycle records attached: {len(lifecycle_data)}")
        save_cbom(cbom, OUTPUT_FILE)

        print("\nCBOM generated successfully.")
        print(f"Output: {OUTPUT_FILE}")

        return 0

    except FileNotFoundError as error:
        print(f"ERROR: File not found: {error.filename}")

    except json.JSONDecodeError as error:
        print(f"ERROR: Invalid JSON format: {error}")

    except ValueError as error:
        print(f"ERROR: {error}")

    except OSError as error:
        print(f"ERROR: File operation failed: {error}")

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
