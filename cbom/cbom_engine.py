import argparse
import json
from pathlib import Path

from validator import validate_finding
from remediation_mapper import merge_recommendations
from generator import generate_cbom, save_cbom
from processor import remove_duplicates, summarize_algorithms


BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "common-findings.json"
OUTPUT_FILE = BASE_DIR / "cbom-output.json"


def load_findings(file_path, allow_incomplete=False):
    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("JSON root must be an object.")

    if "findings" not in data:
        raise ValueError("Missing findings field.")

    if not isinstance(data["findings"], list):
        raise ValueError("Findings must be a list.")

    scan_status = data.get("scan_status")
    if scan_status == "incomplete" and not allow_incomplete:
        raise ValueError(
            f"Incomplete scanner report rejected: {file_path} "
            "(pass --allow-incomplete to ingest partial findings)."
        )

    return data["findings"]


def load_multiple_findings(file_paths, allow_incomplete=False):
    combined_findings = []

    for file_path in file_paths:
        findings = load_findings(file_path, allow_incomplete=allow_incomplete)

        print(f"Loaded {len(findings)} findings from {file_path}")

        combined_findings.extend(findings)

    return combined_findings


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
        "--allow-incomplete",
        action="store_true",
        help="Allow ingestion of partial findings from reports with scan_status='incomplete'"
    )

    args = parser.parse_args()
    input_files = args.inputs or [INPUT_FILE]

    try:
        findings = load_multiple_findings(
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

        # Classify cryptographic algorithms
        summary = summarize_algorithms(unique_findings)

        print("\nAlgorithm Summary:")

        for category, count in summary.items():
            print(f"{category}: {count}")

        # Generate and save CycloneDX CBOM
        cbom = generate_cbom(unique_findings)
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
