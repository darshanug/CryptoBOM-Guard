import json
from pathlib import Path
from validator import validate_finding
from generator import generate_cbom, save_cbom


BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "common-findings.json"
OUTPUT_FILE = BASE_DIR / "cbom-output.json"


def load_findings(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("JSON root must be an object.")

    if "findings" not in data:
        raise ValueError("Missing findings field.")

    if not isinstance(data["findings"], list):
        raise ValueError("Findings must be a list.")

    return data["findings"]


def main():
    try:
        findings = load_findings(INPUT_FILE)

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

        print(f"Total Findings: {len(findings)}")
        print(f"Valid Findings: {len(valid_findings)}")
        print(f"Invalid Findings: {invalid_count}")

        if invalid_count:
            print("ERROR: Invalid findings detected.")
            return 1

        cbom = generate_cbom(valid_findings)
        save_cbom(cbom, OUTPUT_FILE)

        print("CBOM generated successfully.")
        print(f"Output: {OUTPUT_FILE}")
        return 0

    except FileNotFoundError as error:
        print(f"ERROR: File not found: {error.filename}")

    except json.JSONDecodeError:
        print("ERROR: Invalid JSON format.")

    except ValueError as error:
        print(f"ERROR: {error}")

    except OSError as error:
        print(f"ERROR: File operation failed: {error}")

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
