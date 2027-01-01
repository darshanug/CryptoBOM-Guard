import json
import sys
from pathlib import Path


def normalize_finding(finding):
    normalized = finding.copy()

    if (
        normalized.get("source") == "binary"
        and normalized.get("severity") == "warning"
    ):
        normalized["original_severity"] = "warning"
        normalized["severity"] = "unknown"

    return normalized


def normalize_report(report):
    if not isinstance(report, dict):
        raise ValueError("Report must be an object")

    findings = report.get("findings")

    if not isinstance(findings, list):
        raise ValueError("Findings must be a list")

    if not all(isinstance(f, dict) for f in findings):
        raise ValueError("Every finding must be an object")

    return {
        **report,
        "findings": [
            normalize_finding(f) for f in findings
        ]
    }


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(
            "Usage: normalizer.py input.json output.json"
        )

    source = Path(sys.argv[1])
    destination = Path(sys.argv[2])

    report = json.loads(
        source.read_text(encoding="utf-8-sig")
    )

    normalized = normalize_report(report)

    destination.write_text(
        json.dumps(normalized, indent=2),
        encoding="utf-8"
    )

    print("Normalized findings:", len(normalized["findings"]))
