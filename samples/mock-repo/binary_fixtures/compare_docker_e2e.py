#!/usr/bin/env python3
"""Compare a Docker end-to-end CBOM scan against the Member 2 answer key.

The scanner is run with ``--format cbom``. That format follows the CBOM
findings contract: ``file_path`` becomes ``file``, ``source_type`` becomes the
contract ``source`` value (``binary`` for binary findings), ``severity`` is
normalized (``warning`` becomes ``medium``), and required nullable fields
(``host``, ``line``, ``library``, ``key_size``) are always present. The
checked-in answer keys are in the scanner's raw array format, so those
documented format projections are applied to the expected rows before
comparison.

Every other field is compared exactly as a multiset, including
``matched_signature``, ``offset`` (when present), ``algorithm``,
``severity``, ``confidence``, ``evidence``, and ``scanner``. Duplicate
findings (for example both SHA-1 findings in ``weak_service.elf``) are counted.
Only ``layer_id`` is ignored, because Docker layer digests change on every
build.

Expected findings are assembled from the checked-in fixtures:

* ``expected_findings_weak_image_classic.json`` and
  ``expected_findings_weak_image_oci.json`` for ``weak_service.elf``. Both
  files describe the same seven findings and are verified equivalent after
  ``layer_id`` is dropped.
* The ``stripped_service.elf`` rows in
  ``expected_findings_binary_fixtures.json``, mapped to the root in-image path
  used by the Dockerfile.

Exit code 0 only when there are zero missed and zero extra findings; otherwise
1. Invalid input or fixture errors return 2.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

FIXTURE_DIR = Path(__file__).resolve().parent
CLASSIC_EXPECTED_FILE = "expected_findings_weak_image_classic.json"
OCI_EXPECTED_FILE = "expected_findings_weak_image_oci.json"
BINARY_EXPECTED_FILE = "expected_findings_binary_fixtures.json"
STRIPPED_FILENAME = "stripped_service.elf"
STRIPPED_IN_IMAGE_PATH = "stripped_service.elf"

CBOM_SOURCE_FOR_SOURCE_TYPE = {
    "binary": "binary",
    "container_layer": "binary",
}
CBOM_SEVERITY_MAP = {
    "info": "info",
    "warning": "medium",
    "high": "high",
}
CBOM_NULLABLE_FIELDS = ("host", "line", "library", "key_size")


def load_findings(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if isinstance(data, dict):
        if "findings" not in data:
            raise ValueError(f"{path}: JSON object has no 'findings' array")
        findings = data["findings"]
    elif isinstance(data, list):
        findings = data
    else:
        raise ValueError(f"{path}: JSON root must be an object or array")
    if not isinstance(findings, list):
        raise ValueError(f"{path}: 'findings' must be an array")
    for index, finding in enumerate(findings, start=1):
        if not isinstance(finding, dict):
            raise ValueError(f"{path}: finding {index} is not an object")
    return findings


def canonical_expected(
    finding: dict[str, Any],
    origin: str,
    file_override: str | None = None,
) -> dict[str, Any]:
    """Project a raw expected finding into CBOM shape and drop layer_id."""
    file_path = finding.get("file_path")
    source_type = finding.get("source_type")
    severity = finding.get("severity")
    if not isinstance(file_path, str) or not file_path.strip():
        raise ValueError(f"{origin}: finding has no file_path")
    if source_type not in CBOM_SOURCE_FOR_SOURCE_TYPE:
        raise ValueError(f"{origin}: unexpected source_type {source_type!r}")
    if not isinstance(severity, str) or severity not in CBOM_SEVERITY_MAP:
        raise ValueError(f"{origin}: unexpected severity {severity!r}")

    canonical: dict[str, Any] = {
        "algorithm": finding.get("algorithm"),
        "confidence": finding.get("confidence"),
        "evidence": finding.get("evidence"),
        "file": file_override if file_override is not None else file_path,
        "matched_signature": finding.get("matched_signature"),
        "scanner": finding.get("scanner"),
        "severity": CBOM_SEVERITY_MAP[severity],
        "source": CBOM_SOURCE_FOR_SOURCE_TYPE[source_type],
    }
    if "offset" in finding:
        canonical["offset"] = finding["offset"]
    for field in CBOM_NULLABLE_FIELDS:
        canonical[field] = None
    for field in ("algorithm", "confidence", "evidence", "matched_signature", "scanner"):
        if not isinstance(canonical[field], str) or not canonical[field].strip():
            raise ValueError(f"{origin}: finding has invalid {field}")
    return canonical


def canonical_actual(finding: dict[str, Any], origin: str) -> dict[str, Any]:
    """Drop only layer_id from an actual CBOM finding."""
    canonical = {key: value for key, value in finding.items() if key != "layer_id"}
    required = {
        "algorithm",
        "confidence",
        "evidence",
        "file",
        "host",
        "key_size",
        "library",
        "line",
        "matched_signature",
        "scanner",
        "severity",
        "source",
    }
    missing = sorted(required - canonical.keys())
    if missing:
        raise ValueError(f"{origin}: finding missing fields: {', '.join(missing)}")
    return canonical


def finding_key(finding: dict[str, Any]) -> str:
    return json.dumps(finding, sort_keys=True, separators=(",", ":"))


def load_expected_counter() -> tuple[Counter[str], dict[str, dict[str, Any]]]:
    classic = [
        canonical_expected(item, CLASSIC_EXPECTED_FILE)
        for item in load_findings(FIXTURE_DIR / CLASSIC_EXPECTED_FILE)
    ]
    oci = [
        canonical_expected(item, OCI_EXPECTED_FILE)
        for item in load_findings(FIXTURE_DIR / OCI_EXPECTED_FILE)
    ]
    if Counter(map(finding_key, classic)) != Counter(map(finding_key, oci)):
        raise ValueError(
            f"{CLASSIC_EXPECTED_FILE} and {OCI_EXPECTED_FILE} differ after "
            "projection to CBOM shape and dropping layer_id"
        )

    binary_expected: list[dict[str, Any]] = []
    for item in load_findings(FIXTURE_DIR / BINARY_EXPECTED_FILE):
        file_path = item.get("file_path", "")
        if (
            item.get("source_type") == "binary"
            and Path(str(file_path)).name == STRIPPED_FILENAME
        ):
            binary_expected.append(
                canonical_expected(
                    item,
                    BINARY_EXPECTED_FILE,
                    file_override=STRIPPED_IN_IMAGE_PATH,
                )
            )

    expected = classic + binary_expected
    keyed = {finding_key(item): item for item in expected}
    return Counter(map(finding_key, expected)), keyed


def print_mismatches(
    label: str,
    counter: Counter[str],
    known: dict[str, dict[str, Any]],
) -> None:
    total = sum(counter.values())
    print(f"{label} ({total}):")
    if not counter:
        print("  (none)")
        return
    for key, count in sorted(counter.items()):
        finding = known[key]
        print(
            f"  [{count}x] {finding['file']}: {finding['algorithm']} | "
            f"{finding['matched_signature']} | severity={finding['severity']}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Compare scanner --format cbom output with the Docker e2e expected "
            "findings, ignoring only layer_id."
        )
    )
    parser.add_argument(
        "actual",
        type=Path,
        help="CBOM JSON file emitted by binary-signature-engine --format cbom",
    )
    args = parser.parse_args(argv)

    try:
        actual_findings = load_findings(args.actual)
        actual_list = [
            canonical_actual(item, str(args.actual)) for item in actual_findings
        ]
        expected_counter, expected_items = load_expected_counter()
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2

    actual_counter = Counter(map(finding_key, actual_list))
    actual_items = {finding_key(item): item for item in actual_list}
    known = {**expected_items, **actual_items}
    missed = expected_counter - actual_counter
    extra = actual_counter - expected_counter
    layer_ids = sorted(
        {
            str(item.get("layer_id"))
            for item in actual_findings
            if isinstance(item, dict) and item.get("layer_id") is not None
        }
    )

    print(f"Actual findings: {len(actual_list)}")
    print(f"Expected findings: {sum(expected_counter.values())}")
    print(f"Actual layer_id values ignored: {', '.join(layer_ids) or '(none)'}")
    print(
        "Expected container fixtures equivalent ignoring layer_id: "
        f"{CLASSIC_EXPECTED_FILE} == {OCI_EXPECTED_FILE}: yes"
    )
    print_mismatches("Missed findings (expected but not found)", missed, known)
    print_mismatches("Extra findings (found but not expected)", extra, known)
    print(f"Summary: missed={sum(missed.values())} extra={sum(extra.values())}")

    if missed or extra:
        print("RESULT: FAIL")
        return 1
    print(
        "RESULT: PASS - exact finding multiset match ignoring only layer_id "
        "(after documented raw-to-CBOM field and severity projection)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
