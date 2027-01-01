"""Adapter converting policy-gate configuration violations into common findings JSON.

Preserves configuration provenance distinctly from live TLS negotiation, never
invents key sizes, libraries, or service ownership, and deduplicates records
deterministically by (file, line, algorithm).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple


def _clean_text(value: object) -> Optional[str]:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def violations_to_common_findings(
    violations: Sequence[dict],
    *,
    scan_status: str = "complete",
) -> Dict[str, object]:
    """Convert policy-gate JSON violation dicts into a common findings report."""
    if not isinstance(violations, (list, tuple)):
        raise ValueError("violations must be a list")

    findings: List[dict] = []
    seen: set[Tuple[str, int, str]] = set()

    for idx, item in enumerate(violations, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"violation[{idx}] must be an object")
        file_path = _clean_text(item.get("file"))
        algo = _clean_text(item.get("algorithm"))
        line_no = item.get("line")
        if not file_path or not algo:
            raise ValueError(f"violation[{idx}] missing required file or algorithm")
        if isinstance(line_no, bool) or not isinstance(line_no, int) or line_no <= 0:
            raise ValueError(f"violation[{idx}] line must be a positive integer")

        norm_path = file_path.replace("\\", "/")
        dedup_key = (norm_path, line_no, algo.upper())
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        severity = (_clean_text(item.get("severity")) or "unknown").lower()
        evidence = _clean_text(item.get("evidence")) or algo
        message = _clean_text(item.get("message")) or f"Deprecated configuration: {algo}"
        replacement = _clean_text(item.get("replacement"))

        finding = {
            "id": f"CONFIG-{norm_path.replace('/', '-')}-L{line_no}-{algo.upper()}",
            "source": "config",
            "file": norm_path,
            "host": None,
            "line": line_no,
            "algorithm": algo,
            "library": None,
            "key_size": None,
            "service": None,
            "category": "configuration",
            "severity": severity,
            "rule_id": f"policy-gate:{algo.lower()}",
            "issue": message,
            "evidence": evidence,
            "recommendation": f"Replace with {replacement}" if replacement else None,
        }
        findings.append(finding)

    findings.sort(key=lambda f: (f["file"], f["line"], f["algorithm"]))
    return {
        "tool": "policy-gate-config-adapter",
        "scan_status": scan_status,
        "total_findings": len(findings),
        "findings": findings,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    if len(args) != 2:
        print("Usage: python cbom/config_adapter.py <violations.json> <output-findings.json>", file=sys.stderr)
        return 2
    src, dst = Path(args[0]), Path(args[1])
    raw = json.loads(src.read_text(encoding="utf-8-sig"))
    report = violations_to_common_findings(raw)
    dst.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
