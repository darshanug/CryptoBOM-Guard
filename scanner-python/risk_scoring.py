"""Deterministic, explainable risk scoring for AST, binary, and TLS findings."""
import argparse
from copy import deepcopy
import json
import re
from pathlib import Path
import sys


METHODOLOGY = "cryptobom-risk-v1"
SEVERITY_BASE = {
    "critical": 90,
    "high": 75,
    "medium": 55,
    "low": 30,
    "info": 10,
    # TLS and some binary signatures do not carry a normalized severity.
    "unknown": 55,
}
PUBLIC_KEY_TOKENS = (
    "RSA", "ECDSA", "ECDH", "ECDHE", "ECC", "DH", "DIFFIEHELLMAN", "DHE",
    "DSA", "ELGAMAL", "ED25519", "ED448", "X25519", "X448",
)
SYMMETRIC_HASH_TOKENS = ("AES", "DES", "3DES", "RC4", "MD5", "SHA", "BLAKE", "CHACHA", "POLY1305")
PQC_TOKENS = ("MLKEM", "MLDSA", "SLHDSA")
PQC_STATUS_CATEGORIES = {"pqc", "post-quantum", "quantum-safe"}
BROKEN_ALGORITHMS = {"MD5", "SHA1", "DES", "3DES", "RC4"}


def _algorithm_token(value):
    return re.sub(r"[^A-Z0-9]", "", str(value or "").upper())


def classify_quantum(finding):
    """Return a conservative quantum classification and exposure component."""
    algorithm = _algorithm_token(finding.get("algorithm"))
    category = str(finding.get("category", "")).lower()
    rule_id = _algorithm_token(finding.get("rule_id"))
    crypto_fields = " ".join(_algorithm_token(finding.get(field)) for field in (
        "algorithm", "key_exchange", "public_key_algorithm",
        "certificate_public_key_algorithm", "cert_public_key_algorithm", "cipher_suite",
    ))

    # Hybrid groups retain a classical component but also negotiate a PQ KEM.
    if "MLKEM" in crypto_fields and any(token in crypto_fields for token in ("X25519", "SECP256R1", "SECP384R1")):
        return "hybrid-pq", 25

    if any(token in crypto_fields for token in PQC_TOKENS):
        return "post-quantum", 0

    if category == "quantum-vulnerable" or any(token in crypto_fields or token in rule_id for token in PUBLIC_KEY_TOKENS):
        return "shor-vulnerable", 85
    if any(token in crypto_fields or token in rule_id for token in SYMMETRIC_HASH_TOKENS):
        return "grover-impacted", 30
    return "not-assessed", None


def classify_quantum_status(finding, quantum_classification=None):
    """Assign safe/vulnerable/broken/unknown only when the finding supports it."""
    category = str(finding.get("category", "")).strip().lower().replace("_", "-")
    algorithm = _algorithm_token(finding.get("algorithm"))
    rule_id = _algorithm_token(finding.get("rule_id"))
    severity = str(finding.get("severity", "unknown")).strip().lower()

    if category == "broken" or algorithm in BROKEN_ALGORITHMS or any(
        token in rule_id for token in ("MD5", "SHA1", "DES", "3DES", "RC4")
    ):
        return "broken"

    if quantum_classification in {"shor-vulnerable", "hybrid-pq"} or category == "weak-config":
        return "vulnerable"

    key_size = finding.get("key_size")
    if quantum_classification == "grover-impacted" and isinstance(key_size, (int, float)) and not isinstance(key_size, bool):
        if 0 < key_size < 256:
            return "vulnerable"

    pqc_evidence = (
        quantum_classification == "post-quantum"
        and category in PQC_STATUS_CATEGORIES
        and severity in {"info", "low"}
        and any(token in algorithm for token in PQC_TOKENS)
    )
    if pqc_evidence:
        return "safe"

    return "unknown"


def score_finding(finding):
    """Copy one finding and add risk and quantum fields without losing input fields."""
    scored = deepcopy(finding)
    classification, quantum_exposure = classify_quantum(finding)
    severity = str(finding.get("severity", "unknown")).lower()
    base = SEVERITY_BASE.get(severity, SEVERITY_BASE["unknown"])
    # Use conventional half-up rounding so .5 adjustments are stable and clear.
    adjustment = int(quantum_exposure * 0.15 + 0.5) if quantum_exposure is not None else 0
    risk_score = min(100, max(0, base + adjustment))

    if risk_score >= 80:
        risk_level = "critical"
    elif risk_score >= 60:
        risk_level = "high"
    elif risk_score >= 35:
        risk_level = "medium"
    elif risk_score >= 15:
        risk_level = "low"
    else:
        risk_level = "info"

    scored.update({
        "risk_score": risk_score,
        "risk_level": risk_level,
        "quantum_classification": classification,
        "quantum_exposure_score": quantum_exposure,
        "quantum_status": classify_quantum_status(finding, classification),
    })

    source = str(finding.get("source") or finding.get("source_type") or "").lower()
    scanner = str(finding.get("scanner", "")).lower()
    if source in {"binary", "container_layer", "tls"} or "binary" in scanner or "tls" in scanner:
        if classification in {"shor-vulnerable", "hybrid-pq"}:
            key_size = finding.get("key_size")
            tls_cipher_key_size = source == "tls" and not finding.get("public_key_algorithm") and not finding.get("certificate_public_key_algorithm")
            has_reported_key_size = isinstance(key_size, (int, float)) and not isinstance(key_size, bool) and key_size > 0
            scored["key_size_status"] = "reported" if has_reported_key_size and not tls_cipher_key_size else "not-reported"
    return scored


def score_report(report):
    """Copy a scanner report and enrich each finding with deterministic scores."""
    if isinstance(report, list):
        findings = report
        scored = {"total_findings": len(findings)}
    elif isinstance(report, dict):
        findings = report.get("findings", [])
        scored = deepcopy(report)
    else:
        raise TypeError("scanner report must be a JSON object or findings array")
    scored["findings"] = [score_finding(finding) for finding in findings]
    if isinstance(report, dict):
        scored["risk_scoring"] = {
            **report.get("risk_scoring", {}),
            "methodology": METHODOLOGY,
            "version": "1.0",
            "quantum_status_methodology": "cryptobom-status-v1",
        }
    else:
        scored["risk_scoring"] = {
            "methodology": METHODOLOGY,
            "version": "1.0",
            "quantum_status_methodology": "cryptobom-status-v1",
        }
    return scored


def main():
    parser = argparse.ArgumentParser(description="Apply CryptoBOM-Guard risk scoring to a scanner JSON report")
    parser.add_argument("input", help="scanner JSON report object or findings array")
    parser.add_argument("--out", help="write scored report to this path (stdout if omitted)")
    args = parser.parse_args()
    try:
        report = json.loads(Path(args.input).read_text(encoding="utf-8"))
        output = json.dumps(score_report(report), indent=2)
    except (OSError, json.JSONDecodeError, TypeError, AttributeError) as exc:
        sys.exit(f"Could not score report: {exc}")
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
    else:
        print(output)


if __name__ == "__main__":
    main()
