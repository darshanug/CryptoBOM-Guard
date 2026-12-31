"""Deterministic, explainable risk scoring for AST, binary, and TLS findings.

Methodology: cryptobom-risk-v1 (backward-compatible score baseline with
sensitivity, retention, key-size validation, mixed-TLS authentication checks,
and per-service risk aggregation).

Formula (0-100, clamped):
    risk_score = clamp(0, 100,
        SEVERITY_BASE[severity]
        + round_half_up(quantum_exposure_score * 0.15)
        + sensitivity_delta   # only when explicit data_sensitivity is provided
        + retention_delta     # only when explicit retention_years is provided
    )

Risk levels:
    critical: >= 80
    high:     60 - 79
    medium:   35 - 59
    low:      15 - 34
    info:     < 15

Unknown metadata (sensitivity, retention, service ownership, authentication)
is never invented; it remains explicitly unknown.
"""
import argparse
from copy import deepcopy
import json
import math
import re
from pathlib import Path
import sys


METHODOLOGY = "cryptobom-risk-v1"
METHODOLOGY_VERSION = "2.0"
STATUS_METHODOLOGY = "cryptobom-status-v1"

SEVERITY_BASE = {
    "critical": 90,
    "high": 75,
    "medium": 55,
    "low": 30,
    "info": 10,
    # TLS and some binary signatures do not carry a normalized severity.
    "unknown": 55,
}

SENSITIVITY_DELTA = {
    "critical": 15,
    "high": 10,
    "medium": 0,
    "low": -15,
}

PUBLIC_KEY_TOKENS = frozenset({
    "RSA", "ECDSA", "ECDH", "ECDHE", "ECC", "DH", "DIFFIEHELLMAN", "DHE",
    "DSA", "ELGAMAL", "ED25519", "ED448", "X25519", "X448", "XDH",
})
SYMMETRIC_HASH_TOKENS = frozenset({
    "AES", "DES", "3DES", "DESEDE", "RC4", "ARCFOUR",
    "MD5", "SHA", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512",
    "SHA3", "BLAKE", "BLAKE2", "BLAKE3", "CHACHA", "CHACHA20", "POLY1305",
})
PQC_TOKENS = frozenset({
    "MLKEM", "MLKEM512", "MLKEM768", "MLKEM1024",
    "MLDSA", "MLDSA44", "MLDSA65", "MLDSA87",
    "SLHDSA", "KYBER", "DILITHIUM", "SPHINCS",
})
HYBRID_CLASSICAL_TOKENS = frozenset({
    "X25519", "X448", "SECP256R1", "SECP384R1", "P256", "P384",
})
PQC_STATUS_CATEGORIES = frozenset({"pqc", "post-quantum", "quantum-safe"})
BROKEN_TOKENS = frozenset({"MD5", "SHA1", "DES", "3DES", "DESEDE", "RC4", "ARCFOUR"})

_TOKEN_SPLIT_RE = re.compile(r"[^A-Z0-9]+")


def _tokenize(value):
    """Split a cryptographic name into exact uppercase alphanumeric tokens."""
    if not value:
        return set()
    raw = str(value).upper()
    parts = [p for p in _TOKEN_SPLIT_RE.split(raw) if p]
    tokens = set(parts)
    # Also recognize canonical hyphenless forms (e.g. SHA-1 -> SHA1, ML-KEM-768 -> MLKEM768).
    joined = "".join(parts)
    if joined in {"SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "3DES"}:
        tokens.add(joined)
    if re.fullmatch(r"MLKEM(?:512|768|1024)?", joined):
        tokens.add("MLKEM")
        tokens.add(joined)
    if re.fullmatch(r"MLDSA(?:44|65|87)?", joined):
        tokens.add("MLDSA")
        tokens.add(joined)
    if joined.startswith("SLHDSA"):
        tokens.add("SLHDSA")
    # Recognize concatenated hybrid group names such as X25519MLKEM768.
    for pqc in ("MLKEM768", "MLKEM1024", "MLKEM512", "MLKEM"):
        if pqc in joined and joined != pqc:
            tokens.add("MLKEM")
            tokens.add(pqc)
            for cls in ("X25519", "X448", "SECP256R1", "SECP384R1"):
                if cls in joined:
                    tokens.add(cls)
    return tokens


def _fields_tokens(finding, field_names):
    tokens = set()
    for field in field_names:
        tokens.update(_tokenize(finding.get(field)))
    return tokens


def _is_valid_positive_key_size(value):
    """Return True only for strictly positive integers (excluding booleans and floats)."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _validate_key_size_for_algorithm(finding):
    """Validate key_size using algorithm-aware bounds; return (is_valid, issue_msg)."""
    key_size = finding.get("key_size")
    if "key_size" not in finding or key_size is None:
        return True, None
    if not _is_valid_positive_key_size(key_size):
        return False, f"invalid key_size {key_size!r} (must be a positive integer in bits)"

    algo_tokens = _tokenize(finding.get("algorithm"))
    if algo_tokens & PQC_TOKENS:
        # Do not apply classical bit-length bounds to PQC parameter sets.
        if key_size > 65536:
            return False, f"implausible key_size {key_size!r} (exceeds 65536 bits)"
        return True, None
    if "AES" in algo_tokens:
        if key_size not in {128, 192, 256}:
            return False, f"invalid AES key_size {key_size!r} (expected 128, 192, or 256 bits)"
        return True, None
    if "3DES" in algo_tokens or "DESEDE" in algo_tokens:
        if key_size not in {112, 128, 168, 192}:
            return False, f"invalid 3DES key_size {key_size!r} (expected 112, 128, 168, or 192 bits)"
        return True, None
    if "DES" in algo_tokens:
        if key_size > 64:
            return False, f"invalid DES key_size {key_size!r} (expected <= 64 bits)"
        return True, None
    if algo_tokens & {"RSA", "DSA", "DH", "DIFFIEHELLMAN"}:
        if key_size > 16384:
            return False, f"implausible asymmetric key_size {key_size!r} (exceeds 16384 bits)"
        return True, None
    if algo_tokens & {"ECC", "ECDSA", "ECDH", "ED25519", "ED448", "X25519", "X448"}:
        if key_size > 1024:
            return False, f"implausible elliptic-curve key_size {key_size!r} (exceeds 1024 bits)"
        return True, None
    if key_size > 65536:
        return False, f"implausible key_size {key_size!r} (exceeds 65536 bits)"
    return True, None


def _normalize_sensitivity(finding):
    raw = finding.get("data_sensitivity")
    if raw is None:
        return None
    if not isinstance(raw, str):
        return "invalid"
    norm = raw.strip().lower()
    if not norm or norm == "unknown":
        return None
    return norm if norm in SENSITIVITY_DELTA else "invalid"


def _normalize_retention_years(finding):
    raw = finding.get("retention_years")
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
        return "invalid"
    return float(raw)


def _retention_delta(years):
    if years is None or years == "invalid":
        return 0
    if years >= 10:
        return 10
    if years >= 3:
        return 5
    if years >= 1:
        return 0
    return -10


def _risk_level_from_score(risk_score):
    if risk_score >= 80:
        return "critical"
    if risk_score >= 60:
        return "high"
    if risk_score >= 35:
        return "medium"
    if risk_score >= 15:
        return "low"
    return "info"


def classify_quantum(finding):
    """Return (quantum_classification, quantum_exposure_score) using exact token matching."""
    category = str(finding.get("category", "")).strip().lower()
    rule_tokens = _tokenize(finding.get("rule_id"))

    auth_tokens = _fields_tokens(finding, (
        "public_key_algorithm",
        "certificate_public_key_algorithm",
        "cert_public_key_algorithm",
        "certificate_signature_algorithm",
    ))
    kex_and_algo_tokens = _fields_tokens(finding, (
        "algorithm", "key_exchange", "cipher_suite",
    ))
    all_crypto_tokens = auth_tokens | kex_and_algo_tokens

    has_pqc = bool(all_crypto_tokens & PQC_TOKENS)
    has_auth_classical = bool(auth_tokens & PUBLIC_KEY_TOKENS)
    has_kex_classical = bool(kex_and_algo_tokens & HYBRID_CLASSICAL_TOKENS)
    has_any_public_key = bool(all_crypto_tokens & PUBLIC_KEY_TOKENS) or bool(rule_tokens & PUBLIC_KEY_TOKENS)
    has_symmetric_or_hash = bool(all_crypto_tokens & SYMMETRIC_HASH_TOKENS) or bool(rule_tokens & SYMMETRIC_HASH_TOKENS)

    # Mixed TLS: PQ key exchange paired with classical authentication/certificate
    # MUST NOT be classified as quantum-safe or hybrid-safe.
    if has_pqc and has_auth_classical:
        return "shor-vulnerable", 85

    # Hybrid PQ key exchange (e.g. X25519+ML-KEM-768) without classical auth exposure.
    if has_pqc and has_kex_classical:
        return "hybrid-pq", 25

    if has_pqc:
        return "post-quantum", 0

    if category == "quantum-vulnerable" or has_any_public_key:
        return "shor-vulnerable", 85

    if has_symmetric_or_hash:
        algo_tokens = _tokenize(finding.get("algorithm"))
        key_size = finding.get("key_size")
        if "AES" in algo_tokens and _is_valid_positive_key_size(key_size) and int(key_size) == key_size and int(key_size) in {128, 192, 256}:
            # Grover's algorithm halves effective symmetric key strength:
            # AES-128 (~64-bit effective) is meaningfully more exposed than AES-256 (~128-bit).
            if key_size < 256:
                return "grover-impacted", 50
            return "grover-impacted", 10
        return "grover-impacted", 30

    return "not-assessed", None


def classify_quantum_status(finding, quantum_classification=None):
    """Assign safe/vulnerable/broken/unknown only when the finding supports it."""
    category = str(finding.get("category", "")).strip().lower().replace("_", "-")
    algo_tokens = _tokenize(finding.get("algorithm"))
    rule_tokens = _tokenize(finding.get("rule_id"))
    severity = str(finding.get("severity", "unknown")).strip().lower()

    if category == "broken" or bool(algo_tokens & BROKEN_TOKENS) or bool(rule_tokens & BROKEN_TOKENS):
        return "broken"

    if quantum_classification in {"shor-vulnerable", "hybrid-pq"} or category == "weak-config":
        return "vulnerable"

    key_size = finding.get("key_size")
    if quantum_classification == "grover-impacted" and _is_valid_positive_key_size(key_size):
        if key_size < 256:
            return "vulnerable"

    pqc_evidence = (
        quantum_classification == "post-quantum"
        and category in PQC_STATUS_CATEGORIES
        and severity in {"info", "low"}
        and bool(algo_tokens & PQC_TOKENS)
    )
    if pqc_evidence:
        return "safe"

    return "unknown"


def _build_risk_reason(
    finding, classification, quantum_exposure, severity, base, q_adj,
    sensitivity, sens_delta, retention, ret_delta, key_size_issue
):
    parts = [f"Base severity '{severity}' ({base})"]
    if quantum_exposure is not None:
        parts.append(f"quantum classification '{classification}' (+{q_adj})")
    else:
        parts.append("quantum exposure not assessed (+0)")

    # Explicitly flag mixed TLS authentication exposure.
    auth_tokens = _fields_tokens(finding, (
        "public_key_algorithm",
        "certificate_public_key_algorithm",
        "cert_public_key_algorithm",
        "certificate_signature_algorithm",
    ))
    kex_tokens = _fields_tokens(finding, ("algorithm", "key_exchange"))
    if (kex_tokens & PQC_TOKENS) and (auth_tokens & PUBLIC_KEY_TOKENS):
        auth_list = ", ".join(sorted(auth_tokens & PUBLIC_KEY_TOKENS))
        parts.append(
            f"mixed TLS: classical authentication/certificate ({auth_list}) remains "
            f"Shor-vulnerable despite PQ key exchange; full connection is not quantum-safe"
        )
    elif classification == "hybrid-pq":
        parts.append(
            "hybrid PQ key exchange mitigates HNDL on key establishment; "
            "classical component and authentication remain part of full TLS assessment"
        )

    if key_size_issue:
        parts.append(key_size_issue)
    else:
        algo_tokens = _tokenize(finding.get("algorithm"))
        key_size = finding.get("key_size")
        if _is_valid_positive_key_size(key_size):
            if (algo_tokens & {"RSA", "DSA", "DH", "DIFFIEHELLMAN"}) and key_size < 2048:
                parts.append(
                    f"classical key size {key_size:g}-bit is below the 2048-bit minimum recommendation"
                )
            elif "AES" in algo_tokens:
                if key_size < 256:
                    parts.append(
                        f"AES-{key_size:g} retains reduced (~{key_size / 2:g}-bit) margin under Grover's algorithm"
                    )
                else:
                    parts.append(
                        f"AES-{key_size:g} retains ~{key_size / 2:g}-bit effective margin under Grover's algorithm"
                    )

    if sensitivity == "invalid":
        parts.append("data_sensitivity invalid (ignored)")
    elif sensitivity is not None:
        parts.append(f"data_sensitivity '{sensitivity}' ({sens_delta:+d})")
    else:
        parts.append("data_sensitivity unknown (+0)")

    if retention == "invalid":
        parts.append("retention_years invalid (ignored)")
    elif retention is not None:
        parts.append(f"retention_years {retention:g} ({ret_delta:+d})")
    else:
        parts.append("retention_years unknown (+0)")

    return "; ".join(parts) + ". Algorithm-level assessment only; does not establish full service security."


def score_finding(finding):
    """Copy one finding and add deterministic risk, quantum, and explanation fields."""
    if not isinstance(finding, dict):
        raise ValueError("each finding must be a JSON object")

    scored = deepcopy(finding)
    classification, quantum_exposure = classify_quantum(finding)
    severity = str(finding.get("severity", "unknown")).strip().lower()
    if severity not in SEVERITY_BASE:
        severity = "unknown"
    base = SEVERITY_BASE[severity]
    q_adj = int(quantum_exposure * 0.15 + 0.5) if quantum_exposure is not None else 0

    sensitivity = _normalize_sensitivity(finding)
    retention = _normalize_retention_years(finding)
    category = str(finding.get("category", "")).strip().lower()
    status = classify_quantum_status(finding, classification)

    # Apply data sensitivity and retention context only when explicitly supplied
    # and when the finding represents actual cryptographic exposure (not library imports
    # or fully evidenced post-quantum primitives).
    context_applies = (
        category != "library-import"
        and status != "safe"
        and classification != "post-quantum"
    )
    sens_delta = (
        SENSITIVITY_DELTA[sensitivity]
        if context_applies and sensitivity in SENSITIVITY_DELTA
        else 0
    )
    ret_delta = (
        _retention_delta(retention)
        if context_applies and isinstance(retention, float)
        else 0
    )

    risk_score = min(100, max(0, base + q_adj + sens_delta + ret_delta))
    risk_level = _risk_level_from_score(risk_score)

    key_size = finding.get("key_size")
    key_size_valid, key_size_issue = _validate_key_size_for_algorithm(finding)
    if not key_size_valid and status == "safe":
        status = "unknown"

    reason = _build_risk_reason(
        finding, classification, quantum_exposure, severity, base, q_adj,
        sensitivity, sens_delta, retention, ret_delta, key_size_issue,
    )

    scored.update({
        "risk_score": risk_score,
        "risk_level": risk_level,
        "quantum_classification": classification,
        "quantum_exposure_score": quantum_exposure,
        "quantum_status": status,
        "risk_methodology": METHODOLOGY,
        "risk_formula_version": "cryptobom-risk-v2",
        "risk_reason": reason,
    })

    source = str(finding.get("source") or finding.get("source_type") or "").lower()
    scanner = str(finding.get("scanner", "")).lower()
    if key_size_issue is not None:
        scored["key_size_status"] = "invalid"
    elif source in {"binary", "container_layer", "tls"} or "binary" in scanner or "tls" in scanner:
        if classification in {"shor-vulnerable", "hybrid-pq"}:
            tls_cipher_key_size = (
                source == "tls"
                and not finding.get("public_key_algorithm")
                and not finding.get("certificate_public_key_algorithm")
            )
            has_reported_key_size = _is_valid_positive_key_size(key_size)
            scored["key_size_status"] = (
                "reported" if has_reported_key_size and not tls_cipher_key_size else "not-reported"
            )
    return scored


def aggregate_service_risks(scored_findings):
    """Aggregate per-service worst-case risk scores without fabricating ownership."""
    services = {}
    unassigned = 0
    for finding in scored_findings:
        raw_service = finding.get("service")
        service = raw_service.strip() if isinstance(raw_service, str) else ""
        if not service:
            unassigned += 1
            continue
        entry = services.setdefault(service, {
            "service": service,
            "finding_count": 0,
            "risk_score": None,
            "risk_level": "info",
            "highest_risk_algorithm": None,
            "quantum_status_counts": {"safe": 0, "vulnerable": 0, "broken": 0, "unknown": 0},
            "_sensitivities": set(),
            "_retentions": [],
            "_driver_reason": None,
        })
        entry["finding_count"] += 1
        qstatus = finding.get("quantum_status", "unknown")
        if qstatus not in entry["quantum_status_counts"]:
            qstatus = "unknown"
        entry["quantum_status_counts"][qstatus] += 1

        sens = _normalize_sensitivity(finding)
        if sens in SENSITIVITY_DELTA:
            entry["_sensitivities"].add(sens)
        ret = _normalize_retention_years(finding)
        if isinstance(ret, float):
            entry["_retentions"].append(ret)

        score = finding.get("risk_score")
        if entry["risk_score"] is None or (isinstance(score, (int, float)) and score > entry["risk_score"]):
            entry["risk_score"] = score
            entry["risk_level"] = finding.get("risk_level", _risk_level_from_score(score or 0))
            entry["highest_risk_algorithm"] = finding.get("algorithm")
            entry["_driver_reason"] = finding.get("risk_reason")

    result = {}
    for name in sorted(services):
        raw = services[name]
        sens_values = sorted(raw.pop("_sensitivities"))
        ret_values = raw.pop("_retentions")
        driver_reason = raw.pop("_driver_reason")
        raw["data_sensitivity"] = sens_values if sens_values else "unknown"
        raw["retention_years"] = max(ret_values) if ret_values else "unknown"
        raw["explanation"] = (
            f"Service '{name}' scored {raw['risk_score']} ({raw['risk_level']}) driven by "
            f"{raw['highest_risk_algorithm']} across {raw['finding_count']} finding(s). "
            f"{driver_reason}"
        )
        result[name] = raw

    summary = sorted(
        result.values(),
        key=lambda item: (-(item["risk_score"] if item["risk_score"] is not None else -1), item["service"]),
    )
    return result, summary, unassigned


def score_report(report):
    """Copy a scanner report and enrich findings plus per-service risk summaries."""
    if isinstance(report, list):
        findings = report
        if not all(isinstance(item, dict) for item in findings):
            raise ValueError("every item in a findings array must be a JSON object")
        scored = {"total_findings": len(findings)}
        existing_meta = {}
    elif isinstance(report, dict):
        if "findings" not in report or not isinstance(report["findings"], list):
            raise ValueError("scanner report must contain a 'findings' list")
        findings = report["findings"]
        if not all(isinstance(item, dict) for item in findings):
            raise ValueError("every item in 'findings' must be a JSON object")
        scored = deepcopy(report)
        existing_meta = report.get("risk_scoring", {})
        if not isinstance(existing_meta, dict):
            existing_meta = {}
    else:
        raise TypeError("scanner report must be a JSON object or findings array")

    scored_findings = [score_finding(finding) for finding in findings]
    service_risks, service_summary, unassigned_count = aggregate_service_risks(scored_findings)

    scored["findings"] = scored_findings
    scored["service_risks"] = service_risks
    scored["service_risk_summary"] = service_summary
    if isinstance(report, dict) and "scan_status" in report:
        scored["scan_status"] = report["scan_status"]
    if isinstance(report, dict) and "scan_completeness" in report:
        scored["scan_completeness"] = deepcopy(report["scan_completeness"])
    scored["risk_scoring"] = {
        **existing_meta,
        "methodology": existing_meta.get("methodology", METHODOLOGY),
        "version": existing_meta.get("version", METHODOLOGY_VERSION),
        "formula_version": "cryptobom-risk-v2",
        "quantum_status_methodology": STATUS_METHODOLOGY,
        "input_scan_status": (
            report.get("scan_status", "unverified")
            if isinstance(report, dict) else "unverified"
        ),
        "unassigned_findings": unassigned_count,
        "thresholds": {
            "critical": 80,
            "high": 60,
            "medium": 35,
            "low": 15,
            "info": 0,
        },
    }
    return scored


def main():
    parser = argparse.ArgumentParser(description="Apply CryptoBOM-Guard risk scoring to a scanner JSON report")
    parser.add_argument("input", help="scanner JSON report object or findings array")
    parser.add_argument("--out", help="write scored report to this path (stdout if omitted)")
    args = parser.parse_args()
    try:
        report = json.loads(Path(args.input).read_text(encoding="utf-8-sig"))
        output = json.dumps(score_report(report), indent=2)
    except (OSError, json.JSONDecodeError, TypeError, ValueError, AttributeError) as exc:
        sys.exit(f"Could not score report: {exc}")
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
    else:
        print(output)


if __name__ == "__main__":
    main()
