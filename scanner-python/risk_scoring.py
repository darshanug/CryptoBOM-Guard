"""Deterministic, explainable risk scoring for AST scanner findings."""
from copy import deepcopy
import re


METHODOLOGY = "cryptobom-risk-v1"
SEVERITY_BASE = {
    "critical": 90,
    "high": 75,
    "medium": 55,
    "low": 30,
    "info": 10,
}
PUBLIC_KEY_TOKENS = ("RSA", "ECC", "ECDSA", "ECDH", "DH", "DIFFIEHELLMAN", "DSA", "ELGAMAL")
SYMMETRIC_HASH_TOKENS = ("AES", "DES", "3DES", "RC4", "MD5", "SHA", "BLAKE", "CHACHA", "POLY1305")


def _algorithm_token(value):
    return re.sub(r"[^A-Z0-9]", "", str(value or "").upper())


def classify_quantum(finding):
    """Return a conservative quantum classification and exposure component."""
    algorithm = _algorithm_token(finding.get("algorithm"))
    category = str(finding.get("category", "")).lower()
    rule_id = _algorithm_token(finding.get("rule_id"))

    if category == "quantum-vulnerable" or any(token in algorithm or token in rule_id for token in PUBLIC_KEY_TOKENS):
        return "shor-vulnerable", 85
    if any(token in algorithm or token in rule_id for token in SYMMETRIC_HASH_TOKENS):
        return "grover-impacted", 30
    return "not-assessed", None


def score_finding(finding):
    """Copy one finding and add risk and quantum fields without losing input fields."""
    scored = deepcopy(finding)
    classification, quantum_exposure = classify_quantum(finding)
    severity = str(finding.get("severity", "info")).lower()
    base = SEVERITY_BASE.get(severity, 0)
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
    })
    return scored


def score_report(report):
    """Copy a scanner report and enrich each finding with deterministic scores."""
    scored = deepcopy(report)
    scored["findings"] = [score_finding(finding) for finding in report.get("findings", [])]
    scored["risk_scoring"] = {"methodology": METHODOLOGY, "version": "1.0"}
    return scored
