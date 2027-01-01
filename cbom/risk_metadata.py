import math

RISK_LEVELS = {
    "critical", "high", "medium", "low", "info"
}

QUANTUM_CLASSIFICATIONS = {
    "shor-vulnerable",
    "grover-impacted",
    "hybrid-pq",
    "post-quantum",
    "not-assessed"
}


def validate_risk_metadata(finding):
    errors = []

    for field in ("risk_score", "quantum_exposure_score"):
        value = finding.get(field)

        if value is None:
            continue

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not 0 <= value <= 100
            or not math.isfinite(value)
        ):
            errors.append(
                f"{field} must be a number between 0 and 100"
            )

    risk_level = finding.get("risk_level")

    if risk_level is not None:
        if (
            not isinstance(risk_level, str)
            or risk_level not in RISK_LEVELS
        ):
            errors.append("Invalid risk_level")

    classification = finding.get("quantum_classification")

    if classification is not None:
        if (
            not isinstance(classification, str)
            or classification not in QUANTUM_CLASSIFICATIONS
        ):
            errors.append("Invalid quantum_classification")

    status = finding.get("quantum_status")

    if status is not None:
        if (
            not isinstance(status, str)
            or status not in {
                "safe", "vulnerable", "broken", "unknown"
            }
        ):
            errors.append("Invalid quantum_status")

    methodology = finding.get("risk_methodology")

    if methodology is not None:
        if (
            not isinstance(methodology, str)
            or not methodology.strip()
        ):
            errors.append("Invalid risk_methodology")

    return errors
