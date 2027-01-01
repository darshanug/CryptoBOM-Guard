from risk_metadata import validate_risk_metadata

REQUIRED_FIELDS = {
    "source", "file", "host", "line",
    "algorithm", "library", "key_size", "severity"
}

VALID_SOURCES = {"static", "binary", "tls", "config"}

VALID_SEVERITIES = {
    "critical", "high", "medium",
    "low", "info", "unknown"
}


def validate_finding(finding):

    if not isinstance(finding, dict):
        return False, "Finding must be an object"

    for field in REQUIRED_FIELDS:
        if field not in finding:
            return False, f"Missing field: {field}"

    if not isinstance(finding["source"], str) or finding["source"] not in VALID_SOURCES:
        return False, "Invalid scanner source"

    if not isinstance(finding["severity"], str) or finding["severity"] not in VALID_SEVERITIES:
        return False, "Invalid severity"

    if not isinstance(finding["algorithm"], str):
        return False, "Algorithm must be a string"

    if not finding["algorithm"].strip():
        return False, "Algorithm cannot be empty"

    key_size = finding["key_size"]

    if key_size is not None:
        if type(key_size) is not int or key_size <= 0:
            return False, "Invalid key size"

    for field in ["file", "host", "library"]:
        value = finding[field]
        if value is not None and not isinstance(value, str):
            return False, f"Invalid field type: {field}"

    line = finding["line"]

    if line is not None:
        if type(line) is not int or line <= 0:
            return False, "Invalid line number"

    optional_fields = ["service", "repository", "evidence", "recommendation"]

    for field in optional_fields:
        value = finding.get(field)
        if value is not None:
            if not isinstance(value, str) or not value.strip():
                return False, f"Invalid {field}: expected a non-empty string or null."

    risk_score = finding.get("risk_score")
    if risk_score is not None:
        if type(risk_score) not in (int, float):
            return False, "Risk score must be a number."
        if not 0 <= risk_score <= 100:
            return False, "Risk score must be between 0 and 100."

    risk_errors = validate_risk_metadata(finding)

    if risk_errors:
        return False, "; ".join(risk_errors)

    return True, "Valid finding"
