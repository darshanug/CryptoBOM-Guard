REQUIRED_FIELDS = {
    "source", "file", "host", "line",
    "algorithm", "library", "key_size", "severity"
}

VALID_SOURCES = {"static", "binary", "tls"}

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

    return True, "Valid finding"
