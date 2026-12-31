def merge_recommendations(findings, recommendations):
    if not isinstance(recommendations, list):
        raise ValueError("Recommendations must be a list.")

    indexed = {}

    for finding in findings:
        finding_id = finding.get("id")

        if finding_id is None:
            continue

        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError("Invalid finding ID.")

        if finding_id in indexed:
            raise ValueError(f"Duplicate finding ID: {finding_id}")

        indexed[finding_id] = finding

    matched = {}
    seen = set()

    for item in recommendations:
        if not isinstance(item, dict):
            raise ValueError("Recommendation must be an object.")

        finding_id = item.get("finding_id")

        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError("Invalid recommendation finding ID.")

        if finding_id in seen:
            raise ValueError(f"Duplicate recommendation: {finding_id}")

        seen.add(finding_id)

        status = item.get("status")

        if status not in ("generated", "dry_run", "skipped"):
            raise ValueError("Invalid recommendation status.")

        if status == "skipped":
            continue

        if finding_id not in indexed:
            raise ValueError(f"Unmatched recommendation: {finding_id}")

        finding = indexed[finding_id]

        for field in ("source", "service", "host", "issue", "severity"):
            value = finding.get(field)

            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Missing matching metadata: {field}")

            if value != item.get(field):
                raise ValueError(f"Recommendation mismatch: {field}")

        port = finding.get("port")

        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Invalid finding port.")

        if type(item.get("port")) is not int or item["port"] != port:
            raise ValueError("Recommendation port mismatch.")

        for field in ("action", "reason"):
            value = item.get(field)

            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Invalid recommendation {field}.")

        if status == "generated":
            recommendation = item["action"] + ". " + item["reason"]

            existing = finding.get("recommendation")

            if existing is not None and existing != recommendation:
                raise ValueError("Conflicting existing recommendation.")

            matched[finding_id] = recommendation

    result = []

    for finding in findings:
        enriched = dict(finding)

        if finding.get("id") in matched:
            enriched["recommendation"] = matched[finding["id"]]

        result.append(enriched)

    return result
