const MAX_OBSERVATIONS = 5000;

export function parseObservations(cbom) {
    const properties = cbom?.metadata?.properties ?? [];

    if (!Array.isArray(properties)) {
        throw new Error("Invalid CBOM metadata properties");
    }

    const observations = properties.filter(
        property =>
            property?.name === "cryptobom-guard:observation"
    );

    if (observations.length > MAX_OBSERVATIONS) {
        throw new Error(
            `CBOM observation count exceeds limit (${MAX_OBSERVATIONS})`
        );
    }

    return observations.map((property, index) => {
            if (typeof property.value !== "string") {
                throw new Error("Invalid scanner observation value");
            }

            const finding = JSON.parse(property.value);

            if (
                !finding ||
                typeof finding !== "object" ||
                Array.isArray(finding) ||
                typeof finding.algorithm !== "string"
            ) {
                throw new Error("Invalid scanner observation");
            }

            const text = (value) =>
                typeof value === "string" ? value : null;

            const positiveInt = (value) =>
                Number.isInteger(value) && value > 0
                    ? value
                    : null;

            return {
                id: `observation-${index}`,
                algorithm: finding.algorithm,
                source: text(finding.source) ?? "unknown",
                category: text(finding.category) ?? "unknown",
                severity: text(finding.severity) ?? "unknown",
                file: text(finding.file),
                host: text(finding.host),
                line: positiveInt(finding.line),
                library: text(finding.library),
                keySize: positiveInt(finding.key_size),
                evidence: text(finding.evidence),
                ruleId: text(finding.rule_id)
            };
        });
}
