export function parseObservations(cbom) {
    const properties = cbom?.metadata?.properties ?? [];

    if (!Array.isArray(properties)) {
        throw new Error("Invalid CBOM metadata properties");
    }

    return properties
        .filter(
            property =>
                property?.name === "cryptobom-guard:observation"
        )
        .map((property, index) => {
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

            return {
                id: `observation-${index}`,
                algorithm: finding.algorithm,
                source: text(finding.source) ?? "unknown",
                category: text(finding.category) ?? "unknown",
                severity: text(finding.severity) ?? "unknown",
                file: text(finding.file),
                host: text(finding.host),
                line: Number.isInteger(finding.line)
                    ? finding.line
                    : null,
                library: text(finding.library),
                keySize: Number.isInteger(finding.key_size)
                    ? finding.key_size
                    : null,
                evidence: text(finding.evidence),
                ruleId: text(finding.rule_id)
            };
        });
}
