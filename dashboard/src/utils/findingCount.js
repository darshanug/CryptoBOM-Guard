export function parseFindingCount(cbom) {
    const properties = cbom?.metadata?.properties ?? [];

    if (!Array.isArray(properties)) {
        throw new Error("Invalid CBOM metadata properties");
    }

    const matches = properties.filter(
        property =>
            property?.name === "cryptobom-guard:finding_count"
    );

    if (matches.length === 0) {
        return null;
    }

    if (matches.length !== 1) {
        throw new Error("Duplicate finding count metadata");
    }

    const value = matches[0].value;

    if (
        typeof value !== "string" ||
        !/^\d+$/.test(value)
    ) {
        throw new Error("Invalid finding count");
    }

    const count = Number(value);

    if (!Number.isSafeInteger(count)) {
        throw new Error("Invalid finding count");
    }

    return count;
}
