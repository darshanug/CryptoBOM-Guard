
function getProperty(component, field) {
    const properties = Array.isArray(component.properties)
        ? component.properties
        : [];

    const property = properties.find(
        item =>
            item &&
            item.name === `cryptobom-guard:${field}`
    );

    return property?.value ?? null;
}

function toNumber(value) {
    if (
        typeof value !== "number" &&
        typeof value !== "string"
    ) {
        return null;
    }

    if (String(value).trim() === "") {
        return null;
    }

    const number = Number(value);

    return Number.isFinite(number)
        ? number
        : null;
}

function toPositiveInteger(value) {
    const number = toNumber(value);

    return Number.isInteger(number) && number > 0
        ? number
        : null;
}

function toRiskScore(value) {
    const number = toNumber(value);

    if (
        number === null ||
        number < 0 ||
        number > 100
    ) {
        return null;
    }

    return number;
}

function toText(value) {
    if (typeof value !== "string") {
        return null;
    }

    const text = value.trim();

    return text.length > 0 ? text : null;
}

export function parseCBOM(cbom) {
    if (
        !cbom ||
        cbom.bomFormat !== "CycloneDX" ||
        cbom.specVersion !== "1.6" ||
        !Array.isArray(cbom.components)
    ) {
        throw new Error(
            "Invalid CycloneDX 1.6 CBOM data"
        );
    }

    return cbom.components
        .filter(
            component =>
                component &&
                component.type === "cryptographic-asset"
        )
        .map(component => ({
            id: toText(component["bom-ref"]),

            algorithm:
                toText(component.name) ?? "Unknown",

            assetType:
                toText(
                    component.cryptoProperties?.assetType
                ) ?? "unknown",

            source: toText(
                getProperty(component, "source")
            ),

            file: toText(
                getProperty(component, "file")
            ),

            host: toText(
                getProperty(component, "host")
            ),

            line: toPositiveInteger(
                getProperty(component, "line")
            ),

            library: toText(
                getProperty(component, "library")
            ),

            keySize: toPositiveInteger(
                getProperty(component, "key_size")
            ),

            severity:
                toText(
                    getProperty(component, "severity")
                ) ?? "unknown",

            service: toText(
                getProperty(component, "service")
            ),

            repository: toText(
                getProperty(component, "repository")
            ),

            evidence: toText(
                getProperty(component, "evidence")
            ),

            riskScore: toRiskScore(
                getProperty(component, "risk_score")
            ),

            recommendation: toText(
                getProperty(component, "recommendation")
            )
        }));
}
