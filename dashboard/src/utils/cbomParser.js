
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

const MAX_COMPONENTS = 5000;

export function parseScanStatus(cbom) {
    const properties = cbom?.metadata?.properties;
    if (!Array.isArray(properties)) {
        return "unverified";
    }
    const entries = properties.filter(
        item => item && item.name === "cryptobom-guard:scan_status"
    );
    if (entries.length === 0) {
        return "unverified";
    }
    const values = entries.map(entry =>
        typeof entry.value === "string"
            ? entry.value.trim().toLowerCase()
            : ""
    );
    // Conservative conflict resolution: any incomplete marker wins.
    if (values.includes("incomplete")) {
        return "incomplete";
    }
    if (values.every(value => value === "complete")) {
        return "complete";
    }
    return "unverified";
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

    if (cbom.components.length > MAX_COMPONENTS) {
        throw new Error(
            `CBOM component count exceeds limit (${MAX_COMPONENTS})`
        );
    }

    const seenRefs = new Set();

    return cbom.components
        .filter(
            component =>
                component &&
                component.type === "cryptographic-asset"
        )
        .map(component => {
            const id = toText(component["bom-ref"]);
            if (id !== null) {
                if (seenRefs.has(id)) {
                    throw new Error(
                        `Duplicate bom-ref identifier: ${id}`
                    );
                }
                seenRefs.add(id);
            }

            return {
            id,

            algorithm:
                toText(component.name) ?? "Unknown",

            assetType:
                toText(
                    component.cryptoProperties?.assetType
                ) ?? "unknown",

            parentAssetRef: toText(
                getProperty(component, "parent_asset_ref")
            ),

            signatureAlgorithmRef: toText(
                component.cryptoProperties
                    ?.certificateProperties
                    ?.signatureAlgorithmRef
            ),

            subjectPublicKeyRef: toText(
                component.cryptoProperties
                    ?.certificateProperties
                    ?.subjectPublicKeyRef
            ),

            algorithmRef: toText(
                component.cryptoProperties
                    ?.relatedCryptoMaterialProperties
                    ?.algorithmRef
            ),

            protocolCryptoRefs: Array.isArray(
                component.cryptoProperties
                    ?.protocolProperties
                    ?.cryptoRefArray
            )
                ? component.cryptoProperties
                    .protocolProperties.cryptoRefArray
                    .filter(ref => typeof ref === "string")
                : [],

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

            sourceType: toText(
                getProperty(component, "source_type")
            ),

            binaryPath: toText(
                getProperty(component, "binary_path")
            ),

            layerId: toText(
                getProperty(component, "layer_id")
            ),

            offset: toText(
                getProperty(component, "offset")
            ),

            matchedSignature: toText(
                getProperty(component, "matched_signature")
            ),

            confidence: toText(
                getProperty(component, "confidence")
            ),

            scanner: toText(
                getProperty(component, "scanner")
            ),

            originalSeverity: toText(
                getProperty(component, "original_severity")
            ),

            protocol: toText(
                getProperty(component, "protocol")
            ),

            cipherSuite: toText(
                getProperty(component, "cipher_suite")
            ),

            keyExchange: toText(
                getProperty(component, "key_exchange")
            ),

            encryptionAlgorithm: toText(
                getProperty(component, "encryption_algorithm")
            ),

            negotiatedGroup: toText(
                getProperty(component, "negotiated_group")
            ),

            negotiatedGroupId: toPositiveInteger(
                getProperty(component, "negotiated_group_id")
            ),

            offeredCipherSuites: toText(
                getProperty(component, "offered_cipher_suites")
            ),

            offeredCipherSuiteIds: toText(
                getProperty(component, "offered_cipher_suite_ids")
            ),

            supportedGroups: toText(
                getProperty(component, "supported_groups")
            ),

            supportedGroupIds: toText(
                getProperty(component, "supported_group_ids")
            ),

            certificateMetadataSource: toText(
                getProperty(component, "certificate_metadata_source")
            ),

            certificateDnsNames: toText(
                getProperty(component, "certificate_dns_names")
            ),

            certificateValidityStatus: toText(
                getProperty(component, "certificate_validity_status")
            ),

            certificateVerificationStatus: toText(
                getProperty(component, "certificate_verification_status")
            ),

            certificateVerificationError: toText(
                getProperty(component, "certificate_verification_error")
            ),

            macAlgorithm: toText(
                getProperty(component, "mac_algorithm")
            ),

            certificateSubject: toText(
                getProperty(component, "certificate_subject")
            ),

            certificateIssuer: toText(
                getProperty(component, "certificate_issuer")
            ),

            certificateNotBefore: toText(
                getProperty(component, "certificate_not_before")
            ),

            certificateNotAfter: toText(
                getProperty(component, "certificate_not_after")
            ),

            certificateSignatureAlgorithm: toText(
                getProperty(component, "certificate_signature_algorithm")
            ),

            certificatePublicKeyAlgorithm: toText(
                getProperty(component, "certificate_public_key_algorithm")
            ),

            language: toText(
                getProperty(component, "language")
            ),

            ruleId: toText(
                getProperty(component, "rule_id")
            ),

            category: toText(
                getProperty(component, "category")
            ),

            certificatePublicKeySize: toPositiveInteger(
                getProperty(component, "certificate_public_key_size")
            ),

            riskScore: toRiskScore(
                getProperty(component, "risk_score")
            ),

            riskLevel: toText(
                getProperty(component, "risk_level")
            ),

            quantumClassification: toText(
                getProperty(component, "quantum_classification")
            ),

            quantumExposureScore: toRiskScore(
                getProperty(component, "quantum_exposure_score")
            ),

            riskMethodology: toText(
                getProperty(component, "risk_methodology")
            ),

            riskFormulaVersion: toText(
                getProperty(component, "risk_formula_version")
            ),

            riskReason: toText(
                getProperty(component, "risk_reason")
            ),

            dataSensitivity: toText(
                getProperty(component, "data_sensitivity")
            ),

            retentionYears: toNumber(
                getProperty(component, "retention_years")
            ),

            quantumStatus: toText(
                getProperty(component, "quantum_status")
            ),

            recommendation: toText(
                getProperty(component, "recommendation")
            )
            };
        });
}
