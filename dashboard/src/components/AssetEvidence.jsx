const fields = [
    ["Calculated risk level", "riskLevel"],
    ["Quantum classification", "quantumClassification"],
    ["Quantum exposure score (0-100)", "quantumExposureScore"],
    ["Risk methodology", "riskMethodology"],
    ["Language", "language"],
    ["Rule ID", "ruleId"],
    ["Category", "category"],
    ["Source type", "sourceType"],
    ["Binary path", "binaryPath"],
    ["Container layer", "layerId"],
    ["Binary offset", "offset"],
    ["Matched signature", "matchedSignature"],
    ["Confidence", "confidence"],
    ["Scanner", "scanner"],
    ["Original severity", "originalSeverity"],
    ["Protocol", "protocol"],
    ["Cipher suite", "cipherSuite"],
    ["Key exchange", "keyExchange"],
    ["Negotiated group", "negotiatedGroup"],
    ["Negotiated group ID", "negotiatedGroupId"],
    ["Offered cipher suites (advertised)", "offeredCipherSuites"],
    ["Offered cipher suite IDs", "offeredCipherSuiteIds"],
    ["Supported groups (advertised)", "supportedGroups"],
    ["Supported group IDs", "supportedGroupIds"],
    ["Encryption", "encryptionAlgorithm"],
    ["MAC algorithm", "macAlgorithm"],
    ["Certificate metadata source", "certificateMetadataSource"],
    ["Certificate validity status", "certificateValidityStatus"],
    ["Certificate verification status", "certificateVerificationStatus"],
    ["Certificate verification error", "certificateVerificationError"],
    ["Certificate subject", "certificateSubject"],
    ["Certificate issuer", "certificateIssuer"],
    ["Certificate valid from", "certificateNotBefore"],
    ["Certificate valid until", "certificateNotAfter"],
    ["Certificate signature", "certificateSignatureAlgorithm"],
    ["Certificate public key", "certificatePublicKeyAlgorithm"],
    ["Certificate key size (bits)", "certificatePublicKeySize"],
    ["Certificate DNS names (SANs)", "certificateDnsNames"]
];

function AssetEvidence({ asset }) {
    const available = fields.filter(
        ([, key]) =>
            asset[key] !== null &&
            asset[key] !== undefined &&
            asset[key] !== ""
    );

    if (available.length === 0) {
        return null;
    }

    return (
        <details className="asset-evidence">
            <summary>Scanner and risk evidence</summary>

            <dl>
                {available.map(([label, key]) => (
                    <div key={key}>
                        <dt>{label}</dt>
                        <dd>{asset[key]}</dd>
                    </div>
                ))}
            </dl>
        </details>
    );
}

export default AssetEvidence;
