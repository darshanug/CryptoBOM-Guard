const fields = [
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
    ["Encryption", "encryptionAlgorithm"],
    ["MAC algorithm", "macAlgorithm"],
    ["Certificate subject", "certificateSubject"],
    ["Certificate issuer", "certificateIssuer"],
    ["Certificate valid from", "certificateNotBefore"],
    ["Certificate valid until", "certificateNotAfter"],
    ["Certificate signature", "certificateSignatureAlgorithm"],
    ["Certificate public key", "certificatePublicKeyAlgorithm"],
    ["Certificate key size (bits)", "certificatePublicKeySize"]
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
            <summary>Extended scanner evidence</summary>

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
