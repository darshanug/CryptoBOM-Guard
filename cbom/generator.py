import json
import uuid
from datetime import datetime, timezone
from processor import classify_algorithm


def generate_cbom(findings):
    components = []
    observations = []

    for finding in findings:
        category = classify_algorithm(finding["algorithm"])

        algorithm = finding["algorithm"].strip().upper()

        if (
            category in {"informational", "configuration", "unknown"}
            or algorithm == "TLS<1.2 / SSLV3"
        ):
            observations.append({
                "name": "cryptobom-guard:observation",
                "value": json.dumps(finding, sort_keys=True)
            })
            continue

        asset_type = (
            "protocol"
            if category == "protocol"
            else "algorithm"
        )

        component = {
            "type": "cryptographic-asset",
            "bom-ref": str(uuid.uuid4()),
            "name": finding["algorithm"],
            "cryptoProperties": {
                "assetType": asset_type
            },
            "properties": []
        }

        for field in [
            "source", "file", "host", "line",
            "library", "key_size", "severity",
            "service", "repository", "evidence",
            "risk_score", "risk_level", "quantum_classification", "quantum_exposure_score", "risk_methodology", "language", "rule_id", "category",
            "binary_path", "source_type", "layer_id",
            "offset", "matched_signature", "confidence",
            "scanner", "original_severity", "protocol", "cipher_suite",
            "key_exchange", "encryption_algorithm",
            "mac_algorithm", "certificate_subject",
            "certificate_issuer", "certificate_not_before",
            "certificate_not_after",
            "certificate_signature_algorithm",
            "certificate_public_key_algorithm",
            "certificate_public_key_size",
            "quantum_status"
        ]:
            if finding.get(field) is not None:
                component["properties"].append({
                    "name": f"cryptobom-guard:{field}",
                    "value": str(finding.get(field))
                })

        components.append(component)

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "properties": observations,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "CryptoBOM-Guard",
                        "version": "0.1.0"
                    }
                ]
            }
        },
        "components": components
    }

    return cbom


def save_cbom(cbom, output_path):
    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(cbom, file, indent=4)
