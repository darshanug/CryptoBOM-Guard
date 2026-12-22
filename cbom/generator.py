import json
import uuid
from datetime import datetime, timezone


def generate_cbom(findings):
    components = []

    for finding in findings:
        component = {
            "type": "cryptographic-asset",
            "bom-ref": str(uuid.uuid4()),
            "name": finding["algorithm"],
            "cryptoProperties": {
                "assetType": "algorithm"
            },
            "properties": []
        }

        for field in [
            "source", "file", "host", "line",
            "library", "key_size", "severity",
            "service", "repository", "evidence",
            "risk_score"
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