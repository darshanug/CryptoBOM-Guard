import json
import uuid
from datetime import datetime, timezone
from processor import classify_algorithm
from native_assets import build_native_assets
from dependencies import build_dependency_graph


def generate_cbom(findings, include_dependencies=False):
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
            "service", "repository", "owner", "ownership_source", "evidence",
            "risk_score", "risk_level", "quantum_classification", "quantum_exposure_score", "risk_methodology", "risk_formula_version", "risk_reason", "data_sensitivity", "retention_years", "language", "rule_id", "category",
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
            "quantum_status",
            "recommendation", "id", "issue", "port"
        ]:
            if finding.get(field) is not None:
                component["properties"].append({
                    "name": f"cryptobom-guard:{field}",
                    "value": str(finding.get(field))
                })

        components.append(component)

        components.extend(
            build_native_assets(
                finding,
                component["bom-ref"]
            )
        )

    extra_components = []
    dependencies = []
    if include_dependencies:
        extra_components, dependencies = build_dependency_graph(components)

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "properties": observations + [
                {
                    "name": "cryptobom-guard:finding_count",
                    "value": str(len(findings))
                }
            ],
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
        "components": components + extra_components
    }

    if include_dependencies and dependencies:
        cbom["dependencies"] = dependencies

    return cbom


def save_cbom(cbom, output_path):
    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(cbom, file, indent=4)
