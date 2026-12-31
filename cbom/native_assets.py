import re
import uuid


def text(value):
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def create_asset(name, asset_type, details, finding, parent_ref):
    properties = []

    for field in ("source", "file", "host", "service", "repository"):
        value = finding.get(field)

        if value is not None:
            properties.append({
                "name": "cryptobom-guard:" + field,
                "value": str(value)
            })

    properties.extend([
        {
            "name": "cryptobom-guard:parent_asset_ref",
            "value": parent_ref
        },
        {
            "name": "cryptobom-guard:severity",
            "value": "unknown"
        }
    ])

    return {
        "type": "cryptographic-asset",
        "bom-ref": str(uuid.uuid4()),
        "name": name,
        "cryptoProperties": {
            "assetType": asset_type,
            **details
        },
        "properties": properties
    }


def build_native_assets(finding, parent_ref):
    if finding.get("source") != "tls":
        return []

    assets = []

    protocol = text(finding.get("protocol"))

    if protocol:
        match = re.fullmatch(r"TLS\s+(1\.[0-3])", protocol)

        if match and protocol != finding.get("algorithm"):
            details = {
                "type": "tls",
                "version": match.group(1),
                "cryptoRefArray": [parent_ref]
            }

            assets.append(create_asset(
                protocol,
                "protocol",
                {"protocolProperties": details},
                finding,
                parent_ref
            ))

    certificate = {}

    mapping = {
        "certificate_subject": "subjectName",
        "certificate_issuer": "issuerName",
        "certificate_not_before": "notValidBefore",
        "certificate_not_after": "notValidAfter"
    }

    for source, target in mapping.items():
        value = text(finding.get(source))

        if value is not None:
            certificate[target] = value

    if not certificate:
        return assets

    signature = text(
        finding.get("certificate_signature_algorithm")
    )

    if signature:
        signature_asset = create_asset(
            signature,
            "algorithm",
            {
                "algorithmProperties": {
                    "primitive": "signature"
                }
            },
            finding,
            parent_ref
        )

        assets.append(signature_asset)

        certificate["signatureAlgorithmRef"] = (
            signature_asset["bom-ref"]
        )

    key_algorithm = text(
        finding.get("certificate_public_key_algorithm")
    )

    if key_algorithm:
        algorithm_asset = create_asset(
            key_algorithm,
            "algorithm",
            {},
            finding,
            parent_ref
        )

        assets.append(algorithm_asset)

        key_details = {
            "type": "public-key",
            "algorithmRef": algorithm_asset["bom-ref"]
        }

        key_size = finding.get(
            "certificate_public_key_size"
        )

        if type(key_size) is int and key_size > 0:
            key_details["size"] = key_size

        key_asset = create_asset(
            key_algorithm + " public key",
            "related-crypto-material",
            {
                "relatedCryptoMaterialProperties": key_details
            },
            finding,
            parent_ref
        )

        if "size" in key_details:
            key_asset["properties"].append({
                "name": "cryptobom-guard:key_size",
                "value": str(key_details["size"])
            })

        assets.append(key_asset)

        certificate["subjectPublicKeyRef"] = (
            key_asset["bom-ref"]
        )

    assets.append(create_asset(
        certificate.get("subjectName", "Observed certificate"),
        "certificate",
        {"certificateProperties": certificate},
        finding,
        parent_ref
    ))

    return assets
