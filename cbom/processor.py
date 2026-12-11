import json


def remove_duplicates(findings):
    unique_findings = []
    seen = set()

    for finding in findings:
        identity = json.dumps(
            finding,
            sort_keys=True
        )

        if identity not in seen:
            seen.add(identity)
            unique_findings.append(finding)

    return unique_findings


def classify_algorithm(algorithm):
    name = algorithm.strip().upper()

    categories = {
        "RSA": "asymmetric",
        "ECC": "asymmetric",
        "ECDSA": "asymmetric",
        "ECDH": "asymmetric",
        "DSA": "asymmetric",
        "DH": "asymmetric",

        "AES": "symmetric",
        "DES": "symmetric",
        "3DES": "symmetric",
        "RC4": "symmetric",
        "CHACHA20": "symmetric",

        "MD5": "hash",
        "SHA1": "hash",
        "SHA-1": "hash",
        "SHA256": "hash",
        "SHA-256": "hash",
        "SHA512": "hash",
        "SHA-512": "hash",

        "ML-KEM": "post-quantum",
        "ML-DSA": "post-quantum",
        "SLH-DSA": "post-quantum"
    }

    return categories.get(name, "unknown")


def summarize_algorithms(findings):
    summary = {}

    for finding in findings:
        category = classify_algorithm(
            finding["algorithm"]
        )

        summary[category] = summary.get(category, 0) + 1

    return summary
