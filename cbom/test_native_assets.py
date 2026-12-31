import json
import unittest
from pathlib import Path
from collections import Counter

from generator import generate_cbom


class TestNativeAssets(unittest.TestCase):

    def setUp(self):
        path = (
            Path(__file__).parent
            / "fixtures"
            / "combined-scanners"
            / "tls.json"
        )

        report = json.loads(
            path.read_text(encoding="utf-8-sig")
        )

        self.finding = report["findings"][0]
        self.bom = generate_cbom([self.finding])
        self.assets = self.bom["components"]

    def get_asset(self, asset_type):
        return next(
            asset for asset in self.assets
            if asset["cryptoProperties"]["assetType"]
            == asset_type
        )

    def test_native_asset_distribution(self):
        counts = Counter(
            asset["cryptoProperties"]["assetType"]
            for asset in self.assets
        )

        self.assertEqual(counts, {
            "algorithm": 3,
            "protocol": 1,
            "certificate": 1,
            "related-crypto-material": 1
        })

    def test_protocol_version(self):
        protocol = self.get_asset("protocol")
        details = protocol["cryptoProperties"][
            "protocolProperties"
        ]

        self.assertEqual(details["type"], "tls")
        self.assertEqual(details["version"], "1.2")

    def test_certificate_subject(self):
        certificate = self.get_asset("certificate")
        details = certificate["cryptoProperties"][
            "certificateProperties"
        ]

        self.assertEqual(
            details["subjectName"],
            self.finding["certificate_subject"]
        )

    def test_certificate_references(self):
        refs = {
            asset["bom-ref"]: asset
            for asset in self.assets
        }

        certificate = self.get_asset("certificate")
        details = certificate["cryptoProperties"][
            "certificateProperties"
        ]

        signature = refs[details["signatureAlgorithmRef"]]
        public_key = refs[details["subjectPublicKeyRef"]]

        self.assertEqual(
            signature["name"],
            self.finding["certificate_signature_algorithm"]
        )

        self.assertEqual(
            public_key["cryptoProperties"]["assetType"],
            "related-crypto-material"
        )

    def test_public_key_size(self):
        key = self.get_asset("related-crypto-material")
        details = key["cryptoProperties"][
            "relatedCryptoMaterialProperties"
        ]

        self.assertEqual(details["type"], "public-key")
        self.assertEqual(details["size"], 2048)
        self.assertNotIn("value", details)

    def test_public_key_algorithm_reference(self):
        key = self.get_asset("related-crypto-material")
        details = key["cryptoProperties"][
            "relatedCryptoMaterialProperties"
        ]

        algorithm = next(
            asset for asset in self.assets
            if asset["bom-ref"] == details["algorithmRef"]
        )

        self.assertEqual(algorithm["name"], "RSA")

    def test_unique_references(self):
        refs = [asset["bom-ref"] for asset in self.assets]
        self.assertEqual(len(refs), len(set(refs)))

    def test_no_invented_risk_metadata(self):
        finding = dict(
            self.finding,
            risk_score=85,
            quantum_status="vulnerable"
        )

        assets = generate_cbom([finding])["components"]

        for asset in assets[1:]:
            names = {
                prop["name"]
                for prop in asset["properties"]
            }

            self.assertNotIn(
                "cryptobom-guard:risk_score", names
            )

            self.assertNotIn(
                "cryptobom-guard:quantum_status", names
            )

    def test_missing_certificate_evidence(self):
        finding = {
            key: value
            for key, value in self.finding.items()
            if not key.startswith("certificate_")
        }

        assets = generate_cbom([finding])["components"]

        types = [
            asset["cryptoProperties"]["assetType"]
            for asset in assets
        ]

        self.assertNotIn("certificate", types)
        self.assertNotIn("related-crypto-material", types)

    def test_original_finding_count(self):
        properties = {
            prop["name"]: prop["value"]
            for prop in self.bom["metadata"]["properties"]
        }

        self.assertEqual(
            properties["cryptobom-guard:finding_count"],
            "1"
        )


if __name__ == "__main__":
    unittest.main()
