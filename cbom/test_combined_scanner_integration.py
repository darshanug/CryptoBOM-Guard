import json
import unittest

from collections import Counter
from pathlib import Path

from jsonschema import Draft7Validator
from referencing import Registry, Resource

from generator import generate_cbom
from normalizer import normalize_report
from processor import remove_duplicates
from validator import validate_finding


class TestCombinedScannerIntegration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parent
        fixtures = root / "fixtures" / "combined-scanners"

        def load(name):
            return json.loads(
                (fixtures / name).read_text(
                    encoding="utf-8-sig"
                )
            )

        cls.ast = load("ast.json")
        cls.binary = load("binary.json")
        cls.tls = load("tls.json")

        cls.normalized = normalize_report(cls.binary)

        cls.findings = (
            cls.ast["findings"]
            + cls.normalized["findings"]
            + cls.tls["findings"]
        )

        cls.cbom = generate_cbom(
            remove_duplicates(cls.findings)
        )

        cls.assets = cls.cbom["components"]

        cls.observations = [
            json.loads(item["value"])
            for item in cls.cbom["metadata"]["properties"]
            if item["name"] == "cryptobom-guard:observation"
        ]

        schema = json.loads(
            (root / "schemas" / "bom-1.6.schema.json")
            .read_text(encoding="utf-8")
        )

        spdx = json.loads(
            (root / "schemas" / "spdx.schema.json")
            .read_text(encoding="utf-8")
        )

        registry = Registry().with_resources([
            (
                "http://cyclonedx.org/schema/spdx.schema.json",
                Resource.from_contents(spdx)
            ),
            (
                "https://cyclonedx.org/schema/spdx.schema.json",
                Resource.from_contents(spdx)
            )
        ])

        cls.schema_validator = Draft7Validator(
            schema,
            registry=registry,
            format_checker=Draft7Validator.FORMAT_CHECKER
        )

    def test_scanner_source_counts(self):
        self.assertEqual(
            Counter(f["source"] for f in self.findings),
            {"static": 47, "binary": 13, "tls": 1}
        )

    def test_every_finding_valid(self):
        for index, finding in enumerate(self.findings):
            with self.subTest(index=index):
                valid, message = validate_finding(finding)
                self.assertTrue(valid, message)

    def test_total_findings(self):
        self.assertEqual(len(self.findings), 61)

    def test_binary_warning_normalization(self):
        original = [
            f for f in self.binary["findings"]
            if f["severity"] == "warning"
        ]

        normalized = [
            f for f in self.normalized["findings"]
            if f.get("original_severity") == "warning"
        ]

        self.assertEqual(len(original), 4)
        self.assertEqual(len(normalized), 4)

        for finding in normalized:
            self.assertEqual(finding["severity"], "unknown")

    def test_no_duplicate_findings(self):
        self.assertEqual(
            len(remove_duplicates(self.findings)),
            61
        )

    def test_asset_count(self):
        self.assertEqual(len(self.assets), 43)

    def test_observation_count(self):
        self.assertEqual(len(self.observations), 23)

    def test_no_findings_lost(self):
        self.assertEqual(
            sum(
                not any(
                    p["name"] == "cryptobom-guard:parent_asset_ref"
                    for p in asset["properties"]
                )
                for asset in self.assets
            ) + len(self.observations),
            len(self.findings)
        )

    def test_unique_asset_references(self):
        references = [
            asset["bom-ref"] for asset in self.assets
        ]

        self.assertEqual(
            len(references),
            len(set(references))
        )

    def test_tls_metadata_preserved(self):
        tls_assets = []

        for asset in self.assets:
            properties = {
                p["name"]: p["value"]
                for p in asset["properties"]
            }

            if properties.get(
                "cryptobom-guard:source"
            ) == "tls":
                tls_assets.append(properties)

        self.assertEqual(len(tls_assets), 6)

        tls_assets = [
            asset for asset in tls_assets
            if not any(
                p["name"] == "cryptobom-guard:parent_asset_ref"
                for p in asset["properties"]
            )
        ]

        self.assertEqual(len(tls_assets), 1)

        properties = tls_assets[0]

        expected = {
            "protocol": "TLS 1.2",
            "cipher_suite": "TLS_RSA_WITH_AES_128_CBC_SHA",
            "key_exchange": "RSA",
            "encryption_algorithm": "AES-128-CBC",
            "mac_algorithm": "SHA-1",
            "certificate_public_key_algorithm": "RSA",
            "certificate_public_key_size": "2048"
        }

        for field, value in expected.items():
            self.assertEqual(
                properties[f"cryptobom-guard:{field}"],
                value
            )

    def test_cyclonedx_schema(self):
        errors = list(
            self.schema_validator.iter_errors(self.cbom)
        )

        self.assertEqual(
            errors,
            [],
            "\n".join(str(error) for error in errors)
        )


if __name__ == "__main__":
    unittest.main()
