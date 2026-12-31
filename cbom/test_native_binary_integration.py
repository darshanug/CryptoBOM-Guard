import json
import unittest
from pathlib import Path
from collections import Counter

from validator import validate_finding
from generator import generate_cbom
from normalizer import normalize_report
from processor import remove_duplicates


class TestNativeBinaryIntegration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        folder = Path(__file__).parent / "fixtures" / "combined-scanners"

        def load(name):
            return json.loads(
                (folder / name).read_text(encoding="utf-8-sig")
            )

        cls.binary_report = load("binary-native.json")
        cls.binary = cls.binary_report["findings"]
        cls.ast = load("ast.json")["findings"]
        cls.tls = load("tls.json")["findings"]
        cls.combined = cls.ast + cls.binary + cls.tls

    def test_native_binary_count(self):
        self.assertEqual(len(self.binary), 13)

    def test_native_binary_validation(self):
        for finding in self.binary:
            valid, message = validate_finding(finding)
            self.assertTrue(valid, message)

    def test_native_binary_source(self):
        self.assertTrue(
            all(f["source"] == "binary" for f in self.binary)
        )

    def test_native_binary_severity(self):
        counts = Counter(f["severity"] for f in self.binary)
        self.assertEqual(
            counts,
            {"info": 3, "high": 6, "medium": 4}
        )

    def test_unknown_key_sizes_preserved(self):
        self.assertTrue(
            all(f["key_size"] is None for f in self.binary)
        )

    def test_normalization_not_required(self):
        self.assertEqual(
            normalize_report(self.binary_report),
            self.binary_report
        )

    def test_binary_evidence_preserved(self):
        bom = generate_cbom(self.binary)

        self.assertEqual(len(bom["components"]), 13)

        for component, finding in zip(bom["components"], self.binary):
            properties = {
                p["name"]: p["value"]
                for p in component["properties"]
            }

            for field in (
                "source", "file", "severity", "evidence",
                "confidence", "matched_signature", "scanner",
                "offset", "layer_id"
            ):
                if finding.get(field) is not None:
                    self.assertEqual(
                        properties.get("cryptobom-guard:" + field),
                        str(finding[field])
                    )

    def test_combined_findings_validation(self):
        self.assertEqual(len(self.combined), 61)

        for finding in self.combined:
            valid, message = validate_finding(finding)
            self.assertTrue(valid, message)

    def test_combined_duplicate_handling(self):
        self.assertEqual(
            len(remove_duplicates(self.combined)), 61
        )

    def test_combined_asset_count(self):
        bom = generate_cbom(self.combined)
        self.assertEqual(len(bom["components"]), 43)

    def test_combined_observation_count(self):
        bom = generate_cbom(self.combined)
        observations = [
            p for p in bom["metadata"].get("properties", [])
            if p["name"] == "cryptobom-guard:observation"
        ]
        self.assertEqual(len(observations), 23)


if __name__ == "__main__":
    unittest.main()
