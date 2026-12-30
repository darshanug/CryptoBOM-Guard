import unittest

from generator import generate_cbom


class TestScannerMetadata(unittest.TestCase):

    def setUp(self):
        self.finding = {
            "source": "static",
            "algorithm": "AES-ECB",
            "file": "Sample.java",
            "language": "java",
            "rule_id": "java-aes-ecb",
            "category": "weak-config",
            "severity": "high",
            "risk_score": 85
        }

    def get_properties(self):
        cbom = generate_cbom([self.finding])

        return {
            item["name"]: item["value"]
            for item in cbom["components"][0]["properties"]
        }

    def test_language_preserved(self):
        properties = self.get_properties()
        self.assertEqual(
            properties["cryptobom-guard:language"],
            "java"
        )

    def test_rule_id_preserved(self):
        properties = self.get_properties()
        self.assertEqual(
            properties["cryptobom-guard:rule_id"],
            "java-aes-ecb"
        )

    def test_category_preserved(self):
        properties = self.get_properties()
        self.assertEqual(
            properties["cryptobom-guard:category"],
            "weak-config"
        )

    def test_missing_metadata(self):
        del self.finding["language"]
        del self.finding["rule_id"]
        del self.finding["category"]

        properties = self.get_properties()

        for field in ["language", "rule_id", "category"]:
            self.assertNotIn(
                f"cryptobom-guard:{field}",
                properties
            )

    def test_null_metadata(self):
        self.finding["language"] = None
        self.finding["rule_id"] = None
        self.finding["category"] = None

        properties = self.get_properties()

        for field in ["language", "rule_id", "category"]:
            self.assertNotIn(
                f"cryptobom-guard:{field}",
                properties
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
