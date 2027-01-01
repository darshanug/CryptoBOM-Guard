import unittest

from generator import generate_cbom
from validator import validate_finding


class TestRemediationMetadata(unittest.TestCase):

    def setUp(self):
        self.finding = {
            "source": "static",
            "file": "sample.py",
            "host": None,
            "line": 10,
            "algorithm": "MD5",
            "library": "hashlib",
            "key_size": None,
            "severity": "high"
        }

    def test_valid_recommendation(self):
        self.finding["recommendation"] = (
            "Replace MD5 with an appropriate secure alternative."
        )

        valid, message = validate_finding(self.finding)
        self.assertTrue(valid, message)

    def test_missing_recommendation(self):
        valid, message = validate_finding(self.finding)
        self.assertTrue(valid, message)

    def test_null_recommendation(self):
        self.finding["recommendation"] = None

        valid, message = validate_finding(self.finding)
        self.assertTrue(valid, message)

    def test_invalid_recommendation(self):
        for value in ["", "   ", 123, True, [], {}]:
            with self.subTest(value=value):
                self.finding["recommendation"] = value
                valid, _ = validate_finding(self.finding)
                self.assertFalse(valid)

    def test_recommendation_preserved(self):
        self.finding["recommendation"] = "Review and replace MD5."

        bom = generate_cbom([self.finding])

        properties = {
            prop["name"]: prop["value"]
            for prop in bom["components"][0]["properties"]
        }

        self.assertEqual(
            properties["cryptobom-guard:recommendation"],
            self.finding["recommendation"]
        )

    def test_missing_recommendation_not_invented(self):
        bom = generate_cbom([self.finding])

        names = {
            prop["name"]
            for prop in bom["components"][0]["properties"]
        }

        self.assertNotIn(
            "cryptobom-guard:recommendation",
            names
        )


if __name__ == "__main__":
    unittest.main()
