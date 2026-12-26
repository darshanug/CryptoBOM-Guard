
import unittest
from generator import generate_cbom


class TestRiskProperties(unittest.TestCase):

    def setUp(self):
        self.finding = {
            "source": "static",
            "file": "payment.py",
            "host": None,
            "line": 15,
            "algorithm": "RSA",
            "library": "cryptography",
            "key_size": 2048,
            "severity": "high",
            "service": "payment-service",
            "repository": "CryptoBOM-Guard",
            "evidence": "RSA-2048 detected",
            "risk_score": 85
        }

    def get_properties(self):
        cbom = generate_cbom([self.finding])

        return {
            prop["name"]: prop["value"]
            for prop in cbom["components"][0]["properties"]
        }

    def test_risk_score_preserved(self):
        properties = self.get_properties()
        self.assertEqual(
            properties["cryptobom-guard:risk_score"],
            "85"
        )

    def test_evidence_preserved(self):
        properties = self.get_properties()
        self.assertEqual(
            properties["cryptobom-guard:evidence"],
            "RSA-2048 detected"
        )

    def test_zero_risk_score(self):
        self.finding["risk_score"] = 0
        properties = self.get_properties()
        self.assertEqual(
            properties["cryptobom-guard:risk_score"],
            "0"
        )

    def test_null_risk_score(self):
        self.finding["risk_score"] = None
        properties = self.get_properties()
        self.assertNotIn(
            "cryptobom-guard:risk_score",
            properties
        )

    def test_missing_risk_score(self):
        del self.finding["risk_score"]
        properties = self.get_properties()
        self.assertNotIn(
            "cryptobom-guard:risk_score",
            properties
        )

    def test_decimal_risk_score(self):
        self.finding["risk_score"] = 75.5
        properties = self.get_properties()
        self.assertEqual(
            properties["cryptobom-guard:risk_score"],
            "75.5"
        )


if __name__ == "__main__":
    unittest.main()
