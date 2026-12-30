import unittest

from risk_metadata import validate_risk_metadata
from generator import generate_cbom


class TestRiskMetadata(unittest.TestCase):

    def setUp(self):
        self.finding = {
            "source": "static",
            "file": "sample.py",
            "host": None,
            "line": 10,
            "algorithm": "RSA",
            "library": "cryptography",
            "key_size": 1024,
            "severity": "high",
            "risk_score": 88,
            "risk_level": "critical",
            "quantum_classification": "shor-vulnerable",
            "quantum_exposure_score": 85,
            "risk_methodology": "cryptobom-risk-v1"
        }

    def test_valid_metadata(self):
        self.assertEqual(
            validate_risk_metadata(self.finding), []
        )

    def test_missing_metadata(self):
        self.assertEqual(validate_risk_metadata({}), [])

    def test_invalid_risk_scores(self):
        for value in (-1, 101, True, "88", float("nan")):
            with self.subTest(value=value):
                finding = {**self.finding, "risk_score": value}
                self.assertTrue(validate_risk_metadata(finding))

    def test_invalid_quantum_exposure(self):
        for value in (-1, 101, False, "85", float("inf")):
            with self.subTest(value=value):
                finding = {
                    **self.finding,
                    "quantum_exposure_score": value
                }
                self.assertTrue(validate_risk_metadata(finding))

    def test_invalid_risk_level(self):
        finding = {**self.finding, "risk_level": "invalid"}
        self.assertTrue(validate_risk_metadata(finding))

    def test_invalid_classification(self):
        finding = {
            **self.finding,
            "quantum_classification": "invalid"
        }
        self.assertTrue(validate_risk_metadata(finding))

    def test_invalid_methodology(self):
        finding = {**self.finding, "risk_methodology": ""}
        self.assertTrue(validate_risk_metadata(finding))

    def test_null_quantum_exposure(self):
        finding = {
            **self.finding,
            "quantum_classification": "not-assessed",
            "quantum_exposure_score": None
        }
        self.assertEqual(validate_risk_metadata(finding), [])

    def test_zero_scores(self):
        finding = {
            **self.finding,
            "risk_score": 0,
            "quantum_exposure_score": 0
        }
        self.assertEqual(validate_risk_metadata(finding), [])

    def test_cbom_preserves_risk_metadata(self):
        bom = generate_cbom([self.finding])

        properties = {
            p["name"]: p["value"]
            for p in bom["components"][0]["properties"]
        }

        for field in (
            "risk_score",
            "risk_level",
            "quantum_classification",
            "quantum_exposure_score",
            "risk_methodology"
        ):
            self.assertEqual(
                properties[f"cryptobom-guard:{field}"],
                str(self.finding[field])
            )


if __name__ == "__main__":
    unittest.main()
