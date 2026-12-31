import unittest
from validator import validate_finding


class TestValidator(unittest.TestCase):

    def setUp(self):
        self.finding = {
            "source": "static",
            "file": "app.py",
            "host": None,
            "line": 15,
            "algorithm": "RSA",
            "library": "cryptography",
            "key_size": 2048,
            "severity": "unknown"
        }

    def test_valid_finding(self):
        valid, message = validate_finding(self.finding)
        self.assertTrue(valid)

    def test_invalid_source(self):
        self.finding["source"] = "invalid"
        valid, message = validate_finding(self.finding)
        self.assertFalse(valid)

    def test_negative_key_size(self):
        self.finding["key_size"] = -2048
        valid, message = validate_finding(self.finding)
        self.assertFalse(valid)

    def test_missing_algorithm(self):
        del self.finding["algorithm"]
        valid, message = validate_finding(self.finding)
        self.assertFalse(valid)

    def test_invalid_severity(self):
        self.finding["severity"] = "invalid"
        valid, message = validate_finding(self.finding)
        self.assertFalse(valid)

    def test_empty_algorithm(self):
        self.finding["algorithm"] = ""
        valid, message = validate_finding(self.finding)
        self.assertFalse(valid)

    def test_null_key_size(self):
        self.finding["key_size"] = None
        valid, message = validate_finding(self.finding)
        self.assertTrue(valid)

    def test_invalid_source_type(self):
        self.finding["source"] = []
        valid, message = validate_finding(self.finding)
        self.assertFalse(valid)

    def test_valid_risk_score(self):
        finding = self.finding.copy()
        finding["risk_score"] = 85
        valid, message = validate_finding(finding)
        self.assertTrue(valid)

    def test_invalid_risk_score(self):
        finding = self.finding.copy()
        finding["risk_score"] = 150
        valid, message = validate_finding(finding)
        self.assertFalse(valid)

    def test_invalid_risk_score_type(self):
        finding = self.finding.copy()
        finding["risk_score"] = "high"
        valid, message = validate_finding(finding)
        self.assertFalse(valid)

    def test_null_risk_score(self):
        finding = self.finding.copy()
        finding["risk_score"] = None
        valid, message = validate_finding(finding)
        self.assertTrue(valid)


    def test_valid_quantum_metadata(self):
        finding = {
            **self.finding,
            "risk_score": 88,
            "risk_level": "critical",
            "quantum_classification": "shor-vulnerable",
            "quantum_exposure_score": 85,
            "risk_methodology": "cryptobom-risk-v1"
        }

        valid, message = validate_finding(finding)
        self.assertTrue(valid, message)

    def test_invalid_quantum_classification(self):
        finding = {
            **self.finding,
            "quantum_classification": "invalid"
        }

        valid, message = validate_finding(finding)
        self.assertFalse(valid)

    def test_invalid_quantum_exposure(self):
        finding = {
            **self.finding,
            "quantum_exposure_score": 150
        }

        valid, message = validate_finding(finding)
        self.assertFalse(valid)

    def test_invalid_risk_level(self):
        finding = {
            **self.finding,
            "risk_level": "invalid"
        }

        valid, message = validate_finding(finding)
        self.assertFalse(valid)

    def test_invalid_risk_methodology(self):
        finding = {
            **self.finding,
            "risk_methodology": ""
        }

        valid, message = validate_finding(finding)
        self.assertFalse(valid)


if __name__ == "__main__":
    unittest.main(verbosity=2)
