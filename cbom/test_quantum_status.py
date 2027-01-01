import unittest

from generator import generate_cbom
from risk_metadata import validate_risk_metadata
from validator import validate_finding


class TestQuantumStatus(unittest.TestCase):

    def setUp(self):
        self.finding = {
            "source": "static",
            "file": "sample.py",
            "host": None,
            "line": 10,
            "algorithm": "RSA",
            "library": "cryptography",
            "key_size": 2048,
            "severity": "high"
        }

    def test_valid_statuses(self):
        for status in ("safe", "vulnerable", "broken", "unknown"):
            with self.subTest(status=status):
                self.assertEqual(
                    validate_risk_metadata({"quantum_status": status}),
                    []
                )

    def test_invalid_statuses(self):
        for status in ("invalid", "", True, 123, [], {}):
            with self.subTest(status=status):
                self.assertTrue(
                    validate_risk_metadata({"quantum_status": status})
                )

    def test_missing_status(self):
        self.assertEqual(validate_risk_metadata({}), [])

    def test_null_status(self):
        self.assertEqual(
            validate_risk_metadata({"quantum_status": None}), []
        )

    def test_validator_accepts_status(self):
        self.finding["quantum_status"] = "vulnerable"
        valid, message = validate_finding(self.finding)
        self.assertTrue(valid, message)

    def test_validator_rejects_invalid_status(self):
        self.finding["quantum_status"] = "invalid"
        valid, _ = validate_finding(self.finding)
        self.assertFalse(valid)

    def test_generator_preserves_status(self):
        self.finding["quantum_status"] = "vulnerable"
        bom = generate_cbom([self.finding])

        properties = {
            p["name"]: p["value"]
            for p in bom["components"][0]["properties"]
        }

        self.assertEqual(
            properties["cryptobom-guard:quantum_status"],
            "vulnerable"
        )

    def test_generator_does_not_invent_status(self):
        bom = generate_cbom([self.finding])

        names = [
            p["name"]
            for p in bom["components"][0]["properties"]
        ]

        self.assertNotIn(
            "cryptobom-guard:quantum_status", names
        )


if __name__ == "__main__":
    unittest.main()
