import unittest
from copy import deepcopy

from remediation_mapper import merge_recommendations


class TestRemediationMapper(unittest.TestCase):

    def setUp(self):
        self.finding = {
            "id": "INT-TLS-001",
            "source": "tls",
            "service": "nginx",
            "host": "integration.example.com",
            "port": 443,
            "issue": "TLS 1.0 enabled",
            "severity": "high",
            "algorithm": "TLS 1.0",
            "risk_score": 90
        }

        self.recommendation = {
            "finding_id": "INT-TLS-001",
            "source": "tls",
            "service": "nginx",
            "host": "integration.example.com",
            "port": 443,
            "issue": "TLS 1.0 enabled",
            "severity": "high",
            "action": "Disable legacy TLS protocols",
            "reason": "Allow TLS 1.2 and TLS 1.3 only.",
            "status": "generated"
        }

    def merge(self):
        return merge_recommendations(
            [self.finding], [self.recommendation]
        )

    def test_valid_mapping(self):
        result = self.merge()
        self.assertIn("Disable legacy TLS", result[0]["recommendation"])

    def test_preserves_original_data(self):
        original = deepcopy(self.finding)
        result = self.merge()
        self.assertEqual(result[0]["risk_score"], 90)
        self.assertEqual(self.finding, original)

    def test_mismatched_metadata(self):
        for field in ("source", "service", "host", "issue", "severity"):
            with self.subTest(field=field):
                original = self.recommendation[field]
                self.recommendation[field] = "different"

                with self.assertRaises(ValueError):
                    self.merge()

                self.recommendation[field] = original

    def test_port_mismatch(self):
        self.recommendation["port"] = 8443

        with self.assertRaises(ValueError):
            self.merge()

    def test_unknown_finding(self):
        self.recommendation["finding_id"] = "UNKNOWN"

        with self.assertRaises(ValueError):
            self.merge()

    def test_duplicate_recommendation(self):
        with self.assertRaises(ValueError):
            merge_recommendations(
                [self.finding],
                [self.recommendation, self.recommendation]
            )

    def test_duplicate_finding_id(self):
        with self.assertRaises(ValueError):
            merge_recommendations(
                [self.finding, self.finding],
                [self.recommendation]
            )

    def test_skipped_recommendation(self):
        self.recommendation["status"] = "skipped"
        self.assertNotIn("recommendation", self.merge()[0])

    def test_dry_run_recommendation(self):
        self.recommendation["status"] = "dry_run"
        self.assertNotIn("recommendation", self.merge()[0])

    def test_invalid_action(self):
        self.recommendation["action"] = ""

        with self.assertRaises(ValueError):
            self.merge()

    def test_invalid_status(self):
        self.recommendation["status"] = "unknown"

        with self.assertRaises(ValueError):
            self.merge()

    def test_no_recommendations(self):
        result = merge_recommendations([self.finding], [])
        self.assertEqual(result, [self.finding])

    def test_conflicting_recommendation(self):
        self.finding["recommendation"] = "Different action"

        with self.assertRaises(ValueError):
            self.merge()


if __name__ == "__main__":
    unittest.main()
