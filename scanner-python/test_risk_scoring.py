"""Controlled acceptance and regression tests for risk_scoring.py (Phase 2)."""
import math
import unittest

from risk_scoring import score_finding, score_report


class TestRiskScoringV2(unittest.TestCase):
    def test_rsa1024_payment_long_retention_is_critical(self):
        scored = score_finding({
            "algorithm": "RSA",
            "key_size": 1024,
            "severity": "high",
            "service": "payment-service",
            "data_sensitivity": "high",
            "retention_years": 20,
        })
        self.assertEqual(scored["risk_level"], "critical")
        self.assertGreaterEqual(scored["risk_score"], 80)
        self.assertEqual(scored["quantum_classification"], "shor-vulnerable")
        self.assertEqual(scored["quantum_status"], "vulnerable")
        self.assertIn("data_sensitivity 'high'", scored["risk_reason"])
        self.assertIn("retention_years 20", scored["risk_reason"])

    def test_rsa1024_public_short_retention_scores_lower_than_payment(self):
        payment = score_finding({
            "algorithm": "RSA",
            "key_size": 1024,
            "severity": "high",
            "service": "payment-service",
            "data_sensitivity": "high",
            "retention_years": 20,
        })
        public = score_finding({
            "algorithm": "RSA",
            "key_size": 1024,
            "severity": "high",
            "service": "public-service",
            "data_sensitivity": "low",
            "retention_years": 0.01,
        })
        self.assertLess(public["risk_score"], payment["risk_score"])
        self.assertEqual(public["risk_level"], "high")
        self.assertIn("data_sensitivity 'low'", public["risk_reason"])

    def test_hybrid_pq_evidenced_service_scores_low(self):
        scored = score_finding({
            "algorithm": "X25519+ML-KEM-768",
            "severity": "low",
            "category": "pqc",
            "service": "modern-tls-service",
        })
        self.assertEqual(scored["risk_level"], "low")
        self.assertEqual(scored["quantum_classification"], "hybrid-pq")
        self.assertIn("hybrid PQ key exchange", scored["risk_reason"])
        self.assertNotEqual(scored["quantum_status"], "safe")

    def test_mixed_tls_mlkem_with_rsa_certificate_is_shor_vulnerable(self):
        scored = score_finding({
            "source": "tls",
            "algorithm": "AES",
            "key_exchange": "ML-KEM-768",
            "certificate_public_key_algorithm": "RSA",
            "severity": "low",
        })
        self.assertEqual(scored["quantum_classification"], "shor-vulnerable")
        self.assertEqual(scored["quantum_status"], "vulnerable")
        self.assertIn("classical authentication/certificate", scored["risk_reason"])
        self.assertIn("not quantum-safe", scored["risk_reason"])

    def test_substring_rsa_does_not_match_unrelated_algorithm(self):
        scored = score_finding({
            "algorithm": "UNIVERSAL",
            "severity": "info",
        })
        self.assertEqual(scored["quantum_classification"], "not-assessed")
        self.assertIsNone(scored["quantum_exposure_score"])
        self.assertEqual(scored["quantum_status"], "unknown")
        self.assertEqual(scored["risk_score"], 10)
        self.assertEqual(scored["risk_level"], "info")

    def test_invalid_key_sizes_are_flagged_not_silently_accepted(self):
        for bad in (-1024, 0, True, float("nan"), float("inf")):
            with self.subTest(key_size=bad):
                scored = score_finding({
                    "algorithm": "RSA",
                    "key_size": bad,
                    "severity": "high",
                })
                self.assertEqual(scored["key_size_status"], "invalid")
                self.assertIn("invalid key_size", scored["risk_reason"])

    def test_broken_and_reduced_margin_and_pqc_are_distinguished(self):
        sha1 = score_finding({"algorithm": "SHA-1", "severity": "high"})
        aes128 = score_finding({"algorithm": "AES", "key_size": 128, "severity": "low"})
        aes256 = score_finding({"algorithm": "AES", "key_size": 256, "severity": "low"})
        mlkem = score_finding({"algorithm": "ML-KEM-768", "severity": "low", "category": "pqc"})
        self.assertEqual(sha1["quantum_status"], "broken")
        self.assertEqual(aes128["quantum_classification"], "grover-impacted")
        self.assertEqual(aes128["quantum_exposure_score"], 50)
        self.assertEqual(aes128["risk_score"], 38)
        self.assertEqual(aes128["risk_level"], "medium")
        self.assertEqual(aes128["quantum_status"], "vulnerable")
        self.assertEqual(aes256["quantum_classification"], "grover-impacted")
        self.assertEqual(aes256["quantum_exposure_score"], 10)
        self.assertEqual(aes256["risk_score"], 32)
        self.assertEqual(aes256["risk_level"], "low")
        self.assertLess(aes256["quantum_exposure_score"], aes128["quantum_exposure_score"])
        self.assertLess(aes256["risk_score"], aes128["risk_score"])
        self.assertEqual(aes256["quantum_status"], "unknown")
        self.assertEqual(mlkem["quantum_classification"], "post-quantum")
        self.assertEqual(mlkem["quantum_status"], "safe")

    def test_cli_accepts_utf8_bom_input(self):
        import json
        import subprocess
        import sys
        import tempfile
        from pathlib import Path

        payload = {"findings": [{"algorithm": "RSA", "key_size": 1024, "severity": "high"}]}
        with tempfile.TemporaryDirectory() as tmp:
            inp = Path(tmp) / "bom-input.json"
            out = Path(tmp) / "bom-output.json"
            inp.write_text(json.dumps(payload), encoding="utf-8-sig")
            result = subprocess.run(
                [sys.executable, str(Path(__file__).parent / "risk_scoring.py"), str(inp), "--out", str(out)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            scored = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(scored["risk_scoring"]["formula_version"], "cryptobom-risk-v2")
            self.assertEqual(scored["findings"][0]["risk_formula_version"], "cryptobom-risk-v2")

    def test_malformed_reports_raise_value_error(self):
        for bad in ({"invalid": True}, {"findings": "not-a-list"}, {"findings": [123]}, ["bad"]):
            with self.subTest(report=bad):
                with self.assertRaises(ValueError):
                    score_report(bad)

    def test_per_service_risk_aggregation_and_unknown_ownership(self):
        report = score_report({
            "findings": [
                {
                    "algorithm": "RSA", "key_size": 1024, "severity": "high",
                    "service": "payment-service", "data_sensitivity": "high", "retention_years": 20,
                },
                {
                    "algorithm": "X25519+ML-KEM-768", "severity": "low", "category": "pqc",
                    "service": "gateway-service",
                },
                {
                    "algorithm": "SHA-1", "severity": "high",
                },
            ]
        })
        self.assertEqual(report["risk_scoring"]["unassigned_findings"], 1)
        self.assertEqual(set(report["service_risks"].keys()), {"payment-service", "gateway-service"})
        self.assertEqual(report["service_risks"]["payment-service"]["risk_level"], "critical")
        self.assertEqual(report["service_risks"]["gateway-service"]["risk_level"], "low")
        self.assertEqual(report["service_risk_summary"][0]["service"], "payment-service")
        self.assertEqual(report["service_risks"]["gateway-service"]["data_sensitivity"], "unknown")
        self.assertEqual(report["service_risks"]["gateway-service"]["retention_years"], "unknown")


if __name__ == "__main__":
    unittest.main()
