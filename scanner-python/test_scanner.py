"""Run with:  python -m unittest test_scanner -v"""
import unittest
from ts_scanner import scan_path
from risk_scoring import score_finding, score_report


class TestSamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanned, cls.findings = scan_path("samples")
        cls.found = {(f["file"], f["algorithm"], f["key_size"]) for f in cls.findings}

    def test_scans_all_four_files(self):
        self.assertEqual(self.scanned, 4)

    def check(self, file, algorithm, bits=None):
        self.assertIn((file, algorithm, bits), self.found)

    def test_python(self):
        for algo in ["MD5", "SHA-1", "DES", "AES-ECB", "ECC", "TLS<1.2 / SSLv3"]:
            self.check("sample.py", algo)
        self.check("sample.py", "RSA", 1024)
        self.check("sample.py", "RSA", 2048)

    def test_java(self):
        for algo in ["DES", "3DES", "AES-ECB", "MD5", "SHA-1", "RSA", "ECC", "TLS<1.2 / SSLv3"]:
            self.check("Sample.java", algo)
        self.check("Sample.java", "Asymmetric key size", 1024)

    def test_go(self):
        for algo in ["MD5", "SHA-1", "DES", "ECC"]:
            self.check("sample.go", algo)
        self.check("sample.go", "RSA", 1024)

    def test_cpp(self):
        for algo in ["MD5", "DES", "AES-ECB", "SHA-1"]:
            self.check("sample.cpp", algo)
        self.check("sample.cpp", "RSA", 1024)

    def test_no_duplicates(self):
        keys = [(f["file"], f["line"], f["rule_id"]) for f in self.findings]
        self.assertEqual(len(keys), len(set(keys)))

    def test_common_findings_format_compatibility(self):
        required_fields = {"source", "host", "evidence", "category", "rule_id", "language"}
        self.assertEqual(len(self.findings), 47)
        for finding in self.findings:
            with self.subTest(file=finding["file"], line=finding["line"], rule_id=finding["rule_id"]):
                self.assertTrue(required_fields.issubset(finding))
                self.assertEqual(finding["source"], "static")
                self.assertIsNone(finding["host"])
                self.assertTrue(finding["evidence"])
                self.assertTrue(finding["category"])
                self.assertTrue(finding["rule_id"])
                self.assertTrue(finding["language"])

    def test_scoring_marks_public_key_as_shor_vulnerable(self):
        finding = {"algorithm": "RSA", "severity": "medium", "category": "quantum-vulnerable"}
        scored = score_finding(finding)
        self.assertEqual(scored["quantum_classification"], "shor-vulnerable")
        self.assertEqual(scored["quantum_exposure_score"], 85)
        self.assertEqual(scored["risk_score"], 68)
        self.assertEqual(scored["risk_level"], "high")
        self.assertNotIn("risk_score", finding)

    def test_scoring_marks_symmetric_and_hash_findings_as_grover_impacted(self):
        scored = score_finding({"algorithm": "AES-ECB", "severity": "high"})
        self.assertEqual(scored["quantum_classification"], "grover-impacted")
        self.assertEqual(scored["quantum_exposure_score"], 30)
        self.assertEqual(scored["risk_score"], 80)
        self.assertEqual(scored["risk_level"], "critical")

    def test_scoring_leaves_unclassified_library_findings_unassessed(self):
        scored = score_finding({"algorithm": "(library import)", "severity": "info", "category": "library-import"})
        self.assertEqual(scored["quantum_classification"], "not-assessed")
        self.assertIsNone(scored["quantum_exposure_score"])
        self.assertEqual(scored["risk_score"], 10)

    def test_scored_report_preserves_findings_and_adds_methodology(self):
        original = {"total_findings": 1, "findings": [{"source": "static", "host": None,
                    "algorithm": "RSA", "severity": "medium", "category": "quantum-vulnerable",
                    "evidence": "RSA.generate(2048)", "rule_id": "py-rsa", "language": "python"}]}
        scored = score_report(original)
        self.assertEqual(scored["risk_scoring"]["methodology"], "cryptobom-risk-v1")
        self.assertEqual(scored["findings"][0]["evidence"], original["findings"][0]["evidence"])
        self.assertEqual(scored["findings"][0]["quantum_classification"], "shor-vulnerable")
        self.assertNotIn("risk_scoring", original)

    def test_tls_key_exchange_is_classified_and_unknown_severity_is_scored(self):
        scored = score_finding({
            "source": "tls", "algorithm": "AES", "cipher_suite": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "key_exchange": "ECDHE", "key_size": 256, "severity": "unknown",
        })
        self.assertEqual(scored["quantum_classification"], "shor-vulnerable")
        self.assertEqual(scored["key_size_status"], "not-reported")
        self.assertEqual(scored["risk_score"], 68)
        self.assertEqual(scored["risk_level"], "high")

    def test_tls_certificate_public_key_algorithm_is_classified(self):
        scored = score_finding({
            "source": "tls", "algorithm": "certificate", "public_key_algorithm": "Ed25519",
            "key_size": 256, "severity": "unknown",
        })
        self.assertEqual(scored["quantum_classification"], "shor-vulnerable")
        self.assertEqual(scored["key_size_status"], "reported")
        self.assertEqual(scored["risk_score"], 68)

    def test_binary_public_key_without_key_size_remains_quantum_classified(self):
        scored = score_finding({
            "source_type": "binary", "algorithm": "RSA", "severity": "high",
            "confidence": "high", "evidence": "RSA public-key symbol",
        })
        self.assertEqual(scored["quantum_classification"], "shor-vulnerable")
        self.assertEqual(scored["key_size_status"], "not-reported")
        self.assertEqual(scored["risk_score"], 88)

    def test_unrecognized_severity_uses_documented_neutral_baseline(self):
        scored = score_finding({"source_type": "binary", "algorithm": "unknown primitive", "severity": "unrated"})
        self.assertEqual(scored["risk_score"], 55)
        self.assertEqual(scored["risk_level"], "medium")
        self.assertEqual(scored["quantum_classification"], "not-assessed")

    def test_binary_array_input_is_wrapped_and_scored(self):
        scored = score_report([{"source_type": "binary", "algorithm": "AES", "severity": "high"}])
        self.assertEqual(scored["total_findings"], 1)
        self.assertEqual(scored["risk_scoring"]["methodology"], "cryptobom-risk-v1")
        self.assertEqual(scored["findings"][0]["quantum_classification"], "grover-impacted")

    def test_existing_ast_quantum_score_is_unchanged(self):
        rsa_finding = next(f for f in self.findings if f["rule_id"] in {"py-rsa", "py-rsa-cryptography"} and f["key_size"] == 2048)
        scored = score_finding(rsa_finding)
        self.assertEqual(scored["risk_score"], 68)
        self.assertEqual(scored["risk_level"], "high")
        self.assertEqual(scored["quantum_classification"], "shor-vulnerable")

    def test_quantum_status_marks_known_broken_crypto(self):
        for algorithm in ("DES", "3DES", "MD5", "SHA-1", "RC4"):
            with self.subTest(algorithm=algorithm):
                scored = score_finding({"algorithm": algorithm, "category": "broken", "severity": "high"})
                self.assertEqual(scored["quantum_status"], "broken")

    def test_quantum_status_marks_shor_and_weak_configuration_vulnerable(self):
        shor = score_finding({"algorithm": "RSA", "category": "quantum-vulnerable", "severity": "medium"})
        weak = score_finding({"algorithm": "AES-ECB", "category": "weak-config", "severity": "high"})
        self.assertEqual(shor["quantum_status"], "vulnerable")
        self.assertEqual(weak["quantum_status"], "vulnerable")

    def test_quantum_status_safe_requires_explicit_pqc_evidence(self):
        supported = score_finding({
            "algorithm": "ML-KEM-768", "category": "post-quantum", "severity": "info",
            "evidence": "ML-KEM-768 key encapsulation",
        })
        incomplete = score_finding({"algorithm": "ML-KEM-768", "severity": "unknown"})
        self.assertEqual(supported["quantum_status"], "safe")
        self.assertEqual(incomplete["quantum_status"], "unknown")

    def test_quantum_status_does_not_call_grover_impact_safe_without_context(self):
        scored = score_finding({"algorithm": "AES", "key_size": 256, "severity": "info"})
        self.assertEqual(scored["quantum_classification"], "grover-impacted")
        self.assertEqual(scored["quantum_status"], "unknown")

    def test_unknown_quantum_status_does_not_infer_safety_from_import(self):
        scored = score_finding({"algorithm": "(library import)", "category": "library-import", "severity": "info"})
        self.assertEqual(scored["quantum_status"], "unknown")

    def test_report_preserves_existing_risk_metadata_and_adds_status_method(self):
        report = {"findings": [], "risk_scoring": {"methodology": "cryptobom-risk-v1", "version": "1.0", "existing": "preserved"}}
        scored = score_report(report)
        self.assertEqual(scored["risk_scoring"]["methodology"], "cryptobom-risk-v1")
        self.assertEqual(scored["risk_scoring"]["version"], "1.0")
        self.assertEqual(scored["risk_scoring"]["existing"], "preserved")
        self.assertEqual(scored["risk_scoring"]["quantum_status_methodology"], "cryptobom-status-v1")


if __name__ == "__main__":
    unittest.main()
