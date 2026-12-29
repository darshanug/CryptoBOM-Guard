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


if __name__ == "__main__":
    unittest.main()
