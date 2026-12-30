import unittest
from pathlib import Path

from cbom_engine import load_multiple_findings
from validator import validate_finding
from processor import remove_duplicates
from generator import generate_cbom


class TestIntegration(unittest.TestCase):

    def setUp(self):
        sample_dir = Path(__file__).parent / "sample-inputs"

        self.files = [
            sample_dir / "static-findings.json",
            sample_dir / "binary-findings.json",
            sample_dir / "tls-findings.json",
        ]

    def test_multiple_input_loading(self):
        findings = load_multiple_findings(self.files)
        self.assertGreaterEqual(len(findings), 3)

    def test_all_findings_valid(self):
        findings = load_multiple_findings(self.files)

        self.assertGreater(len(findings), 0)

        for index, finding in enumerate(findings):
            with self.subTest(index=index):
                is_valid, message = validate_finding(finding)
                self.assertTrue(is_valid, message)

    def test_duplicate_processing(self):
        findings = load_multiple_findings(self.files)

        unique = remove_duplicates(findings)
        repeated = remove_duplicates(findings + findings)

        self.assertEqual(unique, repeated)

    def test_combined_cbom_generation(self):
        findings = load_multiple_findings(self.files)
        findings = remove_duplicates(findings)

        cbom = generate_cbom(findings)

        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.6")
        self.assertEqual(
            len(cbom["components"]), len(findings)
        )

    def test_all_scanner_sources(self):
        findings = load_multiple_findings(self.files)

        sources = {finding["source"] for finding in findings}

        self.assertEqual(sources, {"static", "binary", "tls"})


if __name__ == "__main__":
    unittest.main()
