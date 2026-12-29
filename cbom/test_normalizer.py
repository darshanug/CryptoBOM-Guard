import unittest

from normalizer import normalize_finding, normalize_report
from generator import generate_cbom


class TestNormalizer(unittest.TestCase):

    def test_binary_warning(self):
        result = normalize_finding({
            "source": "binary",
            "severity": "warning"
        })

        self.assertEqual(result["severity"], "unknown")
        self.assertEqual(
            result["original_severity"], "warning"
        )

    def test_valid_severities_unchanged(self):
        for severity in [
            "critical", "high", "medium",
            "low", "info", "unknown"
        ]:
            finding = {
                "source": "binary",
                "severity": severity
            }

            self.assertEqual(
                normalize_finding(finding), finding
            )

    def test_other_sources_unchanged(self):
        finding = {
            "source": "static",
            "severity": "warning"
        }

        self.assertEqual(
            normalize_finding(finding), finding
        )

    def test_original_input_not_modified(self):
        finding = {
            "source": "binary",
            "severity": "warning"
        }

        normalize_finding(finding)

        self.assertEqual(finding["severity"], "warning")
        self.assertNotIn("original_severity", finding)

    def test_invalid_report_rejected(self):
        for report in [
            [],
            {},
            {"findings": None},
            {"findings": [None]}
        ]:
            with self.assertRaises(ValueError):
                normalize_report(report)

    def test_unrecognized_severity_not_hidden(self):
        finding = {
            "source": "binary",
            "severity": "invalid"
        }

        self.assertEqual(
            normalize_finding(finding), finding
        )

    def test_original_severity_in_cbom(self):
        finding = normalize_finding({
            "source": "binary",
            "file": "sample.elf",
            "host": None,
            "line": None,
            "algorithm": "RSA",
            "library": None,
            "key_size": None,
            "severity": "warning"
        })

        cbom = generate_cbom([finding])

        properties = {
            p["name"]: p["value"]
            for p in cbom["components"][0]["properties"]
        }

        self.assertEqual(
            properties["cryptobom-guard:original_severity"],
            "warning"
        )

        self.assertEqual(
            properties["cryptobom-guard:severity"],
            "unknown"
        )


if __name__ == "__main__":
    unittest.main()
