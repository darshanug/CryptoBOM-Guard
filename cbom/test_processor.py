import unittest

from processor import (
    remove_duplicates,
    classify_algorithm,
    summarize_algorithms
)


class TestProcessor(unittest.TestCase):

    def test_duplicate_removal(self):
        findings = [
            {"algorithm": "RSA", "file": "app.py"},
            {"algorithm": "RSA", "file": "app.py"}
        ]
        self.assertEqual(len(remove_duplicates(findings)), 1)

    def test_unique_findings(self):
        findings = [
            {"algorithm": "RSA", "file": "app.py"},
            {"algorithm": "AES", "file": "main.py"}
        ]
        self.assertEqual(len(remove_duplicates(findings)), 2)

    def test_empty_findings(self):
        self.assertEqual(remove_duplicates([]), [])

    def test_asymmetric_algorithm(self):
        self.assertEqual(classify_algorithm("RSA"), "asymmetric")

    def test_symmetric_algorithm(self):
        self.assertEqual(classify_algorithm("AES"), "symmetric")

    def test_hash_algorithm(self):
        self.assertEqual(classify_algorithm("MD5"), "hash")

    def test_post_quantum_algorithm(self):
        self.assertEqual(classify_algorithm("ML-KEM"), "post-quantum")

    def test_unknown_algorithm(self):
        self.assertEqual(classify_algorithm("XYZ"), "unknown")

    def test_case_insensitive_algorithm(self):
        self.assertEqual(classify_algorithm("rsa"), "asymmetric")

    def test_aes_ecb_classification(self):
        self.assertEqual(classify_algorithm("AES-ECB"), "symmetric")

    def test_library_import_classification(self):
        self.assertEqual(
            classify_algorithm("(library import)"),
            "informational"
        )

    def test_protocol_classification(self):
        self.assertEqual(
            classify_algorithm("TLS<1.2 / SSLv3"),
            "protocol"
        )

    def test_configuration_classification(self):
        self.assertEqual(
            classify_algorithm("Asymmetric key size"),
            "configuration"
        )

    def test_algorithm_summary(self):
        findings = [
            {"algorithm": "RSA"},
            {"algorithm": "AES"},
            {"algorithm": "MD5"}
        ]

        result = summarize_algorithms(findings)

        self.assertEqual(result["asymmetric"], 1)
        self.assertEqual(result["symmetric"], 1)
        self.assertEqual(result["hash"], 1)

    def test_mixed_findings_summary(self):
        findings = [
            {"algorithm": "RSA"},
            {"algorithm": "AES-ECB"},
            {"algorithm": "MD5"},
            {"algorithm": "ML-KEM"},
            {"algorithm": "(library import)"},
            {"algorithm": "TLS<1.2 / SSLv3"},
            {"algorithm": "Asymmetric key size"},
            {"algorithm": "XYZ"}
        ]

        expected = {
            "asymmetric": 1,
            "symmetric": 1,
            "hash": 1,
            "post-quantum": 1,
            "informational": 1,
            "protocol": 1,
            "configuration": 1,
            "unknown": 1
        }

        self.assertEqual(summarize_algorithms(findings), expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
