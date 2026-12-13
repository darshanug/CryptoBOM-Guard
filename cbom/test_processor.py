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

        result = remove_duplicates(findings)

        self.assertEqual(len(result), 1)

    def test_unique_findings(self):
        findings = [
            {"algorithm": "RSA", "file": "app.py"},
            {"algorithm": "AES", "file": "main.py"}
        ]

        result = remove_duplicates(findings)

        self.assertEqual(len(result), 2)

    def test_empty_findings(self):
        self.assertEqual(remove_duplicates([]), [])

    def test_asymmetric_algorithm(self):
        self.assertEqual(
            classify_algorithm("RSA"),
            "asymmetric"
        )

    def test_symmetric_algorithm(self):
        self.assertEqual(
            classify_algorithm("AES"),
            "symmetric"
        )

    def test_hash_algorithm(self):
        self.assertEqual(
            classify_algorithm("MD5"),
            "hash"
        )

    def test_post_quantum_algorithm(self):
        self.assertEqual(
            classify_algorithm("ML-KEM"),
            "post-quantum"
        )

    def test_unknown_algorithm(self):
        self.assertEqual(
            classify_algorithm("XYZ"),
            "unknown"
        )

    def test_case_insensitive_algorithm(self):
        self.assertEqual(
            classify_algorithm("rsa"),
            "asymmetric"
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


if __name__ == "__main__":
    unittest.main()
