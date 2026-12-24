
import tempfile
import unittest
from pathlib import Path

import policy_gate


class TestCryptoPolicyGate(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.repo = self.temp_dir.name

        self.policy = {
            "banned_algorithms": [
                {
                    "id": "MD5",
                    "patterns": ["MD5"],
                    "severity": "high",
                    "replacement": "SHA-256",
                    "message": "MD5 is deprecated."
                },
                {
                    "id": "SHA1",
                    "patterns": ["SHA1"],
                    "severity": "high",
                    "replacement": "SHA-256",
                    "message": "SHA1 is deprecated."
                }
            ],
            "allowlist": [
                {
                    "file": "samples/mock-repo/*",
                    "algorithm": "MD5",
                    "justification": "Approved test fixture."
                }
            ]
        }

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_file(self, relative_path, content):
        file_path = Path(self.repo) / relative_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        return relative_path

    def test_detects_md5(self):
        path = self.create_file("test.py", "hash = MD5(data)")
        violations = policy_gate.scan_file(
            self.repo, path, self.policy
        )
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].algorithm, "MD5")

    def test_detects_sha1(self):
        path = self.create_file("test.py", "hash = SHA1(data)")
        violations = policy_gate.scan_file(
            self.repo, path, self.policy
        )
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].algorithm, "SHA1")

    def test_allows_approved_sample_file(self):
        path = self.create_file(
            "samples/mock-repo/test.py",
            "hash = MD5(data)"
        )
        violations = policy_gate.scan_file(
            self.repo, path, self.policy
        )
        self.assertEqual(violations, [])

    def test_skips_detector_definition_file(self):
        path = self.create_file(
            "binary-scanner/signatures.json",
            '{"algorithm": "MD5"}'
        )
        violations = policy_gate.scan_file(
            self.repo, path, self.policy
        )
        self.assertEqual(violations, [])

    def test_handles_missing_file(self):
        violations = policy_gate.scan_file(
            self.repo, "missing.py", self.policy
        )
        self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
