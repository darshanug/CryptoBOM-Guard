"""CLI tests for validate_cbom.py, using one valid and one invalid CBOM sample."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("validate_cbom.py")

VALID_CBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.7",
    "version": 1,
    "metadata": {"timestamp": "2026-12-22T10:00:00Z"},
    "components": [
        {
            "type": "cryptographic-asset",
            "bom-ref": "aes-256-gcm",
            "name": "AES-256-GCM",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": "ae",
                    "algorithmFamily": "AES",
                    "parameterSetIdentifier": "256",
                    "mode": "gcm",
                    "cryptoFunctions": ["encrypt", "decrypt"],
                },
            },
        },
        {
            "type": "cryptographic-asset",
            "bom-ref": "session-key-1",
            "name": "Session Key 1",
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {
                    "type": "secret-key",
                    "size": 256,
                    "state": "active",
                },
            },
        },
    ],
}

INVALID_CBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.7",
    "version": 1,
    "components": [
        {
            "type": "cryptographic-asset",
            "name": "Broken Cipher",
            "cryptoProperties": {
                "assetType": "not-a-crypto-asset",
                "algorithmProperties": {
                    "primitive": "not-a-primitive",
                },
            },
        }
    ],
}


def run_validator(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class ValidateCbomTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def write_json(self, name: str, payload: object) -> Path:
        path = self.tmp / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_valid_sample_prints_ok_and_exits_zero(self) -> None:
        path = self.write_json("valid_cbom.json", VALID_CBOM)

        result = run_validator(str(path))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "OK")
        self.assertEqual(result.stderr, "")

    def test_invalid_sample_prints_errors_with_paths_and_exits_one(self) -> None:
        path = self.write_json("invalid_cbom.json", INVALID_CBOM)

        result = run_validator(str(path))

        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("INVALID: 2 schema error(s)", result.stdout)
        self.assertIn("$.components[0].cryptoProperties.assetType", result.stdout)
        self.assertIn(
            "$.components[0].cryptoProperties.algorithmProperties.primitive",
            result.stdout,
        )
        self.assertNotIn("Traceback", result.stderr)

    def test_missing_file_exits_two_with_clear_message(self) -> None:
        path = self.tmp / "does_not_exist.json"

        result = run_validator(str(path))

        self.assertEqual(result.returncode, 2)
        self.assertIn("cannot read", result.stderr)
        self.assertIn("does_not_exist.json", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_broken_json_exits_two_with_clear_message(self) -> None:
        path = self.tmp / "broken.json"
        path.write_text("{ not json", encoding="utf-8")

        result = run_validator(str(path))

        self.assertEqual(result.returncode, 2)
        self.assertIn("not valid JSON", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_no_argument_is_a_usage_error(self) -> None:
        result = run_validator()

        self.assertEqual(result.returncode, 2)
        self.assertIn("usage", result.stderr.lower())
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
