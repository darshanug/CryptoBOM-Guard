import json
import unittest

from generator import generate_cbom


class TestAssetRepresentation(unittest.TestCase):

    def finding(self, algorithm):
        return {
            "source": "static",
            "file": "sample.py",
            "host": None,
            "line": 10,
            "algorithm": algorithm,
            "library": "test-library",
            "key_size": None,
            "severity": "unknown",
            "evidence": "Test observation"
        }

    def observations(self, cbom):
        return [
            json.loads(p["value"])
            for p in cbom["metadata"]["properties"]
            if p["name"] == "cryptobom-guard:observation"
        ]

    def test_library_import_is_observation(self):
        finding = self.finding("(library import)")
        cbom = generate_cbom([finding])

        self.assertEqual(len(cbom["components"]), 0)
        self.assertEqual(self.observations(cbom), [finding])

    def test_configuration_is_observation(self):
        finding = self.finding("Asymmetric key size")
        cbom = generate_cbom([finding])

        self.assertEqual(len(cbom["components"]), 0)
        self.assertEqual(self.observations(cbom), [finding])

    def test_protocol_rule_is_observation(self):
        finding = self.finding("TLS<1.2 / SSLv3")
        cbom = generate_cbom([finding])

        self.assertEqual(len(cbom["components"]), 0)
        self.assertEqual(self.observations(cbom), [finding])

    def test_unknown_algorithm_is_observation(self):
        finding = self.finding("Unidentified algorithm")
        cbom = generate_cbom([finding])

        self.assertEqual(len(cbom["components"]), 0)
        self.assertEqual(self.observations(cbom), [finding])

    def test_known_algorithms_preserved(self):
        findings = [
            self.finding("RSA"),
            self.finding("AES"),
            self.finding("SHA-1")
        ]

        cbom = generate_cbom(findings)

        self.assertEqual(len(cbom["components"]), 3)
        self.assertEqual(len(self.observations(cbom)), 0)

    def test_concrete_protocol_preserved(self):
        cbom = generate_cbom([
            self.finding("TLS 1.3")
        ])

        self.assertEqual(
            cbom["components"][0]["cryptoProperties"]["assetType"],
            "protocol"
        )

    def test_no_findings_lost(self):
        findings = [
            self.finding("RSA"),
            self.finding("AES"),
            self.finding("(library import)"),
            self.finding("Asymmetric key size"),
            self.finding("TLS<1.2 / SSLv3")
        ]

        cbom = generate_cbom(findings)

        total = (
            len(cbom["components"])
            + len(self.observations(cbom))
        )

        self.assertEqual(total, len(findings))


if __name__ == "__main__":
    unittest.main()
