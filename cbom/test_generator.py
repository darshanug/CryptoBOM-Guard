import unittest
from generator import generate_cbom


class TestGenerator(unittest.TestCase):

    def setUp(self):
        self.findings = [
            {
                "source": "static",
                "file": "app.py",
                "host": None,
                "line": 15,
                "algorithm": "RSA",
                "library": "cryptography",
                "key_size": 2048,
                "severity": "unknown"
            }
        ]

    def test_bom_format(self):
        cbom = generate_cbom(self.findings)
        self.assertEqual(cbom["bomFormat"], "CycloneDX")

    def test_spec_version(self):
        cbom = generate_cbom(self.findings)
        self.assertEqual(cbom["specVersion"], "1.6")

    def test_component_count(self):
        cbom = generate_cbom(self.findings)
        self.assertEqual(len(cbom["components"]), 1)

    def test_component_type(self):
        cbom = generate_cbom(self.findings)
        self.assertEqual(
            cbom["components"][0]["type"],
            "cryptographic-asset"
        )

    def test_algorithm_name(self):
        cbom = generate_cbom(self.findings)
        self.assertEqual(
            cbom["components"][0]["name"], "RSA"
        )

    def test_empty_findings(self):
        cbom = generate_cbom([])
        self.assertEqual(len(cbom["components"]), 0)

    def test_unique_component_references(self):
        cbom = generate_cbom(self.findings * 2)
        refs = [
            component["bom-ref"]
            for component in cbom["components"]
        ]
        self.assertEqual(len(refs), len(set(refs)))



    def test_tool_name(self):
        cbom = generate_cbom(self.findings)

        tool = cbom["metadata"]["tools"]["components"][0]

        self.assertEqual(tool["name"], "CryptoBOM-Guard")

    def test_tool_version(self):
        cbom = generate_cbom(self.findings)

        tool = cbom["metadata"]["tools"]["components"][0]

        self.assertEqual(tool["version"], "0.1.0")

    def test_timestamp_exists(self):
        cbom = generate_cbom(self.findings)

        self.assertIn("timestamp", cbom["metadata"])

    def test_algorithm_asset_type(self):
        cbom = generate_cbom(self.findings)

        self.assertEqual(
            cbom["components"][0]["cryptoProperties"]["assetType"],
            "algorithm"
        )

    def test_tls_protocol_asset_type(self):
        finding = self.findings[0].copy()
        finding["algorithm"] = "TLS 1.0"

        cbom = generate_cbom([finding])

        self.assertEqual(
            cbom["components"][0]["cryptoProperties"]["assetType"],
            "protocol"
        )

    def test_mixed_asset_types(self):
        tls_finding = self.findings[0].copy()
        tls_finding["algorithm"] = "TLS 1.3"

        cbom = generate_cbom(
            self.findings + [tls_finding]
        )

        asset_types = [
            component["cryptoProperties"]["assetType"]
            for component in cbom["components"]
        ]

        self.assertEqual(
            asset_types,
            ["algorithm", "protocol"]
        )

if __name__ == "__main__":
    unittest.main(verbosity=2)