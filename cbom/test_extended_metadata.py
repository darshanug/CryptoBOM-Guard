import unittest
from generator import generate_cbom


class TestExtendedMetadata(unittest.TestCase):

    def properties(self, metadata):
        finding = {
            "source": "tls",
            "file": None,
            "host": "localhost:8443",
            "line": None,
            "algorithm": "AES",
            "library": None,
            "key_size": 128,
            "severity": "unknown"
        }

        finding.update(metadata)
        cbom = generate_cbom([finding])

        return {
            p["name"]: p["value"]
            for p in cbom["components"][0]["properties"]
        }

    def assert_metadata(self, metadata):
        properties = self.properties(metadata)

        for field, value in metadata.items():
            with self.subTest(field=field):
                self.assertEqual(
                    properties["cryptobom-guard:" + field],
                    str(value)
                )

    def test_tls_metadata(self):
        self.assert_metadata({
            "protocol": "TLS 1.2",
            "cipher_suite": "TLS_RSA_WITH_AES_128_CBC_SHA",
            "key_exchange": "RSA",
            "encryption_algorithm": "AES-128-CBC",
            "mac_algorithm": "SHA-1"
        })

    def test_certificate_metadata(self):
        self.assert_metadata({
            "certificate_subject": "CN=localhost",
            "certificate_issuer": "CN=localhost",
            "certificate_not_before": "2026-12-19T06:13:27Z",
            "certificate_not_after": "2026-12-20T06:13:27Z",
            "certificate_signature_algorithm": "SHA256-RSA",
            "certificate_public_key_algorithm": "RSA",
            "certificate_public_key_size": 2048
        })

    def test_binary_metadata(self):
        self.assert_metadata({
            "source": "binary",
            "binary_path": "sample.elf",
            "source_type": "container_layer",
            "layer_id": "layer_a",
            "offset": "0x40",
            "matched_signature": "AES_SBOX",
            "confidence": "high",
            "scanner": "binary-signature-engine"
        })

    def test_null_metadata_omitted(self):
        properties = self.properties({
            "certificate_subject": None,
            "offset": None,
            "layer_id": None
        })

        for field in ["certificate_subject", "offset", "layer_id"]:
            self.assertNotIn(
                "cryptobom-guard:" + field,
                properties
            )

    def test_missing_metadata_omitted(self):
        properties = self.properties({})

        self.assertNotIn(
            "cryptobom-guard:cipher_suite",
            properties
        )


if __name__ == "__main__":
    unittest.main()
