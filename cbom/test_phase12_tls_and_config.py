"""Phase 12 regression tests: TLS metadata preservation and config-findings adapter."""
import json
import sys
import unittest
from pathlib import Path

CBOM_DIR = Path(__file__).resolve().parent
REPO_ROOT = CBOM_DIR.parent
sys.path.insert(0, str(CBOM_DIR))
sys.path.insert(0, str(REPO_ROOT / "policy-gate"))

from config_adapter import violations_to_common_findings  # noqa: E402
from generator import generate_cbom  # noqa: E402
from validator import validate_finding  # noqa: E402
import policy_gate as pg  # noqa: E402


class TlsMetadataPreservationTests(unittest.TestCase):
    def test_preserves_all_ten_tls_metadata_fields_without_inflating_assets(self):
        after_path = REPO_ROOT / "evidence" / "member3-final" / "hybrid-e2e" / "after" / "tls-scored.json"
        data = json.loads(after_path.read_text(encoding="utf-8"))
        findings = data["findings"]
        self.assertEqual(len(findings), 1)

        cbom = generate_cbom(findings, include_dependencies=True)
        crypto = [c for c in cbom["components"] if c["type"] == "cryptographic-asset"]
        # Offered cipher suites & supported groups MUST NOT become cryptographic-asset components.
        self.assertLess(len(crypto), 10, f"Unexpected inflated crypto asset count: {len(crypto)}")

        main_asset = next(c for c in crypto if c["name"] == "AES")
        props = main_asset["properties"]
        prop_names = [p["name"] for p in props]
        self.assertEqual(len(prop_names), len(set(prop_names)), "Duplicate properties found")
        pmap = {p["name"]: p["value"] for p in props}

        expected_keys = [
            "cryptobom-guard:negotiated_group",
            "cryptobom-guard:negotiated_group_id",
            "cryptobom-guard:offered_cipher_suites",
            "cryptobom-guard:offered_cipher_suite_ids",
            "cryptobom-guard:supported_groups",
            "cryptobom-guard:supported_group_ids",
            "cryptobom-guard:certificate_metadata_source",
            "cryptobom-guard:certificate_validity_status",
            "cryptobom-guard:certificate_verification_status",
            "cryptobom-guard:certificate_verification_error",
        ]
        for key in expected_keys:
            self.assertIn(key, pmap, f"Missing {key}")

        self.assertEqual(pmap["cryptobom-guard:negotiated_group"], "X25519MLKEM768")
        self.assertEqual(pmap["cryptobom-guard:negotiated_group_id"], "4588")
        self.assertEqual(pmap["cryptobom-guard:certificate_metadata_source"], "active_inspection")
        self.assertEqual(pmap["cryptobom-guard:certificate_validity_status"], "valid")
        self.assertEqual(pmap["cryptobom-guard:certificate_verification_status"], "failed")
        self.assertEqual(len(json.loads(pmap["cryptobom-guard:offered_cipher_suites"])), 30)
        self.assertEqual(len(json.loads(pmap["cryptobom-guard:offered_cipher_suite_ids"])), 30)
        self.assertEqual(json.loads(pmap["cryptobom-guard:supported_groups"]), ["X25519MLKEM768"])
        self.assertEqual(json.loads(pmap["cryptobom-guard:supported_group_ids"]), [4588])

    def test_preserves_certificate_dns_names_and_rejects_malformed(self):
        finding = {
            "source": "tls",
            "host": "127.0.0.1:8460",
            "port": 8460,
            "algorithm": "AES",
            "certificate_dns_names": ["localhost", "example.com"],
        }
        cbom = generate_cbom([finding])
        pmap = {p["name"]: p["value"] for p in cbom["components"][0]["properties"]}
        self.assertEqual(
            json.loads(pmap["cryptobom-guard:certificate_dns_names"]),
            ["localhost", "example.com"],
        )

        malformed = {
            "source": "tls",
            "host": "127.0.0.1:8460",
            "port": 8460,
            "algorithm": "AES",
            "certificate_dns_names": "localhost",
        }
        cbom_bad = generate_cbom([malformed])
        pmap_bad = {p["name"]: p["value"] for p in cbom_bad["components"][0]["properties"]}
        self.assertNotIn("cryptobom-guard:certificate_dns_names", pmap_bad)

    def test_handles_missing_and_non_list_optional_tls_fields(self):
        legacy = {
            "source": "tls",
            "host": "127.0.0.1:8444",
            "port": 8444,
            "algorithm": "AES",
            "offered_cipher_suites": "malformed-not-a-list",
        }
        cbom = generate_cbom([legacy])
        main_asset = cbom["components"][0]
        pmap = {p["name"]: p["value"] for p in main_asset["properties"]}
        self.assertNotIn("cryptobom-guard:offered_cipher_suites", pmap)
        self.assertNotIn("cryptobom-guard:negotiated_group_id", pmap)
        self.assertNotIn("cryptobom-guard:certificate_verification_status", pmap)


class ConfigAdapterTests(unittest.TestCase):
    def test_exports_all_five_nginx_weaknesses_and_deduplicates(self):
        policy = pg.load_policy(str(REPO_ROOT / "policy-gate" / "policy.yaml"))
        empty_allow = pg.Policy(
            version=policy.version,
            rules=policy.rules,
            allowlist=(),
            exclude_paths=(),
            warnings=(),
        )
        tls_conf = (REPO_ROOT / "samples" / "mock-repo" / "configs" / "tls.conf").read_bytes()
        violations = [v.to_dict() for v in pg.scan_bytes(tls_conf, "configs/tls.conf", empty_allow, use_ast=False)]
        # Feed duplicate to verify deterministic deduplication
        report = violations_to_common_findings(violations + violations)
        self.assertEqual(report["total_findings"], 5)
        algos = {f["algorithm"] for f in report["findings"]}
        self.assertEqual(algos, {"TLS1.0", "TLS1.1", "DES", "RC4", "MD5"})
        for f in report["findings"]:
            ok, msg = validate_finding(f)
            self.assertTrue(ok, f"Config finding failed validator: {msg}")
            self.assertEqual(f["source"], "config")
            self.assertIsNone(f["key_size"])
            self.assertIsNone(f["library"])
            self.assertIsNone(f["service"])

        # Modern config emits 0 findings
        modern = pg.scan_bytes(
            b"ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;\n",
            "configs/modern.conf",
            empty_allow,
            use_ast=False,
        )
        self.assertEqual(violations_to_common_findings([v.to_dict() for v in modern])["total_findings"], 0)

    def test_rejects_malformed_violation_entries(self):
        with self.assertRaises(ValueError):
            violations_to_common_findings("not-a-list")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            violations_to_common_findings([{"file": "a.conf", "line": -1, "algorithm": "TLS1.0"}])


if __name__ == "__main__":
    unittest.main()
