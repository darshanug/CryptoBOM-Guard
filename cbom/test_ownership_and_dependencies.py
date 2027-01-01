"""Tests for explicit ownership mapping and CycloneDX 1.6 dependency relationships."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from dependencies import build_dependency_graph  # noqa: E402
from generator import generate_cbom  # noqa: E402
from ownership import apply_ownership, load_ownership_map  # noqa: E402


class OwnershipTests(unittest.TestCase):
    def test_preserves_explicit_scanner_ownership_and_marks_unknown(self):
        findings = [
            {
                "source": "static",
                "file": "svc_a/app.py",
                "algorithm": "MD5",
                "service": "svc-a",
                "repository": "org/svc-a",
            },
            {
                "source": "static",
                "file": "unmapped/app.py",
                "algorithm": "SHA-1",
            },
        ]
        result = apply_ownership(findings, None)
        self.assertEqual(result[0]["service"], "svc-a")
        self.assertEqual(result[0]["ownership_source"], "scanner")
        self.assertIsNone(result[1].get("service"))
        self.assertEqual(result[1]["ownership_source"], "unknown")

    def test_source_path_prefix_respects_segment_boundary(self):
        omap = {
            "source_prefixes": {
                "python_service": {"service": "python-svc", "owner": "team-py"}
            },
            "tls_endpoints": {},
        }
        findings = [
            {"source": "static", "file": "python_service/auth.py", "algorithm": "MD5"},
            {"source": "static", "file": "python_service_v2/auth.py", "algorithm": "MD5"},
        ]
        result = apply_ownership(findings, omap)
        self.assertEqual(result[0]["service"], "python-svc")
        self.assertEqual(result[0]["owner"], "team-py")
        self.assertEqual(result[0]["ownership_source"], "explicit_map")
        self.assertIsNone(result[1].get("service"))
        self.assertEqual(result[1]["ownership_source"], "unknown")

    def test_conflicting_ownership_mapping_is_rejected(self):
        omap = {
            "source_prefixes": {"svc": {"service": "mapped-svc"}},
            "tls_endpoints": {},
        }
        findings = [
            {"source": "static", "file": "svc/a.py", "algorithm": "MD5", "service": "real-svc"}
        ]
        with self.assertRaises(ValueError):
            apply_ownership(findings, omap)

    def test_ambiguous_tls_endpoint_without_port_rejected(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
            json.dump({"tls_endpoints": {"example.com": {"service": "web"}}}, tf)
            path = Path(tf.name)
        try:
            with self.assertRaises(ValueError):
                load_ownership_map(path)
        finally:
            path.unlink(missing_ok=True)


class DependencyGraphTests(unittest.TestCase):
    def test_builds_deterministic_duplicate_free_and_dangling_free_edges(self):
        findings = [
            {
                "source": "static",
                "file": "svc/a.py",
                "algorithm": "MD5",
                "library": "hashlib",
                "service": "auth-svc",
                "repository": "org/auth-svc",
            },
            {
                "source": "static",
                "file": "svc/b.py",
                "algorithm": "SHA-1",
                "library": "hashlib",
                "service": "auth-svc",
                "repository": "org/auth-svc",
            },
            {
                "source": "tls",
                "host": "127.0.0.1:8444",
                "port": 8444,
                "algorithm": "AES",
                "protocol": "TLS 1.0",
                "certificate_subject": "CN=localhost",
                "certificate_signature_algorithm": "SHA256-RSA",
                "certificate_public_key_algorithm": "RSA",
                "certificate_public_key_size": 2048,
                "service": "nginx",
            },
            {
                "source": "static",
                "file": "orphan/x.py",
                "algorithm": "DES",
            },
        ]
        cbom = generate_cbom(findings, include_dependencies=True)
        all_refs = [c["bom-ref"] for c in cbom["components"]]
        self.assertEqual(len(all_refs), len(set(all_refs)), "bom-ref values must be unique")

        ref_set = set(all_refs)
        app_refs = [r for r in all_refs if r.startswith("app:")]
        lib_refs = [r for r in all_refs if r.startswith("lib:")]
        self.assertEqual(len(app_refs), 2)
        self.assertTrue(any(r.startswith("app:org-auth-svc/auth-svc-") for r in app_refs))
        self.assertTrue(any(r.startswith("app:nginx-") for r in app_refs))
        self.assertEqual(len(lib_refs), 1)
        self.assertTrue(lib_refs[0].startswith("lib:hashlib-"))

        deps = cbom.get("dependencies", [])
        self.assertTrue(deps)
        seen_pairs = set()
        for dep in deps:
            self.assertIn(dep["ref"], ref_set)
            for target in dep["dependsOn"]:
                self.assertIn(target, ref_set)
                pair = (dep["ref"], target)
                self.assertNotIn(pair, seen_pairs)
                seen_pairs.add(pair)

        # Deterministic ordering
        crypto_only = [c for c in cbom["components"] if c["type"] == "cryptographic-asset"]
        _, d1 = build_dependency_graph(crypto_only)
        _, d2 = build_dependency_graph(crypto_only)
        self.assertEqual(d1, d2)

    def test_rejects_duplicate_crypto_bom_refs(self):
        comps = [
            {"type": "cryptographic-asset", "bom-ref": "dup-1", "name": "MD5"},
            {"type": "cryptographic-asset", "bom-ref": "dup-1", "name": "SHA-1"},
        ]
        with self.assertRaises(ValueError):
            build_dependency_graph(comps)

    def test_slug_collisions_produce_distinct_app_and_library_refs(self):
        findings = [
            {"source": "static", "file": "a.py", "algorithm": "MD5", "service": "a-b", "repository": "org", "library": "foo_bar"},
            {"source": "static", "file": "b.py", "algorithm": "MD5", "service": "b", "repository": "org-a", "library": "foo-bar"},
        ]
        cbom = generate_cbom(findings, include_dependencies=True)
        app_refs = [c["bom-ref"] for c in cbom["components"] if c["type"] == "application"]
        lib_refs = [c["bom-ref"] for c in cbom["components"] if c["type"] == "library"]
        self.assertEqual(len(set(app_refs)), 2)
        self.assertEqual(len(set(lib_refs)), 2)


if __name__ == "__main__":
    unittest.main()
