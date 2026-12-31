"""Integration tests verifying Tree-sitter AST scanner integration in policy_gate.py."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

GATE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(GATE_DIR))
import policy_gate  # noqa: E402


class AstPolicyGateIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.policy = {
            "version": 1,
            "banned_algorithms": [
                {
                    "id": "MD5",
                    "patterns": ["hashlib.md5("],
                    "severity": "high",
                    "replacement": "SHA-256",
                    "message": "MD5 is cryptographically broken.",
                },
                {
                    "id": "SHA-1",
                    "patterns": ["hashlib.sha1("],
                    "severity": "high",
                    "replacement": "SHA-256",
                    "message": "SHA-1 is cryptographically broken.",
                },
            ],
            "allowlist": [],
            "exclude_paths": [],
        }

    def test_ast_detects_aliased_md5_and_sha1_missed_by_regex(self):
        code = (
            "import hashlib as h\n"
            "from hashlib import sha1 as s1\n"
            "h.md5(b'secret')\n"
            "s1(b'token')\n"
        ).encode("utf-8")
        # Regex alone misses both aliases.
        self.assertEqual(policy_gate.scan_bytes(code, "app.py", self.policy, use_ast=False), [])
        # AST-enabled scan catches both MD5 and SHA-1.
        violations = policy_gate.scan_bytes(code, "app.py", self.policy, use_ast=True)
        algos = [v.algorithm for v in violations]
        self.assertEqual(algos, ["MD5", "SHA-1"])

    def test_ast_clean_sha256_passes(self):
        code = b"import hashlib\nhashlib.sha256(b'ok')\n"
        self.assertEqual(policy_gate.scan_bytes(code, "clean.py", self.policy, use_ast=True), [])

    def test_ast_allowlist_with_justification_suppresses_violation(self):
        policy = {
            **self.policy,
            "allowlist": [
                {
                    "file": "legacy.py",
                    "algorithm": "MD5",
                    "justification": "Legacy checksum compatibility for archived fixture",
                }
            ],
        }
        code = b"import hashlib as h\nh.md5(b'old')\n"
        self.assertEqual(policy_gate.scan_bytes(code, "legacy.py", policy, use_ast=True), [])

    def test_line_scoped_reference_allowlist_does_not_suppress_ast_call(self):
        policy = {
            **self.policy,
            "allowlist": [
                {
                    "file": "app.py",
                    "algorithm": "MD5",
                    "lines": [2],
                    "justification": "Algorithm name reference only, not a call.",
                }
            ],
        }
        code = b"import hashlib\nhashlib.md5(b'weak')\n"
        # The text/regex channel alone is suppressed on the listed line...
        self.assertEqual(
            policy_gate.scan_bytes(code, "app.py", policy, use_ast=False), []
        )
        # ...but an AST-detected call is never suppressed by a line-scoped
        # reference exemption, even on that same line.
        violations = policy_gate.scan_bytes(code, "app.py", policy, use_ast=True)
        self.assertEqual(
            [(violation.line, violation.algorithm) for violation in violations],
            [(2, "MD5")],
        )

    def test_line_scoped_allowlist_does_not_hide_ast_3des_finding(self):
        policy = {
            "version": 1,
            "banned_algorithms": [
                {
                    "id": "DES",
                    "patterns": ["DES3"],
                    "severity": "high",
                    "replacement": "AES-256-GCM",
                    "message": "DES/3DES are deprecated.",
                }
            ],
            "allowlist": [
                {
                    "file": "legacy.py",
                    "algorithm": "DES",
                    "lines": [1, 2],
                    "justification": "Algorithm names in reviewed reference lines.",
                }
            ],
            "exclude_paths": [],
        }
        code = (
            b"from Crypto.Cipher import DES3\n"
            b"DES3.new(key, DES3.MODE_ECB)\n"
        )
        self.assertEqual(
            policy_gate.scan_bytes(code, "legacy.py", policy, use_ast=False), []
        )
        violations = policy_gate.scan_bytes(
            code, "legacy.py", policy, use_ast=True
        )
        self.assertEqual(
            [(violation.line, violation.algorithm) for violation in violations],
            [(2, "DES")],
        )

    def test_cli_staged_ast_findings_flag_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            policy_path = Path(tmp) / "policy.json"
            policy_path.write_text(json.dumps(self.policy), encoding="utf-8")

            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)

            (repo / "app.py").write_text("import hashlib as h\nh.md5(b'x')\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)

            res = subprocess.run(
                [sys.executable, str(GATE_DIR / "policy_gate.py"), "--policy", str(policy_path), "--repo", str(repo), "--staged"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("MD5", res.stdout)

            # Replace staged file with clean SHA-256 and confirm exit 0.
            (repo / "app.py").write_text("import hashlib\nhashlib.sha256(b'ok')\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)
            res_clean = subprocess.run(
                [sys.executable, str(GATE_DIR / "policy_gate.py"), "--policy", str(policy_path), "--repo", str(repo), "--staged"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_clean.returncode, 0, res_clean.stdout + res_clean.stderr)

    def test_stale_external_ast_report_cannot_bypass_staged_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            policy_path = Path(tmp) / "policy.json"
            policy_path.write_text(json.dumps(self.policy), encoding="utf-8")
            stale_ast = Path(tmp) / "stale-ast.json"
            stale_ast.write_text(json.dumps({"findings": []}), encoding="utf-8")

            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)

            # Stage weak MD5 alias, then overwrite worktree with clean code.
            (repo / "app.py").write_text("import hashlib as h\nh.md5(b'staged-weak')\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)
            (repo / "app.py").write_text("import hashlib\nhashlib.sha256(b'worktree-clean')\n", encoding="utf-8")

            res = subprocess.run(
                [
                    sys.executable, str(GATE_DIR / "policy_gate.py"),
                    "--policy", str(policy_path),
                    "--repo", str(repo),
                    "--staged",
                    "--ast-findings", str(stale_ast),
                ],
                capture_output=True,
                text=True,
            )
            # Must scan staged index content and fail despite empty --ast-findings and clean worktree.
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("MD5", res.stdout)

    def test_missing_ast_scanner_fails_closed(self):
        prev = policy_gate._AST_SCANNER_CACHE.get("module")
        had_prev = "module" in policy_gate._AST_SCANNER_CACHE
        policy_gate._AST_SCANNER_CACHE["module"] = None
        try:
            with self.assertRaises(policy_gate.GateError):
                policy_gate._load_ast_scanner(required=True)
        finally:
            if had_prev:
                policy_gate._AST_SCANNER_CACHE["module"] = prev
            else:
                policy_gate._AST_SCANNER_CACHE.pop("module", None)


if __name__ == "__main__":
    unittest.main()
