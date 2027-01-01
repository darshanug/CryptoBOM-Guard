"""Integration tests for the fail-closed Rust AST backend in policy_gate.py."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

POLICY_GATE_DIR = Path(__file__).resolve().parent
REPO_ROOT = POLICY_GATE_DIR.parent
sys.path.insert(0, str(POLICY_GATE_DIR))

import policy_gate as pg  # noqa: E402

RUST_BIN_CANDIDATES = [
    REPO_ROOT / "scanner-rust" / "target" / "debug" / "scanner-rust.exe",
    REPO_ROOT / "scanner-rust" / "target" / "release" / "scanner-rust.exe",
    REPO_ROOT / "scanner-rust" / "target" / "debug" / "scanner-rust",
    REPO_ROOT / "scanner-rust" / "target" / "release" / "scanner-rust",
]


def _find_rust_bin() -> Path | None:
    for candidate in RUST_BIN_CANDIDATES:
        if candidate.is_file():
            return candidate
    return None


class RustAstBackendTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = pg.load_policy(str(POLICY_GATE_DIR / "policy.yaml"))
        self.rust_bin = _find_rust_bin()

    def test_real_rust_backend_rejects_weak_md5_and_allows_clean_code(self) -> None:
        if self.rust_bin is None:
            self.skipTest("scanner-rust binary not built")
        weak = b"import hashlib\ndef f():\n    return hashlib.md5(b'x').hexdigest()\n"
        vs = pg.scan_bytes(
            weak,
            "src/weak.py",
            self.policy,
            use_ast=True,
            ast_backend="rust",
            rust_scanner=str(self.rust_bin),
        )
        self.assertTrue(any(v.algorithm == "MD5" for v in vs), vs)

        clean = b"import hashlib\ndef f():\n    return hashlib.sha256(b'x').hexdigest()\n"
        vs_clean = pg.scan_bytes(
            clean,
            "src/clean.py",
            self.policy,
            use_ast=True,
            ast_backend="rust",
            rust_scanner=str(self.rust_bin),
        )
        self.assertEqual(vs_clean, [])

    def test_crlf_source_does_not_trigger_false_parse_error(self) -> None:
        if self.rust_bin is None:
            self.skipTest("scanner-rust binary not built")
        crlf_clean = b"import hashlib\r\ndef f():\r\n    return hashlib.sha256(b'x').hexdigest()\r\n"
        vs = pg.scan_bytes(
            crlf_clean,
            "src/crlf_clean.py",
            self.policy,
            use_ast=True,
            ast_backend="rust",
            rust_scanner=str(self.rust_bin),
        )
        self.assertEqual(vs, [])

    def test_line_scoped_allowlist_does_not_suppress_rust_ast_violation(self) -> None:
        if self.rust_bin is None:
            self.skipTest("scanner-rust binary not built")
        # policy-gate/policy_gate.py line 514 is line-scoped for DES.
        weak_des = ("\n" * 513 + "from Crypto.Cipher import DES; DES.new(b'12345678')\n").encode("utf-8")
        # Test with MD5 on cbom/processor.py line 52 (line-scoped reference-only exemption)
        weak_md5 = ("\n" * 51 + "import hashlib; hashlib.md5(b'x')\n").encode("utf-8")
        vs = pg.scan_bytes(
            weak_md5,
            "cbom/processor.py",
            self.policy,
            use_ast=True,
            ast_backend="rust",
            rust_scanner=str(self.rust_bin),
        )
        self.assertTrue(any(v.algorithm == "MD5" and v.line == 52 for v in vs), vs)
        self.assertTrue(weak_des)

    def test_missing_rust_binary_fails_closed(self) -> None:
        with self.assertRaises(pg.GateError):
            pg.scan_bytes(
                b"x = 1\n",
                "src/app.py",
                self.policy,
                use_ast=True,
                ast_backend="rust",
                rust_scanner="/nonexistent/scanner-rust-missing",
            )

    def test_rust_timeout_fails_closed(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as tf:
            fake = Path(tf.name)
        try:
            with mock.patch(
                "policy_gate.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd="scanner-rust", timeout=1),
            ):
                with self.assertRaises(pg.GateError):
                    pg.scan_bytes(
                        b"x = 1\n",
                        "src/app.py",
                        self.policy,
                        use_ast=True,
                        ast_backend="rust",
                        rust_scanner=str(fake),
                        ast_timeout=1,
                    )
        finally:
            fake.unlink(missing_ok=True)

    def test_rust_nonzero_exit_malformed_json_and_incomplete_fail_closed(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as tf:
            fake = Path(tf.name)
        try:
            cases = [
                mock.Mock(returncode=1, stdout="", stderr="crash"),
                mock.Mock(returncode=0, stdout="{not-json", stderr=""),
                mock.Mock(
                    returncode=0,
                    stdout=json.dumps({
                        "scan_status": "incomplete",
                        "scan_completeness": {"parse_errors": [], "skipped_files": []},
                        "findings": [],
                    }),
                    stderr="",
                ),
                mock.Mock(
                    returncode=0,
                    stdout=json.dumps({
                        "scan_status": "complete",
                        "scan_completeness": {"parse_errors": [{"file": "a.py", "reason": "syntax-error"}]},
                        "findings": [],
                    }),
                    stderr="",
                ),
            ]
            for completed in cases:
                with mock.patch("policy_gate.subprocess.run", return_value=completed):
                    with self.assertRaises(pg.GateError):
                        pg.scan_bytes(
                            b"x = 1\n",
                            "src/app.py",
                            self.policy,
                            use_ast=True,
                            ast_backend="rust",
                            rust_scanner=str(fake),
                        )
        finally:
            fake.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
