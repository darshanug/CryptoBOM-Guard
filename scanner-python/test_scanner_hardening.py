"""Independent security hardening regression tests for ts_scanner and risk_scoring."""
import io
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

SCANNER_DIR = Path(__file__).resolve().parent
POLICY_DIR = SCANNER_DIR.parent / "policy-gate"
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))
if str(POLICY_DIR) not in sys.path:
    sys.path.insert(0, str(POLICY_DIR))

import ts_scanner  # noqa: E402
import risk_scoring  # noqa: E402
import policy_gate  # noqa: E402


class TestScannerSecurityHardening(unittest.TestCase):
    def test_invalid_utf8_file_is_reported_and_marks_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad_utf8.py"
            bad.write_bytes(b"# \xff\xfe invalid\nimport hashlib\nhashlib.md5(b'x')\n")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                scanned, findings, stats = ts_scanner.scan_path_with_stats(tmp)
            self.assertEqual(scanned, 0)
            self.assertEqual(findings, [])
            self.assertEqual(stats["status"], "incomplete")
            self.assertEqual(len(stats["skipped_files"]), 1)
            self.assertIn("invalid-utf8", stats["skipped_files"][0]["reason"])
            self.assertIn("bad_utf8.py", stderr.getvalue())

    def test_unreadable_file_is_reported_and_marks_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "secret.py"
            target.write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
            stderr = io.StringIO()
            with mock.patch("os.open", side_effect=PermissionError("access denied")):
                with redirect_stderr(stderr):
                    scanned, findings, stats = ts_scanner.scan_path_with_stats(tmp)
            self.assertEqual(scanned, 0)
            self.assertEqual(findings, [])
            self.assertEqual(stats["status"], "incomplete")
            self.assertIn("unreadable", stats["skipped_files"][0]["reason"])
            self.assertIn("secret.py", stderr.getvalue())

    def test_oversized_file_skipped_before_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "big.py"
            big.write_text("x = 1\n" * 100, encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                scanned, _, stats = ts_scanner.scan_path_with_stats(tmp, max_file_bytes=64)
            self.assertEqual(scanned, 0)
            self.assertEqual(stats["status"], "incomplete")
            self.assertIn("oversized", stats["skipped_files"][0]["reason"])
            self.assertIn("big.py", stderr.getvalue())

    def test_aggregate_directory_byte_limit_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.py").write_text("a = '1234567890'\n", encoding="utf-8")
            (Path(tmp) / "b.py").write_text("b = '1234567890'\n", encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                scanned, _, stats = ts_scanner.scan_path_with_stats(tmp, max_file_bytes=1024, max_total_bytes=20)
            self.assertEqual(scanned, 1)
            self.assertEqual(stats["status"], "incomplete")
            self.assertEqual(len(stats["skipped_files"]), 1)

    def test_file_growing_during_read_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "grow.py"
            f.write_text("x = 1\n", encoding="utf-8")
            real_stat = os.lstat(f)
            fake_handle = io.BytesIO(b"a" * 50)
            fake_handle.fileno = lambda: 3
            with mock.patch("os.open", return_value=3), \
                 mock.patch("os.fdopen", return_value=mock.MagicMock(__enter__=lambda s: fake_handle, __exit__=lambda s, *a: False)), \
                 mock.patch("os.fstat", return_value=real_stat):
                text, reason, consumed = ts_scanner._read_bounded_utf8(f, max_file_bytes=16)
            self.assertIsNone(text)
            self.assertIn("grew-during-read", reason)
            self.assertGreater(consumed, 16)

    def test_symlink_outside_root_is_blocked(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            ext = Path(outside) / "ext.py"
            ext.write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
            link = Path(root) / "link.py"
            try:
                os.symlink(ext, link)
            except (OSError, NotImplementedError):
                # Windows without Developer Mode / admin privileges cannot create symlinks;
                # verify boundary containment directly via mocked is_symlink.
                real_f = Path(root) / "mock_link.py"
                real_f.write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
                with mock.patch.object(Path, "is_symlink", lambda self: self.name == "mock_link.py"):
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        scanned, findings, stats = ts_scanner.scan_path_with_stats(root)
                self.assertEqual(scanned, 0)
                self.assertEqual(findings, [])
                self.assertEqual(stats["status"], "incomplete")
                self.assertIn("symlink-not-followed", stats["skipped_files"][0]["reason"])
                return
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                scanned, findings, stats = ts_scanner.scan_path_with_stats(root)
            self.assertEqual(scanned, 0)
            self.assertEqual(findings, [])
            self.assertEqual(stats["status"], "incomplete")
            self.assertIn("symlink-not-followed", stats["skipped_files"][0]["reason"])

    def test_malformed_source_reports_parse_error_and_preserves_partial_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            java_file = Path(tmp) / "Broken.java"
            java_file.write_text('class Broken { void f( { Cipher.getInstance("DES"); }', encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                scanned, findings, stats = ts_scanner.scan_path_with_stats(tmp)
            self.assertEqual(scanned, 1)
            self.assertEqual(stats["status"], "incomplete")
            self.assertEqual(len(stats["parse_errors"]), 1)
            self.assertIn("syntax-error", stats["parse_errors"][0]["reason"])
            self.assertTrue(any(f["algorithm"] == "DES" for f in findings))

    def test_policy_gate_fails_closed_on_ast_syntax_error(self):
        policy = {
            "version": 1,
            "banned_algorithms": [
                {"id": "MD5", "patterns": ["hashlib.md5("], "severity": "high", "replacement": "SHA-256", "message": "MD5 broken"}
            ],
            "allowlist": [],
            "exclude_paths": [],
        }
        with self.assertRaises(policy_gate.GateError):
            policy_gate.scan_bytes(b"def broken(:\n    x = 1\n", "broken.py", policy, use_ast=True)

    def test_large_argument_list_completes_within_bounded_time(self):
        code = "rsa.generate_private_key(" + "a=1," * 2500 + "x=2)"
        t0 = time.perf_counter()
        findings, has_err = ts_scanner.scan_source_with_meta(code, "python", "large.py")
        elapsed = time.perf_counter() - t0
        self.assertFalse(has_err)
        self.assertEqual(findings, [])
        self.assertLess(elapsed, 2.0)

    def test_algorithm_aware_key_size_validation(self):
        for label, finding in [
            ("AES 10^9", {"algorithm": "AES", "key_size": 10**9, "severity": "low"}),
            ("AES 512", {"algorithm": "AES", "key_size": 512, "severity": "low"}),
            ("RSA 10^9", {"algorithm": "RSA", "key_size": 10**9, "severity": "high"}),
            ("ECC 4096", {"algorithm": "ECC", "key_size": 4096, "severity": "medium"}),
            ("RSA -1024", {"algorithm": "RSA", "key_size": -1024, "severity": "high"}),
            ("RSA bool", {"algorithm": "RSA", "key_size": True, "severity": "high"}),
            ("RSA NaN", {"algorithm": "RSA", "key_size": float("nan"), "severity": "high"}),
            ("RSA inf", {"algorithm": "RSA", "key_size": float("inf"), "severity": "high"}),
        ]:
            with self.subTest(case=label):
                scored = risk_scoring.score_finding(finding)
                self.assertEqual(scored["key_size_status"], "invalid")

        # Valid classical & PQC metadata remain valid (no false invalid status).
        for label, finding in [
            ("RSA 2048", {"algorithm": "RSA", "key_size": 2048, "severity": "medium"}),
            ("RSA 4096", {"algorithm": "RSA", "key_size": 4096, "severity": "medium"}),
            ("ECC 256", {"algorithm": "ECC", "key_size": 256, "severity": "medium"}),
            ("AES 128", {"algorithm": "AES", "key_size": 128, "severity": "low"}),
            ("AES 256", {"algorithm": "AES", "key_size": 256, "severity": "low"}),
            ("ML-KEM-768", {"algorithm": "ML-KEM-768", "severity": "low", "category": "pqc"}),
        ]:
            with self.subTest(valid_case=label):
                scored = risk_scoring.score_finding(finding)
                self.assertNotEqual(scored.get("key_size_status"), "invalid")

    def test_acceptance_scenarios_preserved(self):
        rsa_pay = risk_scoring.score_finding({
            "algorithm": "RSA", "key_size": 1024, "severity": "high",
            "service": "payment-service", "data_sensitivity": "high", "retention_years": 20,
        })
        hybrid = risk_scoring.score_finding({
            "algorithm": "X25519+ML-KEM-768", "severity": "low", "category": "pqc",
        })
        self.assertEqual(rsa_pay["risk_level"], "critical")
        self.assertEqual(hybrid["risk_score"], 34)
        self.assertEqual(hybrid["risk_level"], "low")

    def test_os_walk_permission_error_marks_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            def fake_walk(root, followlinks=False, onerror=None):
                if onerror is not None:
                    err = PermissionError(13, "access denied", str(Path(tmp) / "locked"))
                    onerror(err)
                return []
            stderr = io.StringIO()
            with mock.patch("os.walk", side_effect=fake_walk), redirect_stderr(stderr):
                scanned, findings, stats = ts_scanner.scan_path_with_stats(tmp)
            self.assertEqual(scanned, 0)
            self.assertEqual(findings, [])
            self.assertEqual(stats["status"], "incomplete")
            self.assertIn("walk-error", stats["skipped_files"][0]["reason"])
            self.assertIn("locked", stderr.getvalue())

    def test_windows_reparse_point_junction_is_blocked_mocked(self):
        # Mocked test: verifies _is_reparse_point() logic without requiring NTFS junction privilege.
        with tempfile.TemporaryDirectory() as tmp:
            junc = Path(tmp) / "junction_dir"
            junc.mkdir()
            fake_stat = mock.MagicMock(st_file_attributes=0x0400)  # FILE_ATTRIBUTE_REPARSE_POINT
            with mock.patch("os.lstat", return_value=fake_stat), mock.patch.object(Path, "is_symlink", return_value=False):
                self.assertTrue(ts_scanner._is_reparse_point(junc))

    def test_non_regular_file_is_rejected_mocked(self):
        import stat as stat_mod
        with tempfile.TemporaryDirectory() as tmp:
            fifo = Path(tmp) / "pipe.py"
            fifo.write_text("x = 1\n", encoding="utf-8")
            fake_stat = mock.MagicMock(st_mode=stat_mod.S_IFIFO | 0o600, st_size=0, st_file_attributes=0)
            with mock.patch("os.lstat", return_value=fake_stat):
                text, reason, consumed = ts_scanner._read_bounded_utf8(fifo, max_file_bytes=1024)
            self.assertIsNone(text)
            self.assertEqual(reason, "not-a-regular-file")
            self.assertEqual(consumed, 0)

    def test_policy_gate_rejects_incomplete_external_ast_report(self):
        import json, subprocess
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "-C", tmp, "init", "-q"], check=True)
            policy_path = Path(tmp) / "policy.json"
            policy_path.write_text(json.dumps({
                "version": 1,
                "banned_algorithms": [
                    {"id": "MD5", "patterns": ["hashlib.md5("], "severity": "high", "replacement": "SHA-256", "message": "MD5"}
                ],
                "allowlist": [],
                "exclude_paths": [],
            }), encoding="utf-8")
            inc_ast = Path(tmp) / "incomplete-ast.json"
            inc_ast.write_text(json.dumps({"scan_status": "incomplete", "findings": []}), encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                rc = policy_gate.main([
                    "--policy", str(policy_path),
                    "--repo", tmp,
                    "--staged",
                    "--ast-findings", str(inc_ast),
                    "--no-ast",
                ])
            self.assertEqual(rc, policy_gate.EXIT_ERROR)
            self.assertIn("incomplete", stderr.getvalue())

    def test_invalid_key_size_on_pqc_cannot_produce_safe_status(self):
        scored = risk_scoring.score_finding({
            "algorithm": "ML-KEM-768",
            "key_size": 10**9,
            "severity": "low",
            "category": "pqc",
        })
        self.assertEqual(scored["key_size_status"], "invalid")
        self.assertNotEqual(scored["quantum_status"], "safe")

    def test_cli_fail_on_incomplete_exits_two_and_rejects_zero_limits(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.py"
            bad.write_bytes(b"\xff\xfe\n")
            # Default behavior exits 2 on incomplete scan without any flag.
            res_default = subprocess.run(
                [sys.executable, str(SCANNER_DIR / "ts_scanner.py"), str(tmp)],
                capture_output=True, text=True,
            )
            self.assertEqual(res_default.returncode, 2, res_default.stderr)
            # Explicit --allow-incomplete preserves exit 0 with partial JSON.
            res_allow = subprocess.run(
                [sys.executable, str(SCANNER_DIR / "ts_scanner.py"), str(tmp), "--allow-incomplete"],
                capture_output=True, text=True,
            )
            self.assertEqual(res_allow.returncode, 0, res_allow.stderr)
            res_zero = subprocess.run(
                [sys.executable, str(SCANNER_DIR / "ts_scanner.py"), str(tmp), "--max-file-bytes", "0"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(res_zero.returncode, 0)

    def test_invalid_utf8_bytes_count_toward_total_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a_bad.py").write_bytes(b"\xff\xfe" * 20)  # 40 bytes
            (Path(tmp) / "b_ok.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                scanned, _, stats = ts_scanner.scan_path_with_stats(tmp, max_file_bytes=100, max_total_bytes=40)
            self.assertEqual(scanned, 0)
            self.assertEqual(stats["total_bytes_read"], 40)
            self.assertEqual(stats["status"], "incomplete")

    def test_traversal_limits_visited_entries_source_files_and_depth(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.py").write_text("x = 1\n", encoding="utf-8")
            (Path(tmp) / "b.py").write_text("x = 2\n", encoding="utf-8")
            deep = Path(tmp) / "d1" / "d2" / "d3"
            deep.mkdir(parents=True)
            (deep / "c.py").write_text("x = 3\n", encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                s1, _, st1 = ts_scanner.scan_path_with_stats(tmp, max_source_files=1)
                s2, _, st2 = ts_scanner.scan_path_with_stats(tmp, max_visited_entries=2)
                s3, _, st3 = ts_scanner.scan_path_with_stats(tmp, max_depth=1)
            self.assertEqual(s1, 1)
            self.assertEqual(st1["status"], "incomplete")
            self.assertEqual(st2["status"], "incomplete")
            self.assertEqual(st3["status"], "incomplete")

    def test_fractional_key_size_rejected_and_rsa1024_preserved(self):
        frac = risk_scoring.score_finding({"algorithm": "AES", "key_size": 128.5, "severity": "low"})
        weak = risk_scoring.score_finding({"algorithm": "RSA", "key_size": 1024, "severity": "high"})
        self.assertEqual(frac["key_size_status"], "invalid")
        self.assertNotEqual(weak.get("key_size_status"), "invalid")
        self.assertEqual(weak["quantum_status"], "vulnerable")

    def test_policy_gate_missing_scan_source_with_meta_fails_closed(self):
        fake_scanner = mock.MagicMock(spec=["EXT_LANG", "scan_source"])
        fake_scanner.EXT_LANG = {".py": "python"}
        policy = policy_gate._coerce_policy({
            "version": 1,
            "banned_algorithms": [
                {"id": "MD5", "patterns": ["hashlib.md5("], "severity": "high", "replacement": "SHA-256", "message": "MD5"}
            ],
            "allowlist": [],
            "exclude_paths": [],
        })
        with mock.patch.object(policy_gate, "_load_ast_scanner", return_value=fake_scanner):
            with self.assertRaises(policy_gate.GateError):
                policy_gate._scan_ast_text("x = 1\n", "app.py", policy)

    def test_unreadable_file_mocked_open_counts_zero_and_marks_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "locked.py"
            target.write_text("x = 1\n", encoding="utf-8")
            with mock.patch("os.open", side_effect=PermissionError("denied")):
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    scanned, _, stats = ts_scanner.scan_path_with_stats(tmp)
            self.assertEqual(scanned, 0)
            self.assertEqual(stats["status"], "incomplete")
            self.assertIn("unreadable", stats["skipped_files"][0]["reason"])


if __name__ == "__main__":
    unittest.main()
