"""Regression tests ensuring CBOM engine rejects incomplete scanner reports by default."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

CBOM_DIR = Path(__file__).resolve().parent
if str(CBOM_DIR) not in sys.path:
    sys.path.insert(0, str(CBOM_DIR))

import cbom_engine  # noqa: E402


class TestIncompleteScanRejection(unittest.TestCase):
    def _sample_finding(self):
        return {
            "source": "static",
            "file": "app.py",
            "host": None,
            "line": 1,
            "algorithm": "MD5",
            "library": "hashlib",
            "key_size": None,
            "severity": "high",
        }

    def test_rejects_incomplete_report_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "incomplete.json"
            path.write_text(json.dumps({
                "scan_status": "incomplete",
                "findings": [self._sample_finding()],
            }), encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                cbom_engine.load_findings(path)
            self.assertIn("Incomplete scanner report rejected", str(ctx.exception))

    def test_accepts_incomplete_report_when_explicitly_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "incomplete.json"
            path.write_text(json.dumps({
                "scan_status": "incomplete",
                "findings": [self._sample_finding()],
            }), encoding="utf-8")
            findings = cbom_engine.load_findings(path, allow_incomplete=True)
            self.assertEqual(len(findings), 1)

    def test_preserves_historical_report_without_scan_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "historical.json"
            path.write_text(json.dumps({
                "findings": [self._sample_finding()],
            }), encoding="utf-8")
            findings = cbom_engine.load_findings(path)
            self.assertEqual(len(findings), 1)

    def test_accepts_complete_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "complete.json"
            path.write_text(json.dumps({
                "scan_status": "complete",
                "findings": [self._sample_finding()],
            }), encoding="utf-8")
            findings = cbom_engine.load_findings(path)
            self.assertEqual(len(findings), 1)

    def test_single_read_combined_status_propagation(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            inc = Path(tmp) / "inc.json"
            inc.write_text(json.dumps({
                "scan_status": "incomplete",
                "findings": [self._sample_finding()],
            }), encoding="utf-8")
            comp = Path(tmp) / "comp.json"
            comp.write_text(json.dumps({
                "scan_status": "complete",
                "findings": [self._sample_finding()],
            }), encoding="utf-8")
            hist = Path(tmp) / "hist.json"
            hist.write_text(json.dumps({
                "findings": [self._sample_finding()],
            }), encoding="utf-8")

            real_open = open
            with mock.patch("builtins.open", wraps=real_open) as spy:
                findings, status = cbom_engine.load_multiple_findings_with_status(
                    [comp, inc], allow_incomplete=True
                )
            self.assertEqual(len(findings), 2)
            self.assertEqual(status, "incomplete")
            self.assertEqual(spy.call_count, 2)  # opened once per file, never reread

            _, status_hist = cbom_engine.load_multiple_findings_with_status([comp, hist])
            self.assertEqual(status_hist, "unverified")

            _, status_comp = cbom_engine.load_multiple_findings_with_status([comp])
            self.assertEqual(status_comp, "complete")


if __name__ == "__main__":
    unittest.main()
