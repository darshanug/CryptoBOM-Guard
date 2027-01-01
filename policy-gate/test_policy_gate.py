#!/usr/bin/env python3
"""Regression tests for the CryptoBOM-Guard policy gate.

Run from the repository root:
    python -m unittest discover -s policy-gate -p "test_*.py" -v
"""
from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

GATE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(GATE_DIR))

import policy_gate  # noqa: E402  (sys.path setup must happen first)

GATE_SCRIPT = GATE_DIR / "policy_gate.py"

CLI_POLICY = """
version: 1
exclude_paths:
  - "reports/*"
  - "*.md"
banned_algorithms:
  - id: MD5
    patterns: ["MD5", "md5"]
    severity: high
    replacement: "SHA-256"
    message: "MD5 is deprecated."
  - id: DES
    regex:
      - '(?<![A-Za-z0-9])(?:3DES|DESede|TripleDES|DES)(?![A-Za-z0-9])'
    patterns: ["EVP_des_cbc"]
    severity: high
    replacement: "AES-256-GCM"
    message: "DES/3DES are deprecated."
allowlist: []
"""


def make_rule(
    algorithm,
    patterns=None,
    regex=None,
    severity="high",
    replacement="a secure alternative",
    message=None,
    **extra,
):
    entry = {
        "id": algorithm,
        "severity": severity,
        "replacement": replacement,
        "message": message or f"{algorithm} is deprecated.",
    }
    if patterns is not None:
        entry["patterns"] = patterns
    if regex is not None:
        entry["regex"] = regex
    entry.update(extra)
    return entry


def policy_document(rules=None, allowlist=None, exclude_paths=None):
    document = {
        "version": 1,
        "banned_algorithms": rules
        if rules is not None
        else [
            make_rule("MD5", patterns=["MD5", "md5"]),
            make_rule("SHA1", patterns=["SHA-1", "SHA1", "sha1"]),
            make_rule(
                "DES",
                regex=[r"(?<![A-Za-z0-9])(?:3DES|DESede|TripleDES|DES)(?![A-Za-z0-9])"],
                patterns=["EVP_des_cbc"],
            ),
            make_rule("RC4", patterns=["RC4", "ARC4"]),
        ],
    }
    if allowlist is not None:
        document["allowlist"] = allowlist
    if exclude_paths is not None:
        document["exclude_paths"] = exclude_paths
    return document


def build_policy(**kwargs):
    return policy_gate.parse_policy(policy_document(**kwargs), source="test-policy")


class PolicyParsingTests(unittest.TestCase):
    def parse(self, document):
        return policy_gate.parse_policy(document, source="test-policy")

    def test_valid_policy_is_typed(self):
        policy = build_policy()
        self.assertEqual(policy.version, 1)
        self.assertEqual(len(policy.rules), 4)
        self.assertEqual(policy.rules[0].algorithm, "MD5")

    def test_rule_defaults_are_applied(self):
        policy = self.parse(
            {"version": 1, "banned_algorithms": [{"id": "TEST", "patterns": ["TEST"]}]}
        )
        rule = policy.rules[0]
        self.assertEqual(rule.severity, "high")
        self.assertEqual(rule.replacement, "a secure alternative")
        self.assertEqual(rule.message, "Deprecated algorithm detected.")
        self.assertEqual(rule.paths, ())

    def test_empty_document_is_rejected(self):
        with self.assertRaises(policy_gate.PolicyError):
            self.parse({})

    def test_empty_policy_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.yaml"
            path.write_text("", encoding="utf-8")
            with self.assertRaises(policy_gate.PolicyError) as raised:
                policy_gate.load_policy(str(path))
            self.assertIn("empty", str(raised.exception))

    def test_malformed_yaml_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.yaml"
            path.write_text("banned_algorithms: [", encoding="utf-8")
            with self.assertRaises(policy_gate.PolicyError) as raised:
                policy_gate.load_policy(str(path))
            self.assertIn("invalid YAML", str(raised.exception))

    def test_json_policy_loads(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps(policy_document()), encoding="utf-8")
            policy = policy_gate.load_policy(str(path))
            self.assertEqual(len(policy.rules), 4)

    def test_missing_policy_file_is_rejected(self):
        with self.assertRaises(policy_gate.PolicyError) as raised:
            policy_gate.load_policy("does-not-exist.yaml")
        self.assertIn("cannot read policy file", str(raised.exception))

    def test_invalid_utf8_policy_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.yaml"
            path.write_bytes(b"\xff\xfe\x00banned_algorithms: []")
            with self.assertRaises(policy_gate.PolicyError) as raised:
                policy_gate.load_policy(str(path))
            self.assertIn("cannot read policy file", str(raised.exception))

    def test_patterns_must_be_a_list(self):
        with self.assertRaises(policy_gate.PolicyError) as raised:
            self.parse(
                {"version": 1, "banned_algorithms": [{"id": "TEST", "patterns": "TEST"}]}
            )
        self.assertIn("must be a list", str(raised.exception))

    def test_rule_without_matchers_is_rejected(self):
        with self.assertRaises(policy_gate.PolicyError) as raised:
            self.parse({"version": 1, "banned_algorithms": [{"id": "TEST"}]})
        self.assertIn("at least one", str(raised.exception))

    def test_rule_without_id_is_rejected(self):
        with self.assertRaises(policy_gate.PolicyError):
            self.parse({"version": 1, "banned_algorithms": [{"patterns": ["TEST"]}]})

    def test_duplicate_rule_ids_are_rejected_case_insensitively(self):
        with self.assertRaises(policy_gate.PolicyError) as raised:
            self.parse(
                {
                    "version": 1,
                    "banned_algorithms": [
                        make_rule("MD5", patterns=["MD5"]),
                        make_rule("md5", patterns=["md5"]),
                    ],
                }
            )
        self.assertIn("duplicate", str(raised.exception))

    def test_invalid_regex_is_rejected_with_rule_context(self):
        with self.assertRaises(policy_gate.PolicyError) as raised:
            self.parse(
                {
                    "version": 1,
                    "banned_algorithms": [make_rule("TEST", regex=["(unclosed"])],
                }
            )
        self.assertIn("TEST", str(raised.exception))
        self.assertIn("invalid regex", str(raised.exception))

    def test_invalid_severity_is_rejected(self):
        with self.assertRaises(policy_gate.PolicyError) as raised:
            self.parse(
                {
                    "version": 1,
                    "banned_algorithms": [
                        make_rule("TEST", patterns=["TEST"], severity="critical")
                    ],
                }
            )
        self.assertIn("severity", str(raised.exception))

    def test_allowlist_requires_every_field(self):
        for missing in ("file", "algorithm", "justification"):
            entry = {
                "file": "app.py",
                "algorithm": "MD5",
                "justification": "test fixture",
            }
            del entry[missing]
            with self.subTest(missing=missing):
                with self.assertRaises(policy_gate.PolicyError):
                    self.parse(
                        {
                            "version": 1,
                            "banned_algorithms": [make_rule("MD5", patterns=["MD5"])],
                            "allowlist": [entry],
                        }
                    )

    def test_allowlist_lines_are_optional_and_normalized(self):
        policy = self.parse(
            {
                "version": 1,
                "banned_algorithms": [make_rule("MD5", patterns=["MD5"])],
                "allowlist": [
                    {
                        "file": "app.py",
                        "algorithm": "MD5",
                        "lines": [3, 1, 3],
                        "justification": "algorithm name references only",
                    },
                    {
                        "file": "fixture.json",
                        "algorithm": "MD5",
                        "justification": "whole-file data fixture",
                    },
                ],
            }
        )
        self.assertEqual(policy.allowlist[0].lines, (1, 3))
        self.assertEqual(policy.allowlist[1].lines, ())

    def test_allowlist_lines_reject_invalid_values(self):
        for bad_lines in ([], None, "1", [0], [-1], [True], ["1"], [1.5]):
            with self.subTest(lines=bad_lines):
                with self.assertRaises(policy_gate.PolicyError):
                    self.parse(
                        {
                            "version": 1,
                            "banned_algorithms": [make_rule("MD5", patterns=["MD5"])],
                            "allowlist": [
                                {
                                    "file": "app.py",
                                    "algorithm": "MD5",
                                    "lines": bad_lines,
                                    "justification": "test",
                                }
                            ],
                        }
                    )

    def test_unknown_keys_produce_warnings(self):
        policy = self.parse(
            {
                "version": 1,
                "banned_algorithms": [
                    make_rule("TEST", patterns=["TEST"], severity_level="high")
                ],
                "allowlist": [
                    {
                        "file": "app.py",
                        "algorithm": "TEST",
                        "justification": "fixture",
                        "reason": "typo",
                    }
                ],
                "exclude_path": ["reports/*"],
            }
        )
        joined = " | ".join(policy.warnings)
        self.assertIn("unknown top-level", joined)
        self.assertIn("unknown key", joined)
        self.assertIn("allowlist[0]", joined)

    def test_empty_rule_list_warns(self):
        policy = self.parse({"version": 1, "banned_algorithms": []})
        self.assertTrue(any("no banned algorithms" in warning for warning in policy.warnings))

    def test_exclude_paths_and_rule_scope_are_parsed(self):
        policy = self.parse(
            {
                "version": 1,
                "banned_algorithms": [
                    make_rule(
                        "TEST",
                        patterns=["TEST"],
                        paths=["*.py"],
                        exclude_paths=["vendor/*"],
                    )
                ],
                "exclude_paths": ["reports/*"],
            }
        )
        self.assertEqual(policy.exclude_paths, ("reports/*",))
        self.assertEqual(policy.rules[0].paths, ("*.py",))
        self.assertEqual(policy.rules[0].exclude_paths, ("vendor/*",))

    def test_rule_extensions_are_optional_and_parsed(self):
        policy = self.parse(
            {
                "version": 1,
                "banned_algorithms": [
                    make_rule("TEST", patterns=["TEST"]),
                    make_rule(
                        "TLS1.0",
                        regex=["TLSv1"],
                        extensions=[".conf", ".yaml", ".toml"],
                    ),
                ],
            }
        )
        self.assertEqual(policy.rules[0].extensions, ())
        self.assertEqual(policy.rules[1].extensions, (".conf", ".yaml", ".toml"))
        self.assertFalse(
            any("unknown key" in warning for warning in policy.warnings)
        )

    def test_rule_extensions_reject_invalid_values(self):
        invalid_values = (
            None,
            123,
            ".conf",
            "conf",
            [""],
            ["   "],
            ["conf"],
            [".CONF"],
            [".conf", 5],
            [".conf", ".conf/evil"],
            [".conf", " .conf"],
        )
        for bad_extensions in invalid_values:
            with self.subTest(extensions=bad_extensions):
                with self.assertRaises(policy_gate.PolicyError):
                    self.parse(
                        {
                            "version": 1,
                            "banned_algorithms": [
                                make_rule(
                                    "TEST",
                                    patterns=["TEST"],
                                    extensions=bad_extensions,
                                )
                            ],
                        }
                    )

    def test_non_integer_version_is_rejected(self):
        with self.assertRaises(policy_gate.PolicyError):
            self.parse({"version": "1", "banned_algorithms": []})


class MatchingTests(unittest.TestCase):
    def setUp(self):
        self.policy = build_policy()

    def test_detects_literal_algorithm_with_line_number(self):
        text = "ok = True\nhash = hashlib.md5(data)\n"
        violations = policy_gate.scan_text(text, "app.py", self.policy)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].algorithm, "MD5")
        self.assertEqual(violations[0].line, 2)
        self.assertEqual(violations[0].severity, "high")

    def test_detects_sha1_variants(self):
        text = "a = SHA1(data)\nb = SHA-1(data)\nc = sha1(data)\n"
        violations = policy_gate.scan_text(text, "app.py", self.policy)
        self.assertEqual({violation.algorithm for violation in violations}, {"SHA1"})
        self.assertEqual([violation.line for violation in violations], [1, 2, 3])

    def test_des_word_boundaries_ignore_prose(self):
        text = (
            "// DESCRIBES the MODES of operation\n"
            'const char* node_descriptor = "nodes";\n'
            "des modes in a comment\n"
        )
        violations = policy_gate.scan_text(text, "app.c", self.policy)
        self.assertEqual(violations, [])

    def test_des_word_boundaries_detect_real_usage(self):
        text = (
            "cipher = DES.new(key)\n"
            "mode = DES/ECB/PKCS5Padding\n"
            "legacy = 3DES\n"
            "other = DESede\n"
            "third = TripleDES\n"
            "openssl = EVP_des_cbc()\n"
        )
        violations = policy_gate.scan_text(text, "app.c", self.policy)
        self.assertEqual(len(violations), 6)
        self.assertTrue(all(violation.algorithm == "DES" for violation in violations))

    def test_des_regex_and_literal_do_not_duplicate_on_one_line(self):
        violations = policy_gate.scan_text(
            "DES plus EVP_des_cbc()", "app.c", self.policy
        )
        self.assertEqual(len(violations), 1)

    def test_rc4_variants(self):
        violations = policy_gate.scan_text(
            "a = RC4\nb = ARC4\n", "app.py", self.policy
        )
        self.assertEqual(len(violations), 2)
        self.assertTrue(all(v.algorithm == "RC4" for v in violations))

    def test_literal_patterns_are_not_regular_expressions(self):
        policy = build_policy(rules=[make_rule("TEST", patterns=["TEST("])])
        violations = policy_gate.scan_text("TEST(data)", "app.py", policy)
        self.assertEqual(len(violations), 1)

    def test_regex_can_be_case_insensitive(self):
        policy = build_policy(rules=[make_rule("TEST", regex=["(?i)rc4"])])
        violations = policy_gate.scan_text("x = RC4", "app.py", policy)
        self.assertEqual(len(violations), 1)

    def test_hidden_directories_are_not_truncated(self):
        violations = policy_gate.scan_text("MD5", ".github/workflows/scan.yml", self.policy)
        self.assertEqual(violations[0].file, ".github/workflows/scan.yml")

    def test_windows_separators_are_normalized(self):
        violations = policy_gate.scan_text(
            "MD5", r"samples\mock-repo\python_service\legacy_auth.py", self.policy
        )
        self.assertEqual(
            violations[0].file, "samples/mock-repo/python_service/legacy_auth.py"
        )

    def test_allowlist_wildcard_matches_nested_paths(self):
        policy = build_policy(
            allowlist=[
                {
                    "file": "samples/mock-repo/*",
                    "algorithm": "MD5",
                    "justification": "intentional fixture",
                }
            ]
        )
        violations = policy_gate.scan_text(
            "hashlib.md5(data)",
            "samples/mock-repo/python_service/legacy_auth.py",
            policy,
        )
        self.assertEqual(violations, [])

    def test_allowlist_does_not_hide_other_algorithms(self):
        policy = build_policy(
            allowlist=[
                {
                    "file": "app.py",
                    "algorithm": "MD5",
                    "justification": "intentional fixture",
                }
            ]
        )
        violations = policy_gate.scan_text("MD5 then RC4", "app.py", policy)
        self.assertEqual([violation.algorithm for violation in violations], ["RC4"])

    def test_line_scoped_allowlist_only_suppresses_listed_lines(self):
        policy = build_policy(
            allowlist=[
                {
                    "file": "app.py",
                    "algorithm": "MD5",
                    "lines": [1],
                    "justification": "algorithm name reference only",
                }
            ]
        )
        text = "name = 'MD5'\ncall = hashlib.md5(data)\nother = 'MD5'\n"
        violations = policy_gate.scan_text(text, "app.py", policy)
        self.assertEqual(
            [(violation.line, violation.algorithm) for violation in violations],
            [(2, "MD5"), (3, "MD5")],
        )

    def test_line_scoped_allowlist_does_not_suppress_ast_findings(self):
        policy = build_policy(
            allowlist=[
                {
                    "file": "app.py",
                    "algorithm": "MD5",
                    "lines": [2],
                    "justification": "algorithm name reference only",
                }
            ]
        )
        self.assertIsNone(
            policy_gate.is_allowlisted(
                policy, "app.py", "MD5", line=2, from_ast=True
            )
        )
        self.assertEqual(
            policy_gate.is_allowlisted(policy, "app.py", "MD5", line=2),
            "algorithm name reference only",
        )
        self.assertIsNone(
            policy_gate.is_allowlisted(policy, "app.py", "MD5", line=3)
        )
        self.assertIsNone(policy_gate.is_allowlisted(policy, "app.py", "MD5"))

    def test_policy_production_source_entries_are_line_scoped_and_never_exempt_ast(self):
        policy = policy_gate.load_policy(str(GATE_DIR / "policy.yaml"))
        production_files = (
            "cbom/processor.py",
            "scanner-python/risk_scoring.py",
            "scanner-python/rules.py",
            "scanner-python/ts_scanner.py",
            "remediation-bot/main.go",
            "tls-fingerprinter/main.go",
        )
        entries = [
            entry
            for entry in policy.allowlist
            if policy_gate._normalize_path(entry.file) in production_files
        ]
        self.assertTrue(entries)
        self.assertTrue(all(entry.lines for entry in entries))
        for file_path in production_files:
            for algorithm in ("MD5", "SHA1", "DES", "RC4"):
                with self.subTest(file=file_path, algorithm=algorithm):
                    self.assertIsNone(
                        policy_gate.is_allowlisted(
                            policy, file_path, algorithm, from_ast=True
                        )
                    )

    def test_cbom_fixture_allowlist_is_limited_to_data_json_files(self):
        policy = policy_gate.load_policy(str(GATE_DIR / "policy.yaml"))
        entries = [
            entry
            for entry in policy.allowlist
            if policy_gate._normalize_path(entry.file).startswith("cbom/fixtures/")
        ]
        self.assertTrue(entries)
        self.assertTrue(all(entry.file.endswith(".json") for entry in entries))
        self.assertTrue(all(not any(ch in entry.file for ch in "*?[") for entry in entries))

    def test_schema_allowlist_covers_schema_data_not_python_source(self):
        policy = policy_gate.load_policy(str(GATE_DIR / "policy.yaml"))

        schema_path = "schema-validation/schemas/example.schema.json"
        self.assertEqual(
            policy_gate.scan_text('{"enum": ["MD5"]}', schema_path, policy), []
        )

        source_path = "services/auth/password_hash.py"
        source_text = "import hashlib\n\nhashlib.md5(password.encode())\n"
        violations = policy_gate.scan_text(source_text, source_path, policy)
        self.assertEqual(
            [
                (violation.file, violation.line, violation.algorithm)
                for violation in violations
            ],
            [(source_path, 3, "MD5")],
        )

    def test_global_exclude_paths(self):
        policy = build_policy(exclude_paths=["reports/*"])
        self.assertEqual(policy_gate.scan_text("MD5", "reports/week2.txt", policy), [])
        self.assertEqual(len(policy_gate.scan_text("MD5", "src/app.py", policy)), 1)

    def test_builtin_detector_files_are_skipped(self):
        for path in (
            "policy-gate/policy.yaml",
            "binary-scanner/signatures.json",
            "binary-scanner/src/main.rs",
        ):
            with self.subTest(path=path):
                self.assertEqual(policy_gate.scan_text("MD5", path, self.policy), [])

    def test_rule_paths_scope(self):
        policy = build_policy(
            rules=[make_rule("MD5", patterns=["MD5"], paths=["*.py"])]
        )
        self.assertEqual(len(policy_gate.scan_text("MD5", "app.py", policy)), 1)
        self.assertEqual(policy_gate.scan_text("MD5", "app.java", policy), [])

    def test_rule_exclude_paths_scope(self):
        policy = build_policy(
            rules=[
                make_rule("MD5", patterns=["MD5"], exclude_paths=["vendor/*"])
            ]
        )
        self.assertEqual(policy_gate.scan_text("MD5", "vendor/lib.py", policy), [])
        self.assertEqual(len(policy_gate.scan_text("MD5", "app.py", policy)), 1)

    def test_rule_extensions_apply_only_to_matching_suffixes(self):
        policy = build_policy(
            rules=[
                make_rule(
                    "TLS1.0",
                    regex=[r"TLSv1(?!\.\d)"],
                    extensions=[".conf", ".yaml", ".toml"],
                )
            ]
        )
        for path in (
            "services/demo/tls.conf",
            "services/demo/config.yaml",
            "services/demo/settings.toml",
            "services/demo/APP.CONF",
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    len(policy_gate.scan_text("ssl_protocols TLSv1;", path, policy)),
                    1,
                )
        for path in (
            "services/demo/app.py",
            "services/demo/notes.md",
            "services/demo/data.json",
            "services/demo/tls.conf.bak",
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    policy_gate.scan_text("ssl_protocols TLSv1;", path, policy), []
                )

    def test_rule_without_extensions_still_applies_to_every_suffix(self):
        policy = build_policy(rules=[make_rule("MD5", patterns=["MD5"])])
        for path in ("app.py", "config.conf", "notes.txt", "data.json"):
            with self.subTest(path=path):
                self.assertEqual(len(policy_gate.scan_text("MD5", path, policy)), 1)

    def test_results_are_sorted_by_line(self):
        violations = policy_gate.scan_text(
            "RC4\nMD5\nRC4\n", "app.py", self.policy
        )
        self.assertEqual([violation.line for violation in violations], [1, 2, 3])

    def test_scan_accepts_a_plain_dictionary_for_compatibility(self):
        violations = policy_gate.scan_text(
            "MD5", "app.py", {"version": 1, "banned_algorithms": [make_rule("MD5", patterns=["MD5"])]}
        )
        self.assertEqual(len(violations), 1)


class TlsRuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = policy_gate.load_policy(str(GATE_DIR / "policy.yaml"))
        cls.repo_root = GATE_DIR.parent
        cls.fixture = cls.repo_root / "samples/mock-repo/configs/tls.conf"

    def test_tls_rules_are_configured_with_expected_scope_and_metadata(self):
        rules = {rule.algorithm: rule for rule in self.policy.rules}
        expected_extensions = (
            ".conf",
            ".cfg",
            ".cnf",
            ".ini",
            ".properties",
            ".yaml",
            ".yml",
            ".toml",
        )
        for rule_id in ("TLS1.0", "TLS1.1"):
            with self.subTest(rule=rule_id):
                self.assertIn(rule_id, rules)
                rule = rules[rule_id]
                self.assertEqual(rule.severity, "high")
                self.assertEqual(rule.replacement, "TLS 1.2 or TLS 1.3")
                self.assertEqual(rule.extensions, expected_extensions)

    def test_tls10_matches_legacy_protocol_variants(self):
        text = "TLSv1\nTLSv1.0\nTLS 1.0\nSSLv2\nSSLv3\n"
        violations = policy_gate.scan_text(
            text, "services/demo/legacy.conf", self.policy
        )
        self.assertEqual(
            [(violation.line, violation.algorithm) for violation in violations],
            [(1, "TLS1.0"), (2, "TLS1.0"), (3, "TLS1.0"), (4, "TLS1.0"), (5, "TLS1.0")],
        )

    def test_tls11_matches_tls11_variants_only(self):
        text = "TLSv1.1\nTLS 1.1\nTLSv1\nTLSv1.0\n"
        violations = policy_gate.scan_text(
            text, "services/demo/legacy.conf", self.policy
        )
        self.assertEqual(
            [(violation.line, violation.algorithm) for violation in violations],
            [(1, "TLS1.1"), (2, "TLS1.1"), (3, "TLS1.0"), (4, "TLS1.0")],
        )

    def test_tls_rules_ignore_modern_protocol_strings(self):
        text = "TLSv1.2\nTLSv1.3\nTLSv1.20\nTLS 1.2\nTLS 1.3\n"
        self.assertEqual(
            policy_gate.scan_text(text, "services/demo/modern.conf", self.policy), []
        )

    def test_tls_rules_skip_non_config_files(self):
        self.assertEqual(
            policy_gate.scan_text("TLS 1.0 TLSv1.1", "docs/notes.json", self.policy),
            [],
        )
        self.assertEqual(
            policy_gate.scan_text("TLS 1.0 TLSv1.1", "docs/notes.md", self.policy),
            [],
        )
        custom = build_policy(
            rules=[
                make_rule(
                    "TLS1.0",
                    regex=[r"TLS\s+1\.0"],
                    extensions=[".conf"],
                )
            ]
        )
        self.assertEqual(
            policy_gate.scan_text("TLS 1.0", "services/demo/notes.md", custom), []
        )
        self.assertEqual(
            policy_gate.scan_text("TLS 1.0", "services/demo/notes.json", custom), []
        )
        self.assertEqual(
            len(policy_gate.scan_text("TLS 1.0", "services/demo/tls.conf", custom)),
            1,
        )

    def test_weak_tls_fixture_temp_copy_produces_five_detections(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "services/demo/tls.conf"
            destination.parent.mkdir(parents=True)
            destination.write_bytes(self.fixture.read_bytes())
            violations = policy_gate.scan_file(
                directory, "services/demo/tls.conf", self.policy
            )
        self.assertEqual(len(violations), 5)
        self.assertEqual(
            {(violation.line, violation.algorithm) for violation in violations},
            {
                (2, "TLS1.0"),
                (2, "TLS1.1"),
                (3, "DES"),
                (3, "MD5"),
                (3, "RC4"),
            },
        )

    def test_repo_tls_fixture_is_line_allowlisted_but_copy_is_flagged(self):
        fixture_path = "samples/mock-repo/configs/tls.conf"
        tls_entries = [
            entry
            for entry in self.policy.allowlist
            if entry.file == fixture_path
            and entry.algorithm in {"TLS1.0", "TLS1.1"}
        ]
        self.assertEqual(
            {(entry.algorithm, entry.lines) for entry in tls_entries},
            {("TLS1.0", (2,)), ("TLS1.1", (2,))},
        )
        self.assertEqual(
            policy_gate.scan_file(str(self.repo_root), fixture_path, self.policy), []
        )
        copied_text = self.fixture.read_text(encoding="utf-8")
        copy_violations = policy_gate.scan_text(
            copied_text, "services/demo/tls.conf", self.policy
        )
        self.assertEqual(len(copy_violations), 5)

    def test_compliant_tls_config_passes(self):
        config = (
            "ssl_protocols TLSv1.2 TLSv1.3;\n"
            'ssl_ciphers "ECDHE-ECDSA-AES256-GCM-SHA384:'
            'ECDHE-RSA-AES256-GCM-SHA384";\n'
        )
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "services/demo/tls.conf"
            destination.parent.mkdir(parents=True)
            destination.write_text(config, encoding="utf-8", newline="\n")
            violations = policy_gate.scan_file(
                directory, "services/demo/tls.conf", self.policy
            )
        self.assertEqual(violations, [])


class FileInputTests(unittest.TestCase):
    def setUp(self):
        self.policy = build_policy()

    def test_binary_content_is_skipped(self):
        self.assertEqual(
            policy_gate.scan_bytes(b"\x00MD5\x00", "image.bin", self.policy), []
        )

    def test_oversized_content_is_skipped_with_warning(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            violations = policy_gate.scan_bytes(
                b"MD5 padding", "big.py", self.policy, max_file_bytes=4
            )
        self.assertEqual(violations, [])
        self.assertIn("exceeds limit", stderr.getvalue())

    def test_bom_is_stripped_from_evidence(self):
        violations = policy_gate.scan_bytes(
            b"\xef\xbb\xbfhash = MD5(data)", "app.py", self.policy
        )
        self.assertEqual(len(violations), 1)
        self.assertFalse(violations[0].evidence.startswith("\ufeff"))

    def test_invalid_utf8_does_not_crash(self):
        violations = policy_gate.scan_bytes(
            b"hash = MD5(data) \xff\xfe", "app.py", self.policy
        )
        self.assertEqual(len(violations), 1)

    def test_missing_file_returns_no_violations(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(
                policy_gate.scan_file(directory, "missing.py", self.policy), []
            )

    def test_scan_file_reads_utf8_content(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "app.py"
            path.write_text("hash = hashlib.md5(data)\n", encoding="utf-8")
            violations = policy_gate.scan_file(directory, "app.py", self.policy)
            self.assertEqual(len(violations), 1)


class GateCliTests(unittest.TestCase):
    def setUp(self):
        self._work = tempfile.TemporaryDirectory()
        self.work = Path(self._work.name)
        self.repo = self.work / "repo"
        self.repo.mkdir()
        self.policy_path = self.work / "policy.yaml"
        self.policy_path.write_text(CLI_POLICY, encoding="utf-8")
        self.git("init", "-q")
        self.git("config", "user.name", "Policy Gate Tests")
        self.git("config", "user.email", "tests@example.invalid")
        self.git("config", "core.autocrlf", "false")

    def tearDown(self):
        self._work.cleanup()

    def git(self, *arguments):
        return subprocess.run(
            ["git", "-C", str(self.repo), *arguments],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )

    def write(self, relative_path, content):
        path = self.repo / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        return path

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def init_base(self):
        self.write("README.md", "base\n")
        self.commit("base")

    def run_gate(self, *arguments):
        return subprocess.run(
            [
                sys.executable,
                str(GATE_SCRIPT),
                "--policy",
                str(self.policy_path),
                "--repo",
                str(self.repo),
                *arguments,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )

    def test_clean_diff_exits_zero(self):
        self.init_base()
        self.write("clean.py", "x = 1\n")
        self.commit("clean")
        result = self.run_gate("--base", "HEAD~1", "--head", "HEAD")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS", result.stdout)

    def test_violating_diff_exits_one_and_prints_location(self):
        self.init_base()
        self.write("weak.py", "hash = hashlib.md5(data)\n")
        self.commit("weak")
        result = self.run_gate("--base", "HEAD~1", "--head", "HEAD")
        self.assertEqual(result.returncode, 1)
        self.assertIn("weak.py:1", result.stdout)
        self.assertIn("[high] MD5", result.stdout)

    def test_json_output_is_pure_json(self):
        self.init_base()
        self.write("weak.py", "hash = hashlib.md5(data)\n")
        self.commit("weak")
        result = self.run_gate("--base", "HEAD~1", "--head", "HEAD", "--format", "json")
        self.assertEqual(result.returncode, 1)
        parsed = json.loads(result.stdout)
        self.assertIsInstance(parsed, list)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(
            set(parsed[0]),
            {
                "file",
                "line",
                "algorithm",
                "severity",
                "replacement",
                "message",
                "evidence",
            },
        )
        self.assertEqual(parsed[0]["file"], "weak.py")
        self.assertEqual(parsed[0]["line"], 1)
        self.assertEqual(parsed[0]["algorithm"], "MD5")
        self.assertEqual(parsed[0]["severity"], "high")
        self.assertEqual(parsed[0]["replacement"], "SHA-256")
        self.assertEqual(parsed[0]["message"], "MD5 is deprecated.")
        self.assertEqual(parsed[0]["evidence"], "hash = hashlib.md5(data)")
        self.assertIn("FAILED", result.stderr)

    def test_json_output_for_clean_diff_is_empty_list(self):
        self.init_base()
        self.write("clean.py", "x = 1\n")
        self.commit("clean")
        result = self.run_gate("--base", "HEAD~1", "--head", "HEAD", "--format", "json")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), [])
        self.assertIn("PASS", result.stderr)

    def test_missing_policy_exits_two(self):
        self.init_base()
        result = subprocess.run(
            [
                sys.executable,
                str(GATE_SCRIPT),
                "--policy",
                str(self.work / "missing.yaml"),
                "--repo",
                str(self.repo),
                "--base",
                "HEAD",
                "--head",
                "HEAD",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("ERROR", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_malformed_policy_exits_two_without_traceback(self):
        self.init_base()
        self.policy_path.write_text("banned_algorithms: [", encoding="utf-8")
        result = self.run_gate("--base", "HEAD", "--head", "HEAD")
        self.assertEqual(result.returncode, 2)
        self.assertIn("invalid YAML", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_duplicate_rule_policy_exits_two(self):
        self.init_base()
        self.policy_path.write_text(
            """
version: 1
banned_algorithms:
  - id: MD5
    patterns: ["MD5"]
  - id: md5
    patterns: ["md5"]
""",
            encoding="utf-8",
        )
        result = self.run_gate("--base", "HEAD", "--head", "HEAD")
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate", result.stderr)

    def test_unknown_base_ref_exits_two(self):
        self.init_base()
        result = self.run_gate("--base", "does-not-exist", "--head", "HEAD")
        self.assertEqual(result.returncode, 2)
        self.assertIn("git ref not found", result.stderr)

    def test_staged_and_untracked_flags_are_rejected(self):
        self.init_base()
        result = self.run_gate("--staged", "--include-untracked")
        self.assertEqual(result.returncode, 2)
        self.assertIn("cannot be combined", result.stderr)

    def test_staged_mode_detects_file_that_is_not_committed(self):
        self.init_base()
        self.write("weak.py", "hash = hashlib.md5(data)\n")
        self.git("add", "weak.py")
        result = self.run_gate("--staged")
        self.assertEqual(result.returncode, 1)
        self.assertIn("weak.py:1", result.stdout)
        tree = self.git("ls-tree", "-r", "--name-only", "HEAD").stdout
        self.assertNotIn("weak.py", tree)

    def test_staged_mode_reads_index_not_worktree(self):
        self.init_base()
        self.write("clean.py", "x = 1\n")
        self.git("add", "clean.py")
        self.write("clean.py", "hash = hashlib.md5(data)\n")
        result = self.run_gate("--staged")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_staged_mode_ignores_unstaged_new_file(self):
        self.init_base()
        self.write("untracked.py", "hash = hashlib.md5(data)\n")
        result = self.run_gate("--staged")
        self.assertEqual(result.returncode, 0)

    def test_untracked_files_are_excluded_by_default(self):
        self.init_base()
        self.write("untracked.py", "hash = hashlib.md5(data)\n")
        result = self.run_gate("--base", "HEAD", "--head", "HEAD")
        self.assertEqual(result.returncode, 0)

    def test_include_untracked_detects_local_files(self):
        self.init_base()
        self.write("untracked.py", "hash = hashlib.md5(data)\n")
        result = self.run_gate(
            "--base", "HEAD", "--head", "HEAD", "--include-untracked"
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("untracked.py:1", result.stdout)

    def test_deleted_file_is_not_scanned(self):
        self.init_base()
        self.write("weak.py", "hash = hashlib.md5(data)\n")
        self.commit("add weak file")
        (self.repo / "weak.py").unlink()
        self.commit("delete weak file")
        result = self.run_gate("--base", "HEAD~1", "--head", "HEAD")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_oversized_file_is_skipped(self):
        # Security hardening: oversized supported AST source files (e.g. .py)
        # must fail closed (exit 2) when AST enforcement is enabled rather than
        # silently passing. Unrelated non-AST files remain skipped with warning.
        self.init_base()
        self.write("big.py", "hash = hashlib.md5(data)\n" + "x" * 100 + "\n")
        self.commit("big supported source file")
        result = self.run_gate(
            "--base", "HEAD~1", "--head", "HEAD", "--max-file-bytes", "10"
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("exceeds limit", result.stderr)

    def test_oversized_unrelated_file_is_still_skipped(self):
        self.init_base()
        self.write("notes.txt", "hash = hashlib.md5(data)\n" + "x" * 100 + "\n")
        self.commit("big unrelated file")
        result = self.run_gate(
            "--base", "HEAD~1", "--head", "HEAD", "--max-file-bytes", "10"
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("exceeds limit", result.stderr)

    def test_exclude_paths_are_honoured_by_the_cli(self):
        self.init_base()
        self.write("reports/notes.txt", "hashlib.md5(data)\n")
        self.commit("report")
        result = self.run_gate("--base", "HEAD~1", "--head", "HEAD")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_changed_file_mode_does_not_scan_unchanged_files(self):
        self.write("legacy.py", "hash = hashlib.md5(data)\n")
        self.commit("base with a pre-existing violation")
        self.write("clean.py", "x = 1\n")
        self.commit("clean change")
        result = self.run_gate("--base", "HEAD~1", "--head", "HEAD")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("legacy.py", result.stdout)

    def test_no_changed_files_reports_pass(self):
        self.init_base()
        result = self.run_gate("--base", "HEAD", "--head", "HEAD")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("No changed files detected", result.stdout)
        self.assertNotIn("Scanning", result.stdout)

    def test_json_stdout_stays_pure_when_policy_has_warnings(self):
        self.init_base()
        self.policy_path.write_text(
            CLI_POLICY + "\nunknown_setting: true\n", encoding="utf-8"
        )
        self.write("weak.py", "hash = hashlib.md5(data)\n")
        self.commit("weak")
        result = self.run_gate(
            "--base", "HEAD~1", "--head", "HEAD", "--format", "json"
        )
        self.assertEqual(result.returncode, 1)
        parsed = json.loads(result.stdout)
        self.assertEqual(len(parsed), 1)
        self.assertIn("unknown top-level", result.stderr)
        self.assertNotIn("WARNING", result.stdout)

    def test_non_positive_max_file_bytes_exits_two(self):
        self.init_base()
        for value in ("0", "-1"):
            with self.subTest(value=value):
                result = self.run_gate(
                    "--base", "HEAD", "--head", "HEAD", "--max-file-bytes", value
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("--max-file-bytes", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_non_git_directory_exits_two_without_traceback(self):
        self.init_base()
        not_a_repo = self.work / "not-a-repo"
        not_a_repo.mkdir()
        result = subprocess.run(
            [
                sys.executable,
                str(GATE_SCRIPT),
                "--policy",
                str(self.policy_path),
                "--repo",
                str(not_a_repo),
                "--base",
                "HEAD",
                "--head",
                "HEAD",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("ERROR", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_include_untracked_scans_changed_and_untracked_files(self):
        self.init_base()
        self.write("clean.py", "x = 1\n")
        self.commit("clean change")
        self.write("scratch.py", "hash = hashlib.md5(data)\n")
        result = self.run_gate(
            "--base", "HEAD~1", "--head", "HEAD", "--include-untracked"
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("Scanning 2 changed file(s)", result.stdout)
        self.assertIn("scratch.py:1", result.stdout)

    def test_cli_handles_unicode_evidence(self):
        self.init_base()
        self.write(
            "unicode.py", "hash = hashlib.md5(data)  # café \U0001F512\n"
        )
        self.commit("unicode evidence")
        result = self.run_gate("--base", "HEAD~1", "--head", "HEAD")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("café", result.stdout)
        self.assertIn("\U0001F512", result.stdout)


if __name__ == "__main__":
    unittest.main()
