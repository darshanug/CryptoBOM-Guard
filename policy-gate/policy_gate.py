#!/usr/bin/env python3
"""CryptoBOM-Guard Policy Gate.

Scans changed, staged or untracked files for banned/deprecated cryptographic
algorithms and exits with a CI-friendly status code.

Usage:
  python policy_gate.py --policy policy.yaml --repo . --base origin/main --head HEAD
  python policy_gate.py --policy policy.yaml --repo . --staged   # pre-commit

Exit codes:
  0 - no violations
  1 - policy violations found
  2 - configuration or git execution error (never used for violations)

Security note: rules may contain regular expressions. Only load policy files
that you trust, because Python's ``re`` module has no built-in match timeout.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, Union

try:
    import yaml
except Exception:  # pragma: no cover - PyYAML is optional, JSON always works
    yaml = None

EXIT_OK = 0
EXIT_VIOLATION = 1
EXIT_ERROR = 2

DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024
BINARY_SNIFF_BYTES = 8192
VALID_SEVERITIES = ("high", "warning", "info")
TOP_LEVEL_KEYS = ("version", "banned_algorithms", "allowlist", "exclude_paths")
RULE_KEYS = (
    "id",
    "patterns",
    "regex",
    "severity",
    "replacement",
    "message",
    "paths",
    "exclude_paths",
    "extensions",
)
ALLOWLIST_REQUIRED_KEYS = ("file", "algorithm", "justification")
ALLOWLIST_KEYS = (*ALLOWLIST_REQUIRED_KEYS, "lines")

# Detector definitions intentionally contain deprecated algorithm names. They are
# skipped even when a custom policy does not list them explicitly.
BUILTIN_EXCLUDE_PATHS = (
    "policy-gate/policy.yaml",
    "binary-scanner/signatures.json",
    "binary-scanner/src/main.rs",
)


class GateError(Exception):
    """Configuration or execution error. Maps to exit code 2."""


class PolicyError(GateError):
    """Invalid or unreadable policy file."""


@dataclass(frozen=True)
class Violation:
    file: str
    line: int
    algorithm: str
    severity: str
    replacement: str
    message: str
    evidence: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class Rule:
    algorithm: str
    severity: str
    replacement: str
    message: str
    patterns: Tuple[str, ...]
    regexes: Tuple[Tuple[str, "re.Pattern[str]"], ...]
    paths: Tuple[str, ...]
    exclude_paths: Tuple[str, ...]
    extensions: Tuple[str, ...] = ()


@dataclass(frozen=True)
class AllowlistEntry:
    file: str
    algorithm: str
    justification: str
    lines: Tuple[int, ...] = ()


@dataclass(frozen=True)
class Policy:
    version: int
    rules: Tuple[Rule, ...]
    allowlist: Tuple[AllowlistEntry, ...]
    exclude_paths: Tuple[str, ...]
    warnings: Tuple[str, ...] = ()


def _normalize_path(path: str) -> str:
    normalized = str(path).replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def _matches_any(path: str, patterns: Sequence[str]) -> bool:
    # fnmatchcase keeps behaviour identical on Windows and POSIX. In Python's
    # fnmatch a "*" also matches "/", so "reports/*" covers nested files.
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns)


def _string_list(value: object, field: str, source: str) -> Tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)):
        raise PolicyError(
            f"{source}: '{field}' must be a list of strings, not a single string"
        )
    if not isinstance(value, (list, tuple)):
        raise PolicyError(f"{source}: '{field}' must be a list of strings")
    items: List[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise PolicyError(
                f"{source}: '{field}' must only contain non-empty strings"
            )
        items.append(item)
    return tuple(items)


def _parse_rule(raw: object, source: str, index: int, warnings: List[str]) -> Rule:
    if not isinstance(raw, dict):
        raise PolicyError(f"{source}: banned_algorithms[{index}] must be a mapping")

    unknown = sorted(str(key) for key in set(raw) - set(RULE_KEYS))
    if unknown:
        warnings.append(
            f"rule at banned_algorithms[{index}] has unknown key(s): "
            f"{', '.join(unknown)}"
        )

    algorithm = raw.get("id")
    if not isinstance(algorithm, str) or not algorithm.strip():
        raise PolicyError(
            f"{source}: banned_algorithms[{index}] requires a non-empty string 'id'"
        )
    algorithm = algorithm.strip()

    patterns = _string_list(raw.get("patterns"), f"patterns (rule {algorithm})", source)
    regex_sources = _string_list(raw.get("regex"), f"regex (rule {algorithm})", source)
    if not patterns and not regex_sources:
        raise PolicyError(
            f"{source}: rule '{algorithm}' must define at least one literal "
            "'patterns' entry or at least one 'regex'"
        )

    regexes: List[Tuple[str, "re.Pattern[str]"]] = []
    for regex_index, regex_source in enumerate(regex_sources, start=1):
        try:
            regexes.append((regex_source, re.compile(regex_source)))
        except re.error as exc:
            raise PolicyError(
                f"{source}: rule '{algorithm}' has invalid regex #{regex_index} "
                f"({regex_source!r}): {exc}"
            ) from exc

    severity = raw.get("severity", "high")
    if severity not in VALID_SEVERITIES:
        raise PolicyError(
            f"{source}: rule '{algorithm}' has severity {severity!r}; "
            f"expected one of {', '.join(VALID_SEVERITIES)}"
        )

    replacement = raw.get("replacement", "a secure alternative")
    message = raw.get("message", "Deprecated algorithm detected.")
    if not isinstance(replacement, str) or not replacement.strip():
        raise PolicyError(f"{source}: rule '{algorithm}' has a non-string 'replacement'")
    if not isinstance(message, str) or not message.strip():
        raise PolicyError(f"{source}: rule '{algorithm}' has a non-string 'message'")

    if "extensions" in raw and raw["extensions"] is None:
        raise PolicyError(
            f"{source}: 'extensions (rule {algorithm})' must be a list of strings"
        )
    extensions = _string_list(
        raw.get("extensions"), f"extensions (rule {algorithm})", source
    )
    for extension in extensions:
        if (
            not extension.startswith(".")
            or len(extension) == 1
            or extension != extension.lower()
            or extension != extension.strip()
            or any(character in extension for character in ("/", "\\", " ", "\t"))
        ):
            raise PolicyError(
                f"{source}: rule '{algorithm}' has invalid extension {extension!r}; "
                "extensions must be lowercase file suffixes beginning with '.'"
            )

    return Rule(
        algorithm=algorithm,
        severity=severity,
        replacement=replacement,
        message=message,
        patterns=patterns,
        regexes=tuple(regexes),
        paths=_string_list(raw.get("paths"), f"paths (rule {algorithm})", source),
        exclude_paths=_string_list(
            raw.get("exclude_paths"), f"exclude_paths (rule {algorithm})", source
        ),
        extensions=extensions,
    )


def _parse_allowlist(
    raw: object, source: str, warnings: List[str]
) -> Tuple[AllowlistEntry, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise PolicyError(f"{source}: 'allowlist' must be a list of mappings")

    entries: List[AllowlistEntry] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise PolicyError(f"{source}: allowlist[{index}] must be a mapping")
        unknown = sorted(str(key) for key in set(item) - set(ALLOWLIST_KEYS))
        if unknown:
            # Unknown keys are not fatal but are almost always typos.
            warnings.append(
                f"allowlist[{index}] has unknown key(s): {', '.join(unknown)}"
            )
        values: Dict[str, str] = {}
        for key in ALLOWLIST_REQUIRED_KEYS:
            value = item.get(key)
            if not isinstance(value, str) or not value.strip():
                raise PolicyError(
                    f"{source}: allowlist[{index}] requires a non-empty string "
                    f"'{key}' (justification is mandatory)"
                )
            values[key] = value.strip()
        lines: Tuple[int, ...] = ()
        if "lines" in item:
            raw_lines = item["lines"]
            if not isinstance(raw_lines, (list, tuple)) or not raw_lines:
                raise PolicyError(
                    f"{source}: allowlist[{index}] 'lines' must be a non-empty "
                    "list of positive integers"
                )
            parsed_lines: List[int] = []
            for line_number in raw_lines:
                if (
                    isinstance(line_number, bool)
                    or not isinstance(line_number, int)
                    or line_number <= 0
                ):
                    raise PolicyError(
                        f"{source}: allowlist[{index}] 'lines' must contain only "
                        "positive integers"
                    )
                parsed_lines.append(line_number)
            lines = tuple(sorted(set(parsed_lines)))
        entries.append(
            AllowlistEntry(
                file=values["file"],
                algorithm=values["algorithm"],
                justification=values["justification"],
                lines=lines,
            )
        )
    return tuple(entries)


def parse_policy(data: object, source: str = "<policy>") -> Policy:
    """Validate a decoded policy document and return a typed Policy."""
    if not isinstance(data, dict):
        raise PolicyError(f"{source}: policy must be a mapping at the top level")

    warnings: List[str] = []
    unknown = sorted(str(key) for key in set(data) - set(TOP_LEVEL_KEYS))
    if unknown:
        warnings.append(f"unknown top-level key(s): {', '.join(unknown)}")

    if "banned_algorithms" not in data:
        raise PolicyError(f"{source}: missing required key 'banned_algorithms'")
    raw_rules = data.get("banned_algorithms")
    if not isinstance(raw_rules, list):
        raise PolicyError(f"{source}: 'banned_algorithms' must be a list")

    version = data.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int):
        raise PolicyError(f"{source}: 'version' must be an integer")
    if version != 1:
        warnings.append(f"unsupported policy version {version}; expected version 1")

    rules: List[Rule] = []
    seen_ids = set()
    for index, raw_rule in enumerate(raw_rules):
        rule = _parse_rule(raw_rule, source, index, warnings)
        key = rule.algorithm.lower()
        if key in seen_ids:
            raise PolicyError(
                f"{source}: duplicate algorithm id {rule.algorithm!r} "
                "(ids are matched case-insensitively)"
            )
        seen_ids.add(key)
        rules.append(rule)

    if not rules:
        warnings.append("policy defines no banned algorithms; the gate will always pass")

    return Policy(
        version=version,
        rules=tuple(rules),
        allowlist=_parse_allowlist(data.get("allowlist"), source, warnings),
        exclude_paths=_string_list(data.get("exclude_paths"), "exclude_paths", source),
        warnings=tuple(warnings),
    )


def load_policy(path: str) -> Policy:
    """Read and validate a YAML or JSON policy file."""
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"cannot read policy file {path!r}: {exc}") from exc

    if not text.strip():
        raise PolicyError(f"policy file is empty: {path}")

    suffix = Path(path).suffix.lower()
    if suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise PolicyError(f"invalid JSON in {path}: {exc}") from exc
    else:
        if yaml is None:
            raise PolicyError(
                f"PyYAML is required to read {path}; install 'pyyaml' or use a JSON policy"
            )
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise PolicyError(f"invalid YAML in {path}: {exc}") from exc

    return parse_policy(data, source=str(path))


def _coerce_policy(policy: Union[Policy, dict]) -> Policy:
    if isinstance(policy, Policy):
        return policy
    if isinstance(policy, dict):
        return parse_policy(policy)
    raise TypeError("policy must be a Policy instance or a mapping")


def is_excluded(policy: Policy, file_path: str) -> bool:
    normalized = _normalize_path(file_path)
    if _matches_any(normalized, BUILTIN_EXCLUDE_PATHS):
        return True
    return _matches_any(normalized, policy.exclude_paths)


def is_allowlisted(
    policy: Policy,
    file_path: str,
    algorithm: str,
    line: Optional[int] = None,
    *,
    from_ast: bool = False,
) -> Optional[str]:
    """Return the matching exemption justification, if any.

    Entries without ``lines`` exempt an entire file for one algorithm (used for
    non-executable data, fixtures and intentional scanner test samples). Entries
    with ``lines`` are reference-only exemptions for text/regex matches on those
    exact lines and never suppress AST-detected calls.
    """
    normalized = _normalize_path(file_path)
    for entry in policy.allowlist:
        if entry.algorithm.upper() != algorithm.upper():
            continue
        pattern = _normalize_path(entry.file)
        if normalized != pattern and not _matches_any(normalized, (pattern,)):
            continue
        if entry.lines:
            if from_ast:
                continue
            if line is None or line not in entry.lines:
                continue
        return entry.justification
    return None


def _rule_applies(rule: Rule, file_path: str) -> bool:
    if rule.paths and not _matches_any(file_path, rule.paths):
        return False
    if rule.exclude_paths and _matches_any(file_path, rule.exclude_paths):
        return False
    if rule.extensions:
        lowered_path = file_path.lower()
        if not any(lowered_path.endswith(extension) for extension in rule.extensions):
            return False
    return True


def _match_line(rule: Rule, line: str) -> bool:
    if any(pattern in line for pattern in rule.patterns):
        return True
    for _, regex in rule.regexes:
        match = regex.search(line)
        if match is not None and match.group(0):
            return True
    return False


def _evidence(line: str) -> str:
    return line.strip()[:200]


def _sorted_unique(violations: Sequence[Violation]) -> List[Violation]:
    seen = set()
    unique: List[Violation] = []
    for violation in violations:
        key = (violation.file, violation.line, violation.algorithm.lower())
        if key in seen:
            continue
        seen.add(key)
        unique.append(violation)
    return sorted(unique, key=lambda v: (v.file, v.line, v.algorithm.lower()))


def scan_text(text: str, rel_path: str, policy: Union[Policy, dict]) -> List[Violation]:
    """Scan already-decoded text. Useful for unit tests and callers with custom IO."""
    resolved = _coerce_policy(policy)
    normalized = _normalize_path(rel_path)
    if is_excluded(resolved, normalized):
        return []

    violations: List[Violation] = []
    lines = text.splitlines()
    for rule in resolved.rules:
        if not _rule_applies(rule, normalized):
            continue
        if is_allowlisted(resolved, normalized, rule.algorithm):
            continue
        for line_number, line in enumerate(lines, start=1):
            if is_allowlisted(
                resolved, normalized, rule.algorithm, line=line_number
            ):
                continue
            if _match_line(rule, line):
                violations.append(
                    Violation(
                        file=normalized,
                        line=line_number,
                        algorithm=rule.algorithm,
                        severity=rule.severity,
                        replacement=rule.replacement,
                        message=rule.message,
                        evidence=_evidence(line),
                    )
                )
    return _sorted_unique(violations)


def is_probably_binary(data: bytes) -> bool:
    return b"\x00" in data[:BINARY_SNIFF_BYTES]


AST_SCANNER_DIR = Path(__file__).resolve().parent.parent / "scanner-python"
_AST_SCANNER_CACHE: Dict[str, object] = {}


def _load_ast_scanner(required: bool = False):
    """Lazily load scanner-python/ts_scanner.py; fail closed when required."""
    if "module" in _AST_SCANNER_CACHE:
        cached = _AST_SCANNER_CACHE["module"]
        if cached is None and required:
            raise GateError(
                "Tree-sitter AST scanner is required but unavailable. "
                "Install scanner-python/requirements.txt or pass --no-ast explicitly."
            )
        return cached
    scanner_file = AST_SCANNER_DIR / "ts_scanner.py"
    if not scanner_file.is_file():
        _AST_SCANNER_CACHE["module"] = None
        if required:
            raise GateError(
                f"Tree-sitter AST scanner not found at {scanner_file}. "
                "Pass --no-ast explicitly to disable mandatory AST scanning."
            )
        return None
    dir_str = str(AST_SCANNER_DIR)
    if dir_str not in sys.path:
        sys.path.insert(0, dir_str)
    try:
        import ts_scanner  # type: ignore
    except Exception as exc:
        _AST_SCANNER_CACHE["module"] = None
        if required:
            raise GateError(
                f"Tree-sitter AST scanner failed to load ({exc}). "
                "Install scanner-python/requirements.txt or pass --no-ast explicitly."
            ) from exc
        return None
    _AST_SCANNER_CACHE["module"] = ts_scanner
    return ts_scanner


def _normalize_algo_id(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


# AST scanner names that map to a broader policy rule when no exact rule exists.
_ALGORITHM_RULE_ALIASES = {
    "3des": "des",
    "des3": "des",
    "tripledes": "des",
}


def ast_findings_to_violations(
    findings: Sequence[dict],
    policy: Union[Policy, dict],
) -> List[Violation]:
    """Convert AST scanner findings into policy Violation objects honoring allowlists."""
    resolved = _coerce_policy(policy)
    rules_by_norm = {
        _normalize_algo_id(rule.algorithm): rule
        for rule in resolved.rules
    }
    violations: List[Violation] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        category = str(finding.get("category", "")).strip().lower()
        if category in {"library-import", "inventory", "post-quantum"}:
            continue
        raw_file = finding.get("file")
        if not isinstance(raw_file, str) or not raw_file.strip():
            continue
        normalized = _normalize_path(raw_file)
        if is_excluded(resolved, normalized):
            continue
        algo_name = str(finding.get("algorithm", "")).strip()
        normalized_algo = _normalize_algo_id(algo_name)
        rule = rules_by_norm.get(normalized_algo)
        if rule is None:
            alias = _ALGORITHM_RULE_ALIASES.get(normalized_algo)
            rule = rules_by_norm.get(alias) if alias is not None else None
        if rule is None:
            continue
        if not _rule_applies(rule, normalized):
            continue
        if is_allowlisted(
            resolved, normalized, rule.algorithm, from_ast=True
        ):
            continue
        line_no = finding.get("line")
        if not isinstance(line_no, int) or isinstance(line_no, bool) or line_no <= 0:
            line_no = 1
        evidence = str(finding.get("evidence") or algo_name).strip()[:200]
        violations.append(
            Violation(
                file=normalized,
                line=line_no,
                algorithm=rule.algorithm,
                severity=rule.severity,
                replacement=rule.replacement,
                message=f"{rule.message} (AST rule: {finding.get('rule_id', 'unknown')})",
                evidence=evidence,
            )
        )
    return _sorted_unique(violations)


DEFAULT_AST_TIMEOUT = 60
DEFAULT_RUST_SCANNER_CANDIDATES = (
    Path(__file__).resolve().parent.parent / "scanner-rust" / "target" / "release" / "scanner-rust.exe",
    Path(__file__).resolve().parent.parent / "scanner-rust" / "target" / "debug" / "scanner-rust.exe",
    Path(__file__).resolve().parent.parent / "scanner-rust" / "target" / "release" / "scanner-rust",
    Path(__file__).resolve().parent.parent / "scanner-rust" / "target" / "debug" / "scanner-rust",
)


def _resolve_rust_scanner(explicit_path: Optional[str] = None) -> Path:
    if explicit_path:
        candidate = Path(explicit_path)
        if not candidate.is_file():
            raise GateError(f"configured Rust AST scanner not found: {explicit_path}")
        return candidate
    for candidate in DEFAULT_RUST_SCANNER_CANDIDATES:
        if candidate.is_file():
            return candidate
    raise GateError(
        "Rust AST scanner binary not found; build scanner-rust or pass --rust-scanner <path>"
    )


def _scan_ast_text_rust(
    text: str,
    normalized_path: str,
    policy: Policy,
    rust_scanner: Optional[str] = None,
    ast_timeout: int = DEFAULT_AST_TIMEOUT,
) -> List[Violation]:
    suffix = Path(normalized_path).suffix.lower()
    if suffix not in SUPPORTED_AST_EXTENSIONS:
        return []
    binary = _resolve_rust_scanner(rust_scanner)
    if ast_timeout <= 0:
        raise GateError("--ast-timeout must be a positive integer")
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="", suffix=suffix, delete=False
        ) as tmp:
            tmp.write(text)
            tmp_path = Path(tmp.name)
        proc = subprocess.run(
            [str(binary), str(tmp_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=ast_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise GateError(
            f"Rust AST scanner timed out after {ast_timeout}s for {normalized_path}"
        ) from exc
    except OSError as exc:
        raise GateError(f"failed to execute Rust AST scanner for {normalized_path}: {exc}") from exc
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)

    if proc.returncode != 0:
        raise GateError(
            f"Rust AST scanner failed (exit {proc.returncode}) for {normalized_path}: "
            f"{(proc.stderr or '').strip()[:240]}"
        )
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise GateError(
            f"Rust AST scanner returned malformed JSON for {normalized_path}: {exc}"
        ) from exc
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise GateError(f"Rust AST scanner returned invalid report schema for {normalized_path}")
    if report.get("scan_status") != "complete":
        raise GateError(
            f"Rust AST scan incomplete for {normalized_path} "
            f"(status={report.get('scan_status')!r}); reliable analysis unavailable"
        )
    completeness = report.get("scan_completeness")
    if isinstance(completeness, dict) and completeness.get("parse_errors"):
        raise GateError(
            f"AST syntax error in {normalized_path}: reliable analysis unavailable"
        )
    remapped: List[dict] = []
    for item in report["findings"]:
        if not isinstance(item, dict):
            continue
        copy = dict(item)
        copy["file"] = normalized_path
        remapped.append(copy)
    return ast_findings_to_violations(remapped, policy)


def _scan_ast_text(
    text: str,
    normalized_path: str,
    policy: Policy,
    ast_backend: str = "python",
    rust_scanner: Optional[str] = None,
    ast_timeout: int = DEFAULT_AST_TIMEOUT,
) -> List[Violation]:
    if ast_backend == "rust":
        return _scan_ast_text_rust(
            text,
            normalized_path,
            policy,
            rust_scanner=rust_scanner,
            ast_timeout=ast_timeout,
        )
    if ast_backend != "python":
        raise GateError(f"unsupported --ast-backend: {ast_backend!r}")
    scanner = _load_ast_scanner(required=True)
    suffix = Path(normalized_path).suffix.lower()
    lang = scanner.EXT_LANG.get(suffix)
    if lang is None:
        return []
    if not hasattr(scanner, "scan_source_with_meta"):
        raise GateError(
            "AST scanner is missing required scan_source_with_meta() interface"
        )
    try:
        findings, has_parse_error = scanner.scan_source_with_meta(
            text, lang, normalized_path
        )
    except Exception as exc:
        raise GateError(f"AST scan failed for {normalized_path}: {exc}") from exc
    if has_parse_error:
        raise GateError(
            f"AST syntax error in {normalized_path}: reliable analysis unavailable"
        )
    return ast_findings_to_violations(findings, policy)


SUPPORTED_AST_EXTENSIONS = frozenset({
    ".py", ".java", ".go", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh",
})


def scan_bytes(
    data: bytes,
    rel_path: str,
    policy: Union[Policy, dict],
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    use_ast: bool = False,
    ast_backend: str = "python",
    rust_scanner: Optional[str] = None,
    ast_timeout: int = DEFAULT_AST_TIMEOUT,
) -> List[Violation]:
    """Scan raw file bytes; fail closed on unanalyzable supported source files when AST is enabled."""
    resolved = _coerce_policy(policy)
    normalized = _normalize_path(rel_path)
    if is_excluded(resolved, normalized):
        return []
    is_supported_source = Path(normalized).suffix.lower() in SUPPORTED_AST_EXTENSIONS
    if len(data) > max_file_bytes:
        if use_ast and is_supported_source:
            raise GateError(
                f"supported source file {normalized} exceeds limit "
                f"({len(data)} > {max_file_bytes} bytes); reliable AST analysis unavailable"
            )
        print(
            f"[policy-gate] WARNING: skipping {normalized}: {len(data)} bytes "
            f"exceeds limit {max_file_bytes}",
            file=sys.stderr,
        )
        return []
    if is_probably_binary(data):
        if use_ast and is_supported_source:
            raise GateError(
                f"supported source file {normalized} appears binary; "
                "reliable AST analysis unavailable"
            )
        return []
    if use_ast and is_supported_source:
        try:
            text = data.decode("utf-8-sig", errors="strict")
        except UnicodeDecodeError as exc:
            raise GateError(
                f"supported source file {normalized} is not valid UTF-8: {exc}"
            ) from exc
    else:
        text = data.decode("utf-8-sig", errors="replace")
    violations = scan_text(text, normalized, resolved)
    if use_ast:
        violations.extend(
            _scan_ast_text(
                text,
                normalized,
                resolved,
                ast_backend=ast_backend,
                rust_scanner=rust_scanner,
                ast_timeout=ast_timeout,
            )
        )
    return _sorted_unique(violations)


def scan_file(
    repo: str,
    rel_path: str,
    policy: Union[Policy, dict],
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    use_ast: bool = False,
    ast_backend: str = "python",
    rust_scanner: Optional[str] = None,
    ast_timeout: int = DEFAULT_AST_TIMEOUT,
) -> List[Violation]:
    abs_path = os.path.join(repo, rel_path)
    if not os.path.isfile(abs_path):
        return []
    is_supported_source = Path(_normalize_path(rel_path)).suffix.lower() in SUPPORTED_AST_EXTENSIONS
    try:
        size = os.path.getsize(abs_path)
    except OSError as exc:
        if use_ast and is_supported_source:
            raise GateError(f"cannot stat supported source file {rel_path}: {exc}") from exc
        print(f"[policy-gate] WARNING: cannot stat {rel_path}: {exc}", file=sys.stderr)
        return []
    if size > max_file_bytes:
        if use_ast and is_supported_source:
            raise GateError(
                f"supported source file {rel_path} exceeds limit "
                f"({size} > {max_file_bytes} bytes); reliable AST analysis unavailable"
            )
        print(
            f"[policy-gate] WARNING: skipping {rel_path}: {size} bytes "
            f"exceeds limit {max_file_bytes}",
            file=sys.stderr,
        )
        return []
    try:
        with open(abs_path, "rb") as handle:
            data = handle.read(max_file_bytes + 1)
    except OSError as exc:
        if use_ast and is_supported_source:
            raise GateError(f"cannot read supported source file {rel_path}: {exc}") from exc
        print(f"[policy-gate] WARNING: cannot read {rel_path}: {exc}", file=sys.stderr)
        return []
    return scan_bytes(
        data,
        rel_path,
        policy,
        max_file_bytes,
        use_ast=use_ast,
        ast_backend=ast_backend,
        rust_scanner=rust_scanner,
        ast_timeout=ast_timeout,
    )


def _run_git(repo: str, arguments: Sequence[str]) -> str:
    command = ["git", "-C", repo, *arguments]
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8", errors="replace"
        )
    except OSError as exc:
        raise GateError(f"failed to execute git: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or "unknown git error"
        raise GateError(f"git command failed ({' '.join(command)}): {detail}")
    return result.stdout


def _git_bytes(repo: str, arguments: Sequence[str]) -> bytes:
    command = ["git", "-C", repo, *arguments]
    try:
        result = subprocess.run(command, capture_output=True)
    except OSError as exc:
        raise GateError(f"failed to execute git: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise GateError(f"git command failed ({' '.join(command)}): {detail}")
    return result.stdout


def _ensure_ref_exists(repo: str, ref: str) -> None:
    command = ["git", "-C", repo, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"]
    try:
        result = subprocess.run(command, capture_output=True, text=True)
    except OSError as exc:
        raise GateError(f"failed to execute git: {exc}") from exc
    if result.returncode != 0:
        raise GateError(
            f"git ref not found: {ref}. Fetch it first or pass a valid --base/--head."
        )


def _split_paths(output: str) -> List[str]:
    paths: List[str] = []
    seen = set()
    for line in output.splitlines():
        normalized = _normalize_path(line.strip())
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        paths.append(normalized)
    return paths


def git_changed_files(repo: str, base: str, head: str) -> List[str]:
    _ensure_ref_exists(repo, base)
    _ensure_ref_exists(repo, head)
    try:
        output = _run_git(
            repo,
            ["diff", "--name-only", "--diff-filter=ACMR", f"{base}...{head}"],
        )
    except GateError:
        # Unrelated histories have no merge base; a two-dot diff still works.
        output = _run_git(
            repo, ["diff", "--name-only", "--diff-filter=ACMR", base, head]
        )
    return _split_paths(output)


def git_staged_files(repo: str) -> List[str]:
    return _split_paths(
        _run_git(repo, ["diff", "--cached", "--name-only", "--diff-filter=ACMR"])
    )


def git_untracked_files(repo: str) -> List[str]:
    return _split_paths(_run_git(repo, ["ls-files", "--others", "--exclude-standard"]))


def _read_index_file(repo: str, rel_path: str) -> bytes:
    return _git_bytes(repo, ["cat-file", "blob", f":{rel_path}"])


def _configure_stdio() -> None:
    # Windows consoles default to cp1252 and crash on BOM/emoji evidence.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="CryptoBOM-Guard CI/CD policy gate")
    parser.add_argument("--policy", required=True, help="Path to policy YAML/JSON file")
    parser.add_argument("--repo", default=".", help="Repository root")
    parser.add_argument("--base", default="origin/main", help="Base git ref for diff")
    parser.add_argument("--head", default="HEAD", help="Head git ref for diff")
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Scan staged content from the git index (recommended for pre-commit)",
    )
    parser.add_argument(
        "--include-untracked",
        action="store_true",
        help="Also scan untracked files (useful for local checks before git add)",
    )
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument(
        "--ast-findings",
        help="Optional path to a pre-computed Tree-sitter AST scanner JSON report",
    )
    parser.add_argument(
        "--no-ast",
        action="store_true",
        help="Disable automatic Tree-sitter AST scanning on changed source files",
    )
    parser.add_argument(
        "--ast-backend",
        choices=["python", "rust"],
        default="python",
        help="AST scanner backend to run on changed source files (default: python)",
    )
    parser.add_argument(
        "--rust-scanner",
        help="Optional explicit path to scanner-rust binary when --ast-backend rust is used",
    )
    parser.add_argument(
        "--ast-timeout",
        type=int,
        default=DEFAULT_AST_TIMEOUT,
        help=f"Timeout in seconds per file for --ast-backend rust (default {DEFAULT_AST_TIMEOUT})",
    )
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Skip files larger than this many bytes (default {DEFAULT_MAX_FILE_BYTES})",
    )
    return parser


def _report(violations: Sequence[Violation], scanned: int, output_format: str) -> int:
    if output_format == "json":
        json.dump([violation.to_dict() for violation in violations], sys.stdout, indent=2)
        sys.stdout.write("\n")
        if violations:
            print(
                f"[policy-gate] FAILED - {len(violations)} violation(s) found "
                f"in {scanned} changed file(s).",
                file=sys.stderr,
            )
            return EXIT_VIOLATION
        print(
            f"[policy-gate] PASS - no banned/deprecated cryptography found "
            f"in {scanned} changed file(s).",
            file=sys.stderr,
        )
        return EXIT_OK

    if scanned == 0:
        print("[policy-gate] No changed files detected. PASS")
        return EXIT_OK

    print(f"[policy-gate] Scanning {scanned} changed file(s)...")
    if not violations:
        print(
            "[policy-gate] PASS - no banned/deprecated cryptography found "
            "in changed files."
        )
        return EXIT_OK

    print(f"\n[policy-gate] FAILED - {len(violations)} violation(s) found:\n")
    for violation in violations:
        print(
            f" - {violation.file}:{violation.line} "
            f"[{violation.severity}] {violation.algorithm}"
        )
        print(f"   evidence: {violation.evidence}")
        print(f"   reason:   {violation.message}")
        print(f"   fix:      Replace with {violation.replacement}")
    print(f"\nPolicy gate exit code: {EXIT_VIOLATION}")
    return EXIT_VIOLATION


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_stdio()
    args = _build_parser().parse_args(argv)

    try:
        if args.max_file_bytes <= 0:
            raise GateError("--max-file-bytes must be a positive integer")
        if args.staged and args.include_untracked:
            raise GateError(
                "--include-untracked cannot be combined with --staged; "
                "use --staged for the index or --include-untracked with --base/--head"
            )

        policy = load_policy(args.policy)
        for warning in policy.warnings:
            print(f"[policy-gate] WARNING: {warning}", file=sys.stderr)

        scan_index = bool(args.staged)
        if scan_index:
            targets = git_staged_files(args.repo)
        else:
            targets = git_changed_files(args.repo, args.base, args.head)
        if args.include_untracked:
            extras = git_untracked_files(args.repo)
            targets = _split_paths("\n".join([*targets, *extras]))

        violations: List[Violation] = []
        scanned = 0
        use_ast = not bool(args.no_ast)
        if use_ast:
            if args.ast_backend == "rust":
                _resolve_rust_scanner(args.rust_scanner)
            else:
                # Fail closed before scanning if Tree-sitter AST dependencies are missing.
                _load_ast_scanner(required=True)
        for relative_path in targets:
            if scan_index:
                try:
                    data = _read_index_file(args.repo, relative_path)
                except GateError as exc:
                    print(
                        f"[policy-gate] WARNING: skipping {relative_path}: {exc}",
                        file=sys.stderr,
                    )
                    continue
                scanned += 1
                violations.extend(
                    scan_bytes(
                        data,
                        relative_path,
                        policy,
                        args.max_file_bytes,
                        use_ast=use_ast,
                        ast_backend=args.ast_backend,
                        rust_scanner=args.rust_scanner,
                        ast_timeout=args.ast_timeout,
                    )
                )
            else:
                abs_path = os.path.join(args.repo, relative_path)
                if not os.path.isfile(abs_path):
                    continue
                scanned += 1
                violations.extend(
                    scan_file(
                        args.repo,
                        relative_path,
                        policy,
                        args.max_file_bytes,
                        use_ast=use_ast,
                        ast_backend=args.ast_backend,
                        rust_scanner=args.rust_scanner,
                        ast_timeout=args.ast_timeout,
                    )
                )

        if args.ast_findings:
            try:
                raw_ast = json.loads(
                    Path(args.ast_findings).read_text(encoding="utf-8-sig")
                )
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise GateError(f"failed to read --ast-findings: {exc}") from exc
            if isinstance(raw_ast, dict) and isinstance(raw_ast.get("findings"), list):
                if raw_ast.get("scan_status") == "incomplete":
                    raise GateError(
                        "external --ast-findings report is incomplete; "
                        "reliable enforcement unavailable"
                    )
                ast_list = raw_ast["findings"]
            elif isinstance(raw_ast, list):
                ast_list = raw_ast
            else:
                raise GateError(
                    "--ast-findings must be a JSON object with a 'findings' list or a JSON array"
                )
            changed_set = set(targets)
            filtered_ast = [
                item for item in ast_list
                if isinstance(item, dict)
                and _normalize_path(str(item.get("file") or "")) in changed_set
            ]
            violations.extend(ast_findings_to_violations(filtered_ast, policy))

        return _report(_sorted_unique(violations), scanned, args.format)
    except GateError as exc:
        print(f"[policy-gate] ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
