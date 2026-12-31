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
)
ALLOWLIST_KEYS = ("file", "algorithm", "justification")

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


@dataclass(frozen=True)
class AllowlistEntry:
    file: str
    algorithm: str
    justification: str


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
        for key in ALLOWLIST_KEYS:
            value = item.get(key)
            if not isinstance(value, str) or not value.strip():
                raise PolicyError(
                    f"{source}: allowlist[{index}] requires a non-empty string "
                    f"'{key}' (justification is mandatory)"
                )
            values[key] = value.strip()
        entries.append(
            AllowlistEntry(
                file=values["file"],
                algorithm=values["algorithm"],
                justification=values["justification"],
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


def is_allowlisted(policy: Policy, file_path: str, algorithm: str) -> Optional[str]:
    normalized = _normalize_path(file_path)
    for entry in policy.allowlist:
        if entry.algorithm.upper() != algorithm.upper():
            continue
        pattern = _normalize_path(entry.file)
        if normalized == pattern or _matches_any(normalized, (pattern,)):
            return entry.justification
    return None


def _rule_applies(rule: Rule, file_path: str) -> bool:
    if rule.paths and not _matches_any(file_path, rule.paths):
        return False
    if rule.exclude_paths and _matches_any(file_path, rule.exclude_paths):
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


def scan_bytes(
    data: bytes,
    rel_path: str,
    policy: Union[Policy, dict],
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> List[Violation]:
    """Scan raw file bytes, applying the same skips as the CLI."""
    resolved = _coerce_policy(policy)
    normalized = _normalize_path(rel_path)
    if is_excluded(resolved, normalized):
        return []
    if len(data) > max_file_bytes:
        print(
            f"[policy-gate] WARNING: skipping {normalized}: {len(data)} bytes "
            f"exceeds limit {max_file_bytes}",
            file=sys.stderr,
        )
        return []
    if is_probably_binary(data):
        return []
    text = data.decode("utf-8-sig", errors="replace")
    return scan_text(text, normalized, resolved)


def scan_file(
    repo: str,
    rel_path: str,
    policy: Union[Policy, dict],
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> List[Violation]:
    abs_path = os.path.join(repo, rel_path)
    if not os.path.isfile(abs_path):
        return []
    try:
        size = os.path.getsize(abs_path)
    except OSError as exc:
        print(f"[policy-gate] WARNING: cannot stat {rel_path}: {exc}", file=sys.stderr)
        return []
    if size > max_file_bytes:
        print(
            f"[policy-gate] WARNING: skipping {rel_path}: {size} bytes "
            f"exceeds limit {max_file_bytes}",
            file=sys.stderr,
        )
        return []
    try:
        with open(abs_path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        print(f"[policy-gate] WARNING: cannot read {rel_path}: {exc}", file=sys.stderr)
        return []
    return scan_bytes(data, rel_path, policy, max_file_bytes)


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
                    scan_bytes(data, relative_path, policy, args.max_file_bytes)
                )
            else:
                abs_path = os.path.join(args.repo, relative_path)
                if not os.path.isfile(abs_path):
                    continue
                scanned += 1
                violations.extend(
                    scan_file(args.repo, relative_path, policy, args.max_file_bytes)
                )

        return _report(_sorted_unique(violations), scanned, args.format)
    except GateError as exc:
        print(f"[policy-gate] ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
