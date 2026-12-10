#!/usr/bin/env python3
"""CryptoBOM-Guard Policy Gate

Scans changed files in a git diff for banned/deprecated cryptographic algorithms.
Exits 1 if a violation is found, 0 if clean.

Usage:
  python policy_gate.py --policy policy.yaml --repo . --base origin/main --head HEAD
"""
from __future__ import annotations
import argparse
import fnmatch
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from typing import List, Optional

try:
    import yaml
except Exception:
    yaml = None


@dataclass
class Violation:
    file: str
    line: int
    algorithm: str
    severity: str
    replacement: str
    message: str
    evidence: str


def load_policy(path: str) -> dict:
    with open(path, 'r', encoding='utf-8') as f:
        text = f.read()
    # Support JSON or YAML (YAML loader optional; fallback to a tiny parser for this simple schema)
    if path.endswith('.json'):
        return json.loads(text)
    if yaml is not None:
        return yaml.safe_load(text)
    # Minimal fallback: try JSON
    return json.loads(text)


def git_changed_files(repo: str, base: str, head: str) -> List[str]:
    cmd = ['git', '-C', repo, 'diff', '--name-only', f'{base}...{head}']
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        # fallback to two-dot diff
        cmd = ['git', '-C', repo, 'diff', '--name-only', base, head]
        res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[policy-gate] ERROR: git diff failed: {res.stderr.strip()}", file=sys.stderr)
        sys.exit(2)
    files = [l.strip().replace('\\', '/') for l in res.stdout.splitlines() if l.strip()]
    return files


def is_allowlisted(policy: dict, file_path: str, algorithm: str) -> Optional[str]:
    for entry in policy.get('allowlist', []) or []:
        pat = entry.get('file', '')
        alg = entry.get('algorithm', '')
        if alg.upper() == algorithm.upper() and (file_path == pat or fnmatch.fnmatch(file_path, pat)):
            return entry.get('justification', '')
    return None




def scan_file(repo: str, rel_path: str, policy: dict) -> List[Violation]:
    # Skip detector definitions containing intentional algorithm signatures.
    normalized_path = rel_path.replace('\\', '/')
    excluded_files = {
        'policy-gate/policy.yaml',
        'binary-scanner/signatures.json',
        'binary-scanner/src/main.rs',
    }

    if normalized_path in excluded_files:
        return []

    abs_path = os.path.join(repo, rel_path)

    if not os.path.isfile(abs_path):
        return []

    # Skip binaries and large files
    try:
        with open(abs_path, 'rb') as f:
            sample = f.read(4096)
        if b'\x00' in sample:
            return []
        with open(abs_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
    except Exception:
        return []

    violations: List[Violation] = []
    for rule in policy.get('banned_algorithms', []) or []:
        alg = rule.get('id')
        patterns = rule.get('patterns', []) or []
        severity = rule.get('severity', 'high')
        replacement = rule.get('replacement', 'a secure alternative')
        message = rule.get('message', 'Deprecated algorithm detected.')

        for i, line in enumerate(lines, start=1):
            for pat in patterns:
                if pat and pat in line:
                    justification = is_allowlisted(policy, rel_path, alg)
                    if justification:
                        continue

                    violations.append(Violation(
                        file=rel_path,
                        line=i,
                        algorithm=alg,
                        severity=severity,
                        replacement=replacement,
                        message=message,
                        evidence=line.strip()[:200],
                    ))
                    break

    return violations

def main() -> int:
    ap = argparse.ArgumentParser(description='CryptoBOM-Guard CI/CD policy gate')
    ap.add_argument('--policy', required=True, help='Path to policy YAML/JSON file')
    ap.add_argument('--repo', default='.', help='Repository root')
    ap.add_argument('--base', default='origin/main', help='Base git ref for diff')
    ap.add_argument('--head', default='HEAD', help='Head git ref for diff')
    ap.add_argument('--format', choices=['text', 'json'], default='text')
    args = ap.parse_args()

    policy = load_policy(args.policy)
    changed = git_changed_files(args.repo, args.base, args.head)

    if not changed:
        print('[policy-gate] No changed files detected. PASS')
        return 0

    print(f"[policy-gate] Scanning {len(changed)} changed file(s)...")
    all_violations: List[Violation] = []
    for rel in changed:
        all_violations.extend(scan_file(args.repo, rel, policy))

    if args.format == 'json':
        print(json.dumps([v.__dict__ for v in all_violations], indent=2))

    if all_violations:
        print(f"\n[policy-gate] FAILED - {len(all_violations)} violation(s) found:\n")
        for v in all_violations:
            print(f" - {v.file}:{v.line} [{v.severity}] {v.algorithm}")
            print(f"   evidence: {v.evidence}")
            print(f"   reason:   {v.message}")
            print(f"   fix:      Replace with {v.replacement}")
        print("\nPolicy gate exit code: 1")
        return 1

    print("[policy-gate] PASS - no banned/deprecated cryptography found in changed files.")
    return 0


if __name__ == '__main__':
    sys.exit(main())
