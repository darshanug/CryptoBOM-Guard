# Policy Gate

A lightweight CI/CD gate that fails builds when banned or deprecated cryptographic algorithms are introduced in changed files.

## Features
- Reads a policy file (`policy.yaml`) listing banned algorithms, severities, and suggested replacements
- Scans **changed files only** (`git diff`) for speed
- Returns exit code `1` with a clear message (file, line, algorithm, suggested replacement) on violations
- Supports an allow-list with mandatory justification
- Ready-to-use GitHub Actions workflow and pre-commit hook example

## Usage
```bash
python policy_gate.py --policy policy.yaml --repo . --base origin/main --head HEAD
```

### Exit codes
- `0` - clean (no violations)
- `1` - violations found (build should fail)
- `2` - execution/config error

## Policy format
See `policy.yaml` for the schema. Each rule defines:
- `id`: algorithm name
- `patterns`: strings to match
- `severity`: high/warning/info
- `replacement`: recommended alternative
- `message`: reason

Allow-list entries require `file`, `algorithm`, and `justification`.
