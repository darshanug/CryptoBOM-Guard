# Policy Gate

A lightweight CI/CD gate that fails builds when banned or deprecated cryptographic
algorithms are introduced in changed files.

The gate is policy-driven: it does not guess. Every finding maps to a rule in
`policy.yaml`, a severity, a remediation suggestion and a justification message.

## Features

- Scans **changed files only** (`git diff`), which keeps pull-request checks fast
- Optional `--staged` mode that scans the **git index**, so the bundled pre-commit
  hook validates exactly what is about to be committed
- Optional `--include-untracked` mode for local checks before `git add`
- Literal substring rules (`patterns`) for backwards compatibility
- Regular-expression rules (`regex`) for short or ambiguous names such as `DES`,
  avoiding false positives like `DESCRIPTION`, `MODES` or `NODES`
- Per-rule and global path scoping (`paths`, `exclude_paths`)
- Allow-list entries with a **mandatory justification**, including optional
  line-scoped reference exemptions that never hide AST-detected calls
- Fail-fast policy validation with actionable diagnostics and a distinct
  configuration-error exit code
- Deterministic, deduplicated, severity-tagged findings
- Pure JSON output on stdout when `--format json` is used

## Usage

Pull-request / CI mode:

```bash
python policy-gate/policy_gate.py \
  --policy policy-gate/policy.yaml \
  --repo . \
  --base origin/main \
  --head HEAD
```

Pre-commit mode (index only):

```bash
python policy-gate/policy_gate.py \
  --policy policy-gate/policy.yaml \
  --repo . \
  --staged
```

Local working-tree check, including files that are not tracked yet:

```bash
python policy-gate/policy_gate.py \
  --policy policy-gate/policy.yaml \
  --repo . \
  --base origin/main \
  --head HEAD \
  --include-untracked
```

JSON output for dashboards or other tooling:

```bash
python policy-gate/policy_gate.py --policy policy-gate/policy.yaml --repo . \
  --base origin/main --head HEAD --format json
```

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Clean - no violations |
| `1` | Policy violations found (build should fail) |
| `2` | Configuration or git execution error (not a violation) |

Exit code `2` is important for CI: a broken policy must never be reported as a
successful policy pass or as a code violation.

## Policy format

See `policy.yaml` for the authoritative example.

```yaml
version: 1

exclude_paths:
  - "reports/*"
  - "*.md"

banned_algorithms:
  - id: DES
    # Literal substrings (case-sensitive), kept for simple/legacy rules.
    patterns: ["EVP_des_cbc", "des_cbc"]
    # Optional Python regular expressions. Compiled once at startup.
    regex:
      - '(?<![A-Za-z0-9])(?:3DES|DESede|TripleDES|DES)(?![A-Za-z0-9])'
    severity: high                 # high | warning | info
    replacement: "AES-256-GCM"
    message: "DES/3DES are deprecated; use AES-256-GCM."
    paths: ["**/*.c", "**/*.java"] # optional include scope
    exclude_paths: ["vendor/*"]    # optional rule-level exclusion
    extensions: [".conf", ".cfg"]  # optional lowercase file-suffix scope

allowlist:
  - file: "samples/mock-repo/*"
    algorithm: "DES"
    justification: "Intentional vulnerable fixture; not production code."
  - file: "src/catalog.py"
    algorithm: "MD5"
    lines: [42]                      # optional reference-only line scope
    justification: "Algorithm name appears only in a lookup table."
```

### Matching semantics

- `patterns` are literal, case-sensitive substrings. They are **not** regular
  expressions, which preserves the behaviour of earlier policy versions.
- `regex` entries are compiled with Python's `re` module. Use inline flags such
  as `(?i)` when case-insensitive matching is required.
- One violation is reported per file, line and rule, even if several patterns or
  regexes match the same line.
- Path globs use `fnmatchcase` on normalized POSIX paths, so results are identical
  on Windows and Linux. In Python's `fnmatch`, `*` also matches `/`, so
  `reports/*` covers nested files.
- Optional per-rule `extensions` is a list of lowercase file suffixes such as
  `.conf` or `.yaml`; the rule applies only to files whose path ends with one of
  those suffixes. Omitting `extensions` (or setting an empty list) applies the
  rule to every path not otherwise scoped.
- Allow-list entries without `lines` exempt the whole matched file for that
  algorithm, for data/fixtures/tests that only name or intentionally exercise
  weak algorithms.
- Optional `lines` (a non-empty list of 1-based line numbers) limits an entry to
  reference-only text/regex matches on those exact lines. Line-scoped entries
  are **never** applied to AST findings, so a genuine weak call detected by the
  AST scanner remains a violation even on an allow-listed line.
- Detector definition files (`policy-gate/policy.yaml`,
  `binary-scanner/signatures.json`, `binary-scanner/src/main.rs`) are always
  skipped by the gate, because they intentionally contain deprecated names.
- Binary files (NUL byte in the first 8 KiB) and files larger than
  `--max-file-bytes` (default 2 MiB) are skipped.

## Policy validation

The gate refuses to run with an invalid policy and exits `2` with a specific
message. Validation covers:

- empty, unreadable or syntactically invalid YAML/JSON
- a missing `banned_algorithms` section or a non-list value
- rules without an `id`, or without any `patterns`/`regex`
- invalid or duplicate algorithm ids (case-insensitive)
- invalid severity values
- invalid regular expressions
- invalid rule `extensions` values (must be a list of lowercase file suffixes
  beginning with `.`)
- allow-list entries missing `file`, `algorithm` or `justification`
- allow-list `lines` values that are not a non-empty list of positive integers
- unknown keys (reported as warnings, because they are usually typos)

## Tests

```bash
python -m unittest discover -s policy-gate -p "test_*.py" -v
```

The suite covers policy parsing and validation, matching precision, path scoping,
allow-lists, binary/oversize handling, BOM/encoding behaviour and the CLI
contract (exit codes, staged mode, JSON output, untracked files). End-to-end CLI
tests execute the gate in a subprocess against disposable Git repositories,
including changed-file isolation, JSON purity on warning and error paths, and
controlled failures for invalid configuration or non-Git directories.

## Known limitations

- The gate currently fails on every severity (`high`, `warning`, `info`).
  Severity is reporting metadata until a `--fail-on` threshold is added; do not
  add advisory rules expecting them to be non-blocking yet.
- The gate scans the whole content of each changed file, not only the added
  lines. A touched file can therefore surface pre-existing violations. This is
  intentional remediation pressure but can surprise contributors.
- Documentation is excluded by policy (`*.md`, `docs/*`, `reports/*`), because
  migration documents legitimately name deprecated algorithms.
- User-supplied regexes are trusted. Python's `re` module has no match timeout,
  so do not load policy files from untrusted sources.
- Detection is policy-driven: algorithms that are not listed in the policy are
  not reported. The default policy covers MD5, SHA-1, DES/3DES and RC4.
