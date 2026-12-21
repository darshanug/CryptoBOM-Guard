# Week 2 Test Report - CryptoBOM-Guard Policy Gate

- **Date:** 2026-12-14
- **Component under test:** `policy-gate/` (Python policy gate, policy validation,
  matching engine, CLI, pre-commit mode)
- **Repository:** https://github.com/darshanug/CryptoBOM-Guard
- **Branch:** `member2-final-report`
- **Base commit:** `ed2f3ec` (Week 1 tip)
- **Platform:** Windows 11, PowerShell
- **Python:** 3.11.9
- **PyYAML:** 6.0.3
- **Git:** 2.55.0.windows.5
- **Rust toolchain:** not installed (`cargo` and `rustc` are not on PATH)

All commands below were actually executed. Outputs are quoted from the session;
no result is inferred or fabricated.

## 1. Baseline - existing Week 1 test suite (before changes)

Command:

```powershell
py -3.11 -m unittest discover -s policy-gate -p "test_*.py" -v
```

Result: **5 tests, OK** in 0.026 s. Tests: `test_detects_md5`,
`test_detects_sha1`, `test_allows_approved_sample_file`,
`test_skips_detector_definition_file`, `test_handles_missing_file`.

The existing suite passed, so the Week 1 functionality was intact before any edit.

## 2. Baseline defect reproductions (before changes)

These probes were run against the unmodified `policy_gate.py` and `policy.yaml`.

| ID | Scenario | Command / method | Observed result | Expected result |
|---|---|---|---|---|
| B1 | Ordinary prose containing `DES` | `scan_file` with policy on `// DESCRIBES the MODES of operation` | 1 violation, algorithm `DES` | 0 violations |
| B2 | Malformed YAML policy | CLI with `banned_algorithms: [` | Python traceback, exit `1` | Clear error, exit `2` |
| B3 | Empty policy file | CLI with a 0-byte YAML file and one changed file | `AttributeError: 'NoneType' object has no attribute 'get'`, exit `1` | Clear error, exit `2` |
| B4 | JSON output | CLI with `--format json` on two MD5 files | stdout contained `[policy-gate] Scanning...`, the JSON array and a human-readable violation summary; not parseable as JSON | Pure JSON on stdout |
| B5 | BOM in evidence | CLI on a UTF-8-BOM file on Windows | `UnicodeEncodeError: 'charmap' codec can't encode character '\ufeff'` while printing the report | Report printed normally |

B1, B2, B3 and B4 are the accuracy/CI defects addressed by this contribution. B5
was fixed by configuring stdout/stderr to UTF-8 with replacement on Windows.

## 3. Automated regression suite (after changes)

Command (working copy):

```powershell
py -3.11 -m unittest discover -s policy-gate -p "test_*.py" -v
```

Result: **60 tests, OK** (`Ran 60 tests in 17.191s`, exit code `0`).

Command (disposable clone of the repository with the Week 2 changes committed):

```powershell
py -3.11 -m unittest discover -s policy-gate -p "test_*.py"
```

Result: **60 tests, OK**, exit code `0`.

| Test class | Count | Purpose | Result |
|---|---|---|---|
| `PolicyParsingTests` | 19 | YAML/JSON loading, schema validation, duplicate ids, invalid regex, severity, allow-list fields, warnings | PASS |
| `MatchingTests` | 18 | literal vs regex matching, DES word boundaries, path scoping, allow-lists, built-in excludes, path normalisation, dictionary compatibility | PASS |
| `FileInputTests` | 6 | binary skip, size limit, BOM, invalid UTF-8, missing file, real file read | PASS |
| `GateCliTests` | 17 | exit codes, JSON purity, diff mode, staged/index mode, untracked files, deleted files, size limit, exclusions | PASS |

<details>
<summary>Full list of executed test names (all PASS)</summary>

**PolicyParsingTests (18):** `test_valid_policy_is_typed`,
`test_rule_defaults_are_applied`, `test_empty_document_is_rejected`,
`test_empty_policy_file_is_rejected`, `test_malformed_yaml_is_rejected`,
`test_json_policy_loads`, `test_missing_policy_file_is_rejected`,
`test_invalid_utf8_policy_is_rejected`,
`test_patterns_must_be_a_list`, `test_rule_without_matchers_is_rejected`,
`test_rule_without_id_is_rejected`,
`test_duplicate_rule_ids_are_rejected_case_insensitively`,
`test_invalid_regex_is_rejected_with_rule_context`,
`test_invalid_severity_is_rejected`, `test_allowlist_requires_every_field`,
`test_unknown_keys_produce_warnings`, `test_empty_rule_list_warns`,
`test_exclude_paths_and_rule_scope_are_parsed`,
`test_non_integer_version_is_rejected`

**MatchingTests (18):** `test_detects_literal_algorithm_with_line_number`,
`test_detects_sha1_variants`, `test_des_word_boundaries_ignore_prose`,
`test_des_word_boundaries_detect_real_usage`,
`test_des_regex_and_literal_do_not_duplicate_on_one_line`,
`test_rc4_variants`, `test_literal_patterns_are_not_regular_expressions`,
`test_regex_can_be_case_insensitive`,
`test_hidden_directories_are_not_truncated`,
`test_windows_separators_are_normalized`,
`test_allowlist_wildcard_matches_nested_paths`,
`test_allowlist_does_not_hide_other_algorithms`, `test_global_exclude_paths`,
`test_builtin_detector_files_are_skipped`, `test_rule_paths_scope`,
`test_rule_exclude_paths_scope`, `test_results_are_sorted_by_line`,
`test_scan_accepts_a_plain_dictionary_for_compatibility`

**FileInputTests (6):** `test_binary_content_is_skipped`,
`test_oversized_content_is_skipped_with_warning`,
`test_bom_is_stripped_from_evidence`, `test_invalid_utf8_does_not_crash`,
`test_missing_file_returns_no_violations`, `test_scan_file_reads_utf8_content`

**GateCliTests (16):** `test_clean_diff_exits_zero`,
`test_violating_diff_exits_one_and_prints_location`,
`test_json_output_is_pure_json`, `test_json_output_for_clean_diff_is_empty_list`,
`test_missing_policy_exits_two`, `test_malformed_policy_exits_two_without_traceback`,
`test_duplicate_rule_policy_exits_two`, `test_unknown_base_ref_exits_two`,
`test_staged_and_untracked_flags_are_rejected`,
`test_staged_mode_detects_file_that_is_not_committed`,
`test_staged_mode_reads_index_not_worktree`,
`test_staged_mode_ignores_unstaged_new_file`,
`test_untracked_files_are_excluded_by_default`,
`test_include_untracked_detects_local_files`,
`test_deleted_file_is_not_scanned`, `test_oversized_file_is_skipped`,
`test_exclude_paths_are_honoured_by_the_cli`

</details>

## 4. End-to-end validation on the real Week 2 diff

A disposable clone was created from `member2-final-report`, the Week 2 files
were committed as a validation snapshot, and the gate was run exactly as CI runs
it.

```powershell
py -3.11 policy-gate/policy_gate.py `
  --policy policy-gate/policy.yaml `
  --repo . `
  --base HEAD~1 --head HEAD
```

Actual result:

```text
[policy-gate] Scanning 11 changed file(s)...
[policy-gate] PASS - no banned/deprecated cryptography found in changed files.
exit code 0
```

This confirms the new policy excludes documentation/reports and does not flag the
implementation or its own tests, while still scanning executable source.

### 4.1 False-positive regression check (real repository content)

A commit containing only:

```text
// DESCRIBES the MODES of operation for the module
```

Result: **PASS, exit 0**. In the baseline this exact line was reported as a `DES`
violation.

### 4.2 True-positive regression check

A commit containing:

```text
cipher = DES.new(key, DES.MODE_ECB)
```

Result: **FAIL, exit 1**, with:

```text
 - weak.py:1 [high] DES
   evidence: cipher = DES.new(key, DES.MODE_ECB)
   reason:   DES/3DES are deprecated; use AES-256-GCM.
   fix:      Replace with AES-256-GCM
```

### 4.3 JSON output check

Command:

```powershell
py -3.11 policy-gate/policy_gate.py ... --format json > weak.json
```

Result: exit `1`; `weak.json` is 516 bytes and parses with `json.load`, containing
one object with `file`, `line`, `algorithm`, `severity`, `replacement`, `message`
and `evidence`. The human-readable summary is on stderr only.

### 4.4 Configuration-error check

Malformed YAML (`banned_algorithms: [`):

```text
[policy-gate] ERROR: invalid YAML in ...: while parsing a flow node
expected the node content, but found '<stream end>'
exit code 2
```

No traceback is printed, and exit code `2` is distinct from a violation (`1`).

## 5. Static checks

| Check | Command | Result |
|---|---|---|
| Python syntax/bytecode | `py -3.11 -m py_compile policy-gate/policy_gate.py policy-gate/test_policy_gate.py` | exit `0` |
| Policy YAML parses | `py -3.11 -c "yaml.safe_load(open('policy-gate/policy.yaml'))"` | 4 rules, 6 global excludes |
| Workflow YAML parses | `py -3.11 -c "yaml.safe_load(open('.github/workflows/crypto-policy-gate.yml'))"` | job `policy-gate` present |
| Gate self-scan | real policy against every modified file | 0 findings in all modified files |
| Sample fixtures | real policy with allow-list removed, scanned the 5 mock files | see below |

### 5.1 Detection compatibility with Week 1 fixtures

The policy allow-list was temporarily removed in memory (not on disk) to prove the
matching engine still detects the intentional weak cryptography:

| Fixture | Algorithms detected | Findings |
|---|---|---|
| `samples/mock-repo/python_service/legacy_auth.py` | MD5, SHA1 | 2 |
| `samples/mock-repo/cpp_service/legacy_crypto.cpp` | MD5, SHA1 | 10 |
| `samples/mock-repo/java_service/src/Main.java` | MD5, SHA1 | 4 |
| `samples/mock-repo/go_service/main.go` | MD5, SHA1 | 4 |
| `samples/mock-repo/configs/tls.conf` | DES, MD5, RC4 | 3 |

No detection was lost by the regex change.

## 6. Tests not executed (honest limitations)

| Test | Reason | Impact |
|---|---|---|
| `cargo check` / `cargo test` (binary scanner) | No Rust toolchain installed in this environment | No Rust file was changed in Week 2; scanner remains as committed in Week 1 |
| Live GitHub Actions run | Requires pushing the branch / opening a PR and observing GitHub | Workflow YAML was parsed and the exact commands were run locally; a real CI run will be triggered by the push |
| CycloneDX schema validation | Out of scope for the selected improvement; `docs/SCHEMA_VALIDATION_REPORT.md` is still a placeholder | Not claimed as completed |
| Live TLS fingerprinting, CBOM generation, dashboard | Other modules/branches, not part of this codebase | Out of scope |

## 7. Errors found and fixes applied during the work

| Error | Fix |
|---|---|
| Substring `DES` flagged `DESCRIPTION`/`MODES` (B1) | Added regex rules compiled at load time; default policy uses word boundaries for `DES` |
| Malformed/empty policy crashed with exit `1` (B2, B3) | Added `PolicyError`/`GateError`, schema validation and exit code `2` |
| JSON output mixed with human text (B4) | JSON is written to stdout only; summaries go to stderr |
| Windows console crash on BOM evidence (B5) | stdout/stderr reconfigured to UTF-8 with `errors="replace"`; files decoded with `utf-8-sig` |
| Pre-commit hook scanned `HEAD`, not staged content | Added `--staged` (reads `git cat-file` index blobs) and rewrote the example hook |
| Path normalisation initially stripped leading dots (would truncate `.github/...`) | Replaced `lstrip("./")` with explicit `./` prefix removal; regression test added |
| `rev-parse` did not catch a missing git executable | Wrapped in `OSError` handling and converted to a gate error |
| `--include-untracked` absent, so new local files were invisible | Added opt-in untracked scanning; default PR behaviour unchanged |
| `--staged` combined with `--include-untracked` tried to read untracked files from the index | Combination rejected with a clear configuration error; test added |
| A non-UTF-8 policy raised `UnicodeDecodeError` instead of a gate error | `load_policy` now converts it to `PolicyError` (exit `2`); test added |
| The size limit was applied after loading the entire file | `scan_file` checks the file size with `os.path.getsize` before reading |

## 8. Remaining limitations

- The gate scans whole changed files, not only added lines. Pre-existing
  violations in a touched file will be reported.
- Regex rules are trusted input; Python `re` has no timeout.
- Detection is limited to the algorithms configured in the policy.
- Binary/oversized files are skipped by design (default limit 2 MiB).
- The Rust scanner has no automated integration test for PE import tables or
  container layers; that remains Week 3 work.
- No GitHub-hosted CI run has been observed yet; the workflow is validated
  syntactically and its commands were executed locally.


