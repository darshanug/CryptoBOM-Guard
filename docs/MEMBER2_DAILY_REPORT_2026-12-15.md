# Daily Development and GitHub Contribution Report

## 15 December 2026

---

## 1. Project Information

| Field | Value |
|---|---|
| Project name | CryptoBOM-Guard |
| Contributor | Member 2 |
| Branch | `member2-final-report` |
| Development date | 15 December 2026 |
| Module | Cryptographic Policy Gate |
| Repository | `https://github.com/darshanug/CryptoBOM-Guard.git` |
| Today's commit | `3829fc12a5ac88a5744b851aae3b18b9e9d2dd3f` |
| Commit message | `Add policy gate CLI integration tests` |
| Push status | Pushed successfully to `team/member2-final-report` |

---

## 2. Previous Implementation

Before today's work, the Policy Gate 2.0 implementation already existed in commit
`56babf5f9340bc894d956d6f020c62c4d29b2dae` (`Harden policy gate: precise
matching, validation and staged scanning`). That previous work provided:

- Precise algorithm matching, including word-boundary handling for short names
  such as `DES`, so prose such as `DESCRIPTION` and `MODES` is not flagged.
- Literal substring rules (`patterns`) and validated regular-expression rules
  (`regex`).
- Policy YAML schema validation: required fields, valid severities, duplicate
  rule detection, invalid regex detection, and mandatory allow-list
  justifications.
- A documented exit-code contract:
  - `0` — clean scan
  - `1` — policy violations found
  - `2` — configuration or Git execution error
- Pure JSON on stdout in `--format json` mode, with human-readable diagnostics
  on stderr.
- Scanning of changed files, staged index content (`--staged`), and optionally
  untracked files (`--include-untracked`).
- Global and per-rule path exclusions, including documentation and detector
  definition files.
- A 2 MiB pre-read size limit, binary-file skipping, UTF-8/BOM handling, and
  deterministic, deduplicated findings.
- An existing automated test suite with **60 passing tests**.

Those features were previous work. Today's task did **not** change the
production gate implementation, the policy rules, or the allow-list. Today's
work was focused on closing specific end-to-end CLI test gaps and documenting
that coverage.

---

## 3. Today's Development Work

### 3.1 Problem identified

The existing 60-test suite already covered the main CLI paths, including basic
exit codes, staged scanning, untracked scanning, and JSON output. However, a
review of the actual implementation and tests identified several concrete
branches and integration properties that had no regression test:

1. Changed-file mode did not prove that a pre-existing violation in an
   **unchanged** file is ignored. This is the central "changed files only"
   promise, but no test placed a violating file in the base commit and then
   made an unrelated clean change.
2. The `scanned == 0` reporting branch was untested: no test ran the gate with
   zero changed files and checked the "No changed files detected" message.
3. JSON purity was tested with a normal policy, but not when the policy emits
   warnings. A warning accidentally written to stdout would break machine
   consumers.
4. The invalid `--max-file-bytes` configuration path (`0` and negative values)
   was not tested, even though the code explicitly rejects it with exit `2`.
5. Running the gate against a directory that is not a Git repository was not
   tested. This is a realistic missing-input error and must not produce a
   traceback.
6. `--include-untracked` was only tested when there were no changed files. The
   intended behaviour is a union of changed and untracked files, not a
   replacement of one set by the other.
7. Unicode evidence was not tested end-to-end at the CLI boundary, even though
   the gate contains Windows-specific UTF-8 stdio handling.
8. The JSON finding structure was only partially asserted: the existing test
   checked `file` and `algorithm`, but not all documented fields.

### 3.2 Improvements implemented

- Added **7 focused CLI integration tests** to `GateCliTests`.
- Strengthened **4 existing tests** with additional assertions:
  - the complete documented JSON finding schema and values;
  - a `PASS` diagnostic on stderr in clean JSON mode;
  - empty stdout for a missing policy;
  - empty stdout for a malformed policy.
- Updated `policy-gate/README.md` to document the end-to-end CLI coverage.
- Did **not** change `policy-gate/policy_gate.py`, `policy-gate/policy.yaml`,
  the CI workflow, the pre-commit hook, or any historical report.

### 3.3 New tests added

| Test | What it verifies | Why it matters |
|---|---|---|
| `test_changed_file_mode_does_not_scan_unchanged_files` | A base commit contains `legacy.py` with MD5; the next commit adds only `clean.py`. The gate exits `0` and does not mention `legacy.py`. | Proves the gate scans only the requested diff, so existing debt does not block unrelated changes. |
| `test_no_changed_files_reports_pass` | `--base HEAD --head HEAD` produces "No changed files detected" and exits `0`. | Covers the zero-file reporting branch and confirms an empty diff is a clean pass. |
| `test_json_stdout_stays_pure_when_policy_has_warnings` | A policy with an unknown top-level key emits a warning to stderr while stdout remains valid JSON. | Prevents warnings from corrupting machine-readable output used by dashboards or automation. |
| `test_non_positive_max_file_bytes_exits_two` | `--max-file-bytes 0` and `--max-file-bytes -1` both exit `2`, print an error to stderr, and leave stdout empty. | Covers the configuration-validation path and confirms fail-closed behaviour. |
| `test_non_git_directory_exits_two_without_traceback` | A valid policy is run against a directory that is not a Git repository. The gate exits `2` with an `ERROR` message and no traceback. | Confirms invalid input is handled as a controlled configuration error. |
| `test_include_untracked_scans_changed_and_untracked_files` | One tracked file is changed and one untracked file contains a violation. The gate scans **2** files and reports the untracked violation. | Proves `--include-untracked` is additive, not a replacement for changed-file scanning. |
| `test_cli_handles_unicode_evidence` | A violation line contains `café` and a lock emoji. The gate exits `1` and prints both correctly. | Exercises the Windows UTF-8 stdio handling end-to-end. |

### 3.4 How the implementation works

No production function was added today. The new tests exercise the existing CLI
in the same way a developer or CI job would:

1. `GateCliTests.setUp` creates a temporary directory, a temporary Git
   repository, and a YAML policy file.
2. Git is initialised with a test user name, test e-mail and
   `core.autocrlf=false`, so results are deterministic on Windows and Linux.
3. Helper methods write files and create commits.
4. `run_gate` launches the real gate in a subprocess:

   ```python
   subprocess.run(
       [
           sys.executable,
           str(GATE_SCRIPT),
           "--policy", str(self.policy_path),
           "--repo", str(self.repo),
           *arguments,
       ],
       capture_output=True,
       text=True,
       encoding="utf-8",
   )
   ```

5. Each test asserts the process exit code, stdout and stderr, and parses JSON
   where applicable.
6. `tempfile.TemporaryDirectory` cleans up the temporary repository after each
   test. No test modifies the real project repository, requires network access,
   or adds a third-party dependency.

### 3.5 Files modified

| File | Change | Purpose |
|---|---|---|
| `policy-gate/test_policy_gate.py` | **+113 lines**, no deletions | Added 7 CLI integration tests and strengthened 4 existing assertions. |
| `policy-gate/README.md` | **+4 / -1 lines** | Documented the subprocess-based CLI coverage and the specific properties tested. |

The commit contains **2 files changed, 117 insertions, and 1 deletion**.

### 3.6 Files created

No new source or test file was created in today's commit. The existing
`test_policy_gate.py` was extended in place, consistent with the current test
organisation.

This daily report itself is a new, uncommitted file:

`docs/MEMBER2_DAILY_REPORT_2026-12-15.md`

It was created after the commit and push, and it is **not** included in commit
`3829fc1`.

### 3.7 Why each change is important

- The changed-file isolation test protects the gate's most important efficiency
  and usability property: unrelated legacy code should not block a clean pull
  request.
- The zero-file test protects the reporting branch that CI sees when a diff is
  empty.
- The JSON warning test protects automation from a subtle stdout/stderr mixing
  bug.
- The invalid-size and non-Git tests protect the exit-code `2` contract and
  ensure configuration mistakes are distinguishable from policy violations.
- The union test protects local pre-commit workflows where both modified and
  new files must be checked.
- The Unicode test protects evidence readability on Windows consoles.
- The strengthened schema assertions protect downstream consumers that depend on
  the documented JSON fields.

---

## 4. Technical Details

### 4.1 Python modules and functions involved

No changes were made to `policy-gate/policy_gate.py` today. The tests exercise
these existing functions and behaviours:

- `main(argv)` — parses CLI arguments, loads the policy, selects the scan mode,
  collects violations, prints the report, and returns the exit code.
- `load_policy(path)` — reads YAML or JSON and validates the policy.
- `parse_policy(data, source)` — performs schema validation and returns a typed
  `Policy`.
- `scan_file(repo, rel_path, policy, max_file_bytes)` — reads and scans a
  working-tree file.
- `scan_bytes(data, rel_path, policy, max_file_bytes)` — skips oversized and
  binary content, decodes UTF-8/BOM, and scans text.
- `scan_text(text, rel_path, policy)` — applies exclusions, rule scopes,
  allow-lists and matching.
- `git_changed_files(repo, base, head)` — obtains changed paths from a Git diff.
- `git_staged_files(repo)` — obtains staged paths from the index.
- `git_untracked_files(repo)` — obtains untracked paths.
- `_read_index_file(repo, rel_path)` — reads staged content with
  `git cat-file blob :path`.
- `_report(violations, scanned, output_format)` — prints text or JSON and returns
  `0` or `1`.
- `_configure_stdio()` — reconfigures stdout and stderr to UTF-8 with
  replacement, which is important on Windows.

### 4.2 CLI execution and subprocess testing

The new tests do not call the scanner functions directly for the integration
cases. They start the actual command-line program with `sys.executable`, exactly
as a user or CI runner would. This means argument parsing, policy loading, Git
interaction, scanning, reporting and process exit codes are all exercised
together.

The tests use only the Python standard library:

- `subprocess` for process execution;
- `tempfile` for disposable directories;
- `json` for validating machine-readable output;
- `unittest` for assertions and test discovery.

### 4.3 Exit-code verification

The tests verify the three documented exit codes:

| Code | Meaning | Example test |
|---|---|---|
| `0` | Clean scan or no changes | `test_clean_diff_exits_zero`, `test_no_changed_files_reports_pass` |
| `1` | Policy violations found | `test_violating_diff_exits_one_and_prints_location`, `test_include_untracked_scans_changed_and_untracked_files` |
| `2` | Configuration or Git error | `test_non_positive_max_file_bytes_exits_two`, `test_non_git_directory_exits_two_without_traceback`, `test_malformed_policy_exits_two_without_traceback` |

The tests also assert that error cases do not print a Python traceback, so a
broken configuration cannot look like an internal crash.

### 4.4 JSON stdout and stderr verification

- In violation mode, stdout is parsed with `json.loads`; the test asserts that
  it is a list with the expected finding count and values.
- The strengthened schema assertion checks exactly these keys:
  `file`, `line`, `algorithm`, `severity`, `replacement`, `message`, `evidence`.
- It also checks the exact values for a known MD5 finding.
- In clean mode, stdout is an empty JSON list and stderr contains `PASS`.
- When the policy has warnings, the warning is asserted on stderr and the string
  `WARNING` is asserted absent from stdout.
- Missing and malformed policy tests assert that stdout is empty, so automation
  never receives partial JSON on a configuration failure.

### 4.5 Git staged and untracked tests

Existing tests already covered:

- staged files that are not committed;
- staged content being read from the index instead of the worktree;
- unstaged new files being ignored in `--staged` mode;
- untracked files being excluded by default;
- untracked files being detected with `--include-untracked`.

Today added the missing union case: a changed tracked file plus an untracked
violating file, with both counted in the scan. This confirms that
`--include-untracked` does not replace the normal changed-file set.

### 4.6 Error-handling tests

The suite now exercises:

- missing policy file → exit `2`, stderr `ERROR`, stdout empty;
- malformed YAML policy → exit `2`, "invalid YAML", no traceback, stdout empty;
- duplicate rule IDs → exit `2`;
- unknown base Git ref → exit `2`;
- `--staged` combined with `--include-untracked` → exit `2`;
- non-positive `--max-file-bytes` → exit `2`, no traceback;
- a directory that is not a Git repository → exit `2`, no traceback.

---

## 5. Testing and Validation

### 5.1 Exact commands and results

The Python interpreter used was **Python 3.11.9** on Windows.

#### Baseline before today's changes

```text
py -3.11 -m unittest discover -s policy-gate -p "test*.py" -v
```

Result:

```text
Ran 60 tests in 14.899s

OK
```

Exit code: `0`.

#### Seven new tests, invoked by full test IDs

```text
py -3.11 -m unittest -v \
  test_policy_gate.GateCliTests.test_changed_file_mode_does_not_scan_unchanged_files \
  test_policy_gate.GateCliTests.test_no_changed_files_reports_pass \
  test_policy_gate.GateCliTests.test_json_stdout_stays_pure_when_policy_has_warnings \
  test_policy_gate.GateCliTests.test_non_positive_max_file_bytes_exits_two \
  test_policy_gate.GateCliTests.test_non_git_directory_exits_two_without_traceback \
  test_policy_gate.GateCliTests.test_include_untracked_scans_changed_and_untracked_files \
  test_policy_gate.GateCliTests.test_cli_handles_unicode_evidence
```

Result:

```text
Ran 7 tests in 7.933s

OK
```

Exit code: `0`.

#### Full suite after today's changes and after the commit

```text
py -3.11 -m unittest discover -s policy-gate -p "test_*.py" -v
```

Result:

```text
Ran 67 tests in 24.590s

OK
```

Exit code: `0`.

**Total executed: 67 tests. Passed: 67. Failed: 0.**

### 5.2 Original 60-test baseline

Yes, the original 60-test baseline still passes. The test-file diff is
additions only; no original test method was removed. The full 67-test run
contains all original methods and passed. A separate "60-only" run was not
repeated after the changes, but the complete suite that includes those tests is
green.

### 5.3 Python compilation

```text
py -3.11 -m py_compile policy-gate/policy_gate.py policy-gate/test_policy_gate.py
```

Result: exit code `0`. No syntax errors.

### 5.4 YAML validation

PyYAML parsed both configuration files successfully:

```text
policy_rules= 4
workflow_jobs= ['policy-gate']
```

This confirms that `policy-gate/policy.yaml` contains four rules and that
`.github/workflows/crypto-policy-gate.yml` still defines the `policy-gate` job.

### 5.5 Policy Gate scans

| Scan | Files scanned | Result | Exit code |
|---|---:|---|---:|
| Literal documented command, `--base origin/main --head HEAD` | 12 | PASS | `0` |
| CI-equivalent base, `--base team/main --head HEAD` | 11 | PASS | `0` |
| Post-commit scan, `--base HEAD~1 --head HEAD` | 2 | PASS | `0` |
| JSON mode, `--base team/main --head HEAD --format json` | 11 | Valid JSON list, 0 findings; `PASS` on stderr | `0` |

Note: in this local clone, `origin` points to a separate repository with an
unrelated history, so the documented `origin/main` scan also exercised the
gate's existing two-dot-diff fallback. The meaningful local CI-equivalent base
is `team/main`, which was scanned separately and passed.

### 5.6 Git diff and whitespace validation

```text
git diff --check
```

Result: exit code `0`. No whitespace errors were reported.

A secret and conflict-marker scan of the diff found no matches. The working
tree contained only the two intended tracked modifications before the commit;
no generated files, caches, ZIPs or temporary test repositories were staged.

### 5.7 Validation note

An exploratory `unittest -k` filter expression matched zero tests, so it was
not treated as evidence. The seven new tests were then invoked explicitly by
their full test IDs, and all seven passed. No test result in this report is
inferred or fabricated.

---

## 6. GitHub Contribution Details

| Item | Verified value |
|---|---|
| Branch | `member2-final-report` |
| Commit hash | `3829fc12a5ac88a5744b851aae3b18b9e9d2dd3f` |
| Short hash | `3829fc1` |
| Commit message | `Add policy gate CLI integration tests` |
| Commit author | Shivaprasad `<218438036+SHIVA25052007@users.noreply.github.com>` |
| Commit date | 2026-12-15 13:08:15 +0530 |
| Files in commit | `policy-gate/README.md`, `policy-gate/test_policy_gate.py` |
| Diff size | 2 files changed, 117 insertions, 1 deletion |
| Push status | **Success** |
| Push command | `git push team member2-final-report` |
| Push output | `56babf5..3829fc1  member2-final-report -> member2-final-report` |
| Remote repository | `https://github.com/darshanug/CryptoBOM-Guard.git` |
| Destination branch | `refs/heads/member2-final-report` |
| Remote verification | `git ls-remote team refs/heads/member2-final-report` → `3829fc12a5ac88a5744b851aae3b18b9e9d2dd3f` |
| `main` protection | `refs/heads/main` remained `f810f0978bac7e0df38b4b92f21852d5d0994626` |
| GitHub Actions | **Not verified** — no workflow run was observed or queried |
| Pull request | **Not verified** — no PR was opened as part of today's work |
| Report file | **Uncommitted and untracked**, not part of commit `3829fc1` |

The push was a fast-forward from `56babf5` to `3829fc1`. No force-push, merge,
rebase, branch creation or push to `main` was performed. After the push, the
local branch and `team/member2-final-report` both pointed to `3829fc1`.

This report was created after the push. It is intentionally uncommitted, so the
final working tree contains only the new report file as an untracked path.

---

## 7. Project Benefits

### Reliability

The gate's CLI behaviour now has regression coverage for empty diffs,
changed-only isolation, invalid numeric configuration, non-Git directories,
Unicode evidence and the union of changed and untracked files. These are the
kinds of edge cases that tend to fail silently in local use and CI.

### Security-policy enforcement confidence

The tests prove that configuration errors return exit `2` and do not masquerade
as policy violations. They also prove that JSON output remains machine-readable
when policy warnings are present, and that a pre-existing violation in an
untouched file does not create a false failure. This makes the enforcement
signal more trustworthy.

### CI/CD integration

The existing workflow already runs:

```text
python -m unittest discover -s policy-gate -p "test_*.py" -v
```

The expanded suite therefore runs automatically in the same CI job. The tests
also reinforce the documented `0` / `1` / `2` exit-code contract that CI relies
on.

### Regression prevention

Seven new tests and four strengthened assertions lock in behaviour that was
previously only implied by the implementation. Future changes to argument
parsing, Git handling, reporting or encoding will be caught by tests rather than
discovered in production.

### Maintainability

The tests use only the standard library, disposable repositories and no network
access. They are deterministic and independent of the developer's machine. The
README now explains what the end-to-end CLI tests cover, which helps the next
contributor extend them consistently.

### Developer experience

Clear error messages, no tracebacks for configuration mistakes, correct Unicode
evidence and additive untracked scanning make the gate easier to use locally
and easier to diagnose during a failed build.

---

## 8. Previous Work vs Today's Work

| Area | Before today (Policy Gate 2.0) | Added today |
|---|---|---|
| Precise algorithm matching | Implemented, including `DES` word boundaries | No production change; regression tests retain coverage |
| Literal and regex rules | Implemented and validated | No production change |
| Policy schema validation | Implemented with exit `2` on invalid policy | Added stdout-empty assertions on missing/malformed policy |
| Exit-code contract | Implemented (`0`, `1`, `2`) | Added tests for invalid `--max-file-bytes`, non-Git directories and zero-file runs |
| JSON output | Implemented with stdout JSON and stderr diagnostics | Added full schema assertions, clean-mode stderr assertion and policy-warning purity test |
| Changed-file scanning | Implemented | Added test proving unchanged violating files are ignored |
| Staged scanning | Implemented and tested | No production change |
| Untracked scanning | Implemented and tested | Added test proving changed and untracked files are scanned together |
| Path exclusions and allow-list | Implemented and tested | No production change |
| Size limit and binary skipping | Implemented and tested | Added invalid-size error-path test |
| UTF-8/BOM handling | Implemented and tested at function level | Added end-to-end Unicode CLI test |
| Automated tests | 60 passing tests | 67 passing tests: 7 new tests and 4 strengthened assertions |
| Documentation | Feature and policy documentation | Added description of end-to-end CLI test coverage |
| Production code | Policy Gate 2.0 implemented | **No changes today** |

---

## 9. Final Summary

Today's work was a test-hardening and reliability task for the CryptoBOM-Guard
Cryptographic Policy Gate. The production gate implementation was already in
place from the previous Policy Gate 2.0 work; today's contribution focused on
proving that its command-line contract behaves correctly at the boundaries that
matter most: changed-only scanning, empty diffs, JSON purity, configuration
failures, Git integration, untracked files and Unicode output.

Seven focused end-to-end tests were added and four existing tests were
strengthened. The suite grew from 60 to 67 tests, and the final full run passed
67 of 67 tests in 24.590 seconds. Python compilation, YAML parsing, whitespace
checks and multiple real Policy Gate scans all passed. The changes were committed
as `3829fc12a5ac88a5744b851aae3b18b9e9d2dd3f` with the message
`Add policy gate CLI integration tests` and pushed successfully to
`team/member2-final-report`; `main` remained untouched.

This work improves confidence in the gate as a security control without
changing its policy behaviour. It does not claim that the overall CryptoBOM-Guard
project is complete: the Rust scanner still requires its own toolchain-based
validation, GitHub Actions for this push was not observed, and no pull request
was opened for this commit. Those items remain future work and are explicitly
labelled as unverified rather than assumed.

The daily report file itself is intentionally uncommitted and untracked. It is
not part of commit `3829fc1`, and no second commit or additional push was made
for reporting.
