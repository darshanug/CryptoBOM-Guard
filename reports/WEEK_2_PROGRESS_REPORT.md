# CryptoBOM-Guard - Week 2 Progress Report

**Member:** Member 2
**Role:** Post-Quantum Cryptographic Readiness and Cryptographic Governance
**Reporting period:** Week 2 (work performed 2026-12-14)
**Repository:** https://github.com/darshanug/CryptoBOM-Guard
**Working branch:** `member2-final-report`
**Base commit:** `ed2f3ec` (Week 1 tip)

---

## 1. Project Introduction

CryptoBOM-Guard is an automated cryptographic inventory and crypto-agility
engine. It is intended to help organisations discover where cryptography is used,
classify the algorithms in use, and enforce cryptographic governance across source
code, binaries, container images and TLS endpoints.

The project is driven by two related problems. First, most organisations do not
have a reliable inventory of their cryptographic assets, so migration work starts
from incomplete data. Second, the industry must prepare for post-quantum
cryptography (PQC) while still carrying large amounts of legacy cryptography.
The "harvest now, decrypt later" threat makes that preparation time-sensitive:
data encrypted today with quantum-vulnerable key exchange can be stored and
decrypted later.

CryptoBOM-Guard addresses these problems with a set of cooperating modules:

- a Rust binary signature scanner;
- a Python CI/CD cryptographic policy gate;
- a passive TLS fingerprinter;
- a CycloneDX CBOM generator;
- a crypto-agility dashboard and quantum-risk scoring component.

This report covers the Member 2 contribution to the policy-gate module. The
current code base performs **discovery and governance of existing cryptography**;
it does not yet implement PQC detection or quantum-risk scoring, and this report
does not claim those capabilities.

## 2. Project Objectives

The project objectives relevant to Member 2 are:

1. Detect deprecated or broken cryptographic algorithms in software changes.
2. Provide reproducible, machine-readable evidence for governance decisions.
3. Prevent regressions in CI/CD rather than relying on manual review.
4. Keep the detection policy explicit, reviewable and version-controlled.
5. Support a practical migration path by identifying weak algorithms and
   recommending replacements.
6. Lay the governance groundwork for later PQC migration planning.

## 3. Week 1 Work Already Completed

Week 1 work is recorded in git history between 2026-12-09 and 2026-12-11 and was
merged into `team/main` through pull requests #2, #6, #8, #9 and #10. It was not
re-done in Week 2.

| Commit | Pull request | Work |
|---|---|---|
| `1d07dcc` | #2 | Member 2 final internship report (`reports/Member2_CryptoBOM_Guard_Final_Report.docx`) |
| `f672643` | #6 | Rust binary signature scanner (`binary-scanner/`), Python policy gate, policy configuration, signature database, GitHub Actions workflow, five mock-repository fixtures, schema validation notes |
| `91ffe2c` | #8 | Policy gate scanning fix: skip detector-definition files and normalise paths |
| `d25c5c3` | #9 | Project overview added to the root `README.md` |
| `17c7cd5` | #10 | First automated policy gate test suite (5 tests) |
| `ed2f3ec` | #10 | Allow-list entries for intentional test fixtures |

Verified deliverables from Week 1:

- `binary-scanner/src/main.rs` (345 lines), `Cargo.toml`, `signatures.json`
  containing 5 byte signatures and 4 ELF symbol signatures.
- `policy-gate/policy_gate.py` with changed-file scanning, allow-list support and
  text/JSON output.
- `policy-gate/policy.yaml` with MD5, SHA-1, DES and RC4 rules.
- `.github/workflows/crypto-policy-gate.yml` running on pull requests.
- Five intentional weak-crypto fixtures (Python, C++, Java, Go, TLS config).
- `docs/SCHEMA_VALIDATION_REPORT.md` (template; real CycloneDX evidence still
  outstanding).
- A pre-commit hook example.

## 4. Week 2 Work Completed

Week 2 focused on a single, evidence-driven improvement: making the policy gate
accurate, fail-safe and usable before a commit, without changing its public
purpose or breaking Week 1 behaviour.

Completed work:

1. Audited the repository, branch, remotes and merged history; confirmed no
   uncommitted or unmerged Member 2 work (`reports/GITHUB_HISTORY_AUDIT.md`).
2. Reproduced five defects in the Week 1 gate: a `DES` substring false positive,
   broken JSON output, wrong exit codes and tracebacks for policy errors, a
   Windows console crash on BOM evidence, and an ineffective pre-commit example.
3. Implemented precise literal + regex matching with compiled, validated rules.
4. Added full policy schema validation with actionable error messages.
5. Added configurable path scoping and documentation exclusions.
6. Added index-based `--staged` scanning and optional `--include-untracked`
   scanning.
7. Hardened file handling (BOM, invalid UTF-8, binary detection, 2 MiB limit) and
   stdout/stderr encoding.
8. Made JSON output machine-readable and kept human summaries on stderr.
9. Expanded the test suite from 5 to 60 tests and ran them successfully.
10. Hardened the CI workflow: least-privilege permissions, base-branch resolution
    for manual runs, and a unit-test step before the gate.
11. Rewrote the pre-commit example to scan the index.
12. Updated the policy-gate README and root README with accurate capabilities,
    commands and limitations.

## 5. New Technical Improvement

**Policy Gate 2.0 - precision matching and fail-safe policy validation.**

The Week 1 gate matched plain substrings against every line. That design is easy
to understand but unsuitable as a blocking control for short algorithm names.
The word `DES` appears inside `DESCRIPTION`, `MODES` and `NODES`, so documentation
and ordinary identifiers were reported as cryptography. At the same time, a
malformed policy crashed the process with exit code `1`, which CI interprets as
"violations found", and `--format json` produced output that no tool could parse.
A security gate that cries wolf and fails ambiguously is quickly disabled by
development teams, so accuracy and fail-safe behaviour are not cosmetic.

The improvement introduces:

- **Two matching primitives:** backward-compatible literal `patterns` and
  validated `regex` rules, compiled once at startup.
- **Precise short-name detection:** the default `DES` rule uses word boundaries,
  so `DES`, `DES/ECB`, `DES_encrypt`, `3DES`, `DESede` and `TripleDES` are caught
  while `DESCRIPTION` and `MODES` are not.
- **A typed policy model:** `Policy`, `Rule` and `AllowlistEntry` dataclasses with
  validation before any file is scanned.
- **A real configuration-error contract:** exit code `2`, never mixed with a
  violation.
- **Index-based pre-commit scanning:** `--staged` reads the exact blobs that will
  be committed.
- **Path scoping:** global `exclude_paths`, per-rule `paths` and
  `exclude_paths`, so documentation and vendor code can be handled deliberately.
- **Deterministic reporting:** one finding per file/line/rule, sorted, with
  severity, evidence and remediation.

## 6. Implementation Details

### 6.1 Policy layer

`load_policy()` reads YAML (via PyYAML) or JSON, strips a UTF-8 BOM and raises
`PolicyError` for unreadable, empty or syntactically invalid files.
`parse_policy()` validates the document:

- top level must be a mapping and must contain `banned_algorithms`;
- every rule needs a non-empty `id` and at least one `patterns` or `regex` entry;
- ids are unique case-insensitively;
- severity is one of `high`, `warning`, `info`;
- regexes are compiled and invalid expressions are rejected with the rule id;
- allow-list entries require `file`, `algorithm` and `justification`;
- unknown keys produce warnings rather than silent typos.

### 6.2 Matching engine

`scan_text()` applies each rule to each line:

1. skip files excluded by built-in detector paths or the global `exclude_paths`;
2. skip rules whose `paths`/`exclude_paths` do not apply;
3. skip an allow-listed file/algorithm pair once per rule;
4. test literal patterns first, then compiled regexes;
5. emit at most one violation per file, line and rule;
6. sort by file, line and algorithm.

Literal patterns remain case-sensitive, exactly as in Week 1, and are never
interpreted as regex. Regex authors can use inline flags such as `(?i)`. The
matching engine is independent of git and the filesystem, which makes it directly
unit-testable.

### 6.3 Input and file handling

`scan_bytes()` and `scan_file()` share the same safeguards:

- skip files with a NUL byte in the first 8 KiB (binary);
- skip files larger than `--max-file-bytes` (default 2 MiB) with a warning;
- decode as UTF-8 with BOM stripping and replacement for invalid sequences;
- truncate evidence to 200 characters;
- never raise on an unreadable file; warn and continue.

`_normalize_path()` converts Windows separators and removes only a leading `./`.
An early implementation used `lstrip("./")`, which also removed the dot from
`.github/...`; this was found during testing and fixed, with a regression test.

### 6.4 Git integration

- PR mode: `git diff --name-only --diff-filter=ACMR <base>...<head>`, with a
  two-dot fallback for unrelated histories.
- Pre-commit mode: `git diff --cached --name-only --diff-filter=ACMR`, with file
  content read from the index via `git cat-file blob :<path>`.
- Optional untracked mode: `git ls-files --others --exclude-standard`.
- Base/head refs are verified before scanning; a missing ref is a configuration
  error (exit `2`).
- Deleted files are excluded by `--diff-filter=ACMR`.

### 6.5 Output contract

- Text mode preserves the Week 1 report format (file, line, severity, algorithm,
  evidence, reason, fix).
- JSON mode writes only a JSON array to stdout; all diagnostics go to stderr.
- Exit codes: `0` clean, `1` violation, `2` configuration/git error.
- Windows stdout/stderr are reconfigured to UTF-8 with replacement so a BOM or
  non-ASCII evidence line cannot crash reporting.

### 6.6 Default policy changes

The policy still covers MD5, SHA-1, DES/3DES and RC4. Only the matching
representation changed:

- `DES` now uses a word-boundary regex plus explicit API literals
  (`EVP_des_cbc`, `des_cbc`, `des_ede3`, `des3`);
- global exclusions cover Markdown documentation, `docs/`, `reports/` and the
  three detector-definition files;
- allow-list entries were added for the policy gate's own tests.

No detection capability was removed. With the allow-list temporarily removed in
memory, all five Week 1 fixtures were still detected (MD5/SHA1 in the four source
fixtures and DES/MD5/RC4 in the TLS fixture).

## 7. Technologies and Programming Languages Used

| Technology | Use in this contribution |
|---|---|
| Python 3.11 | Policy gate, validation, CLI, tests |
| PyYAML 6.0.3 | Policy parsing |
| Git 2.55 | History audit, diff/index integration, delivery |
| GitHub Actions | CI workflow (Python 3.11, PyYAML, unit tests, gate) |
| YAML | Policy and workflow configuration |
| JSON | Machine-readable findings and policy input |
| Markdown | Reports and documentation |
| PowerShell (Windows) | Local execution and validation |

No new third-party Python dependency was introduced; PyYAML was already installed
by the Week 1 workflow. The Rust scanner was not modified and no Rust dependency
was added.

## 8. Files Created or Modified

### Created

| File | Purpose |
|---|---|
| `reports/GITHUB_HISTORY_AUDIT.md` | Phase 1 audit of history, branch, remotes, merged PRs, risks and task selection |
| `reports/WEEK_2_TEST_REPORT.md` | Commands, actual results, errors, fixes and limitations |
| `reports/WEEK_2_PROGRESS_REPORT.md` | This report |

### Modified

| File | Change |
|---|---|
| `policy-gate/policy_gate.py` | Typed policy model, validation, regex matching, path scoping, staged/untracked modes, exit codes, JSON purity, encoding and size handling |
| `policy-gate/policy.yaml` | Word-boundary DES regex, documentation/detector exclusions, test allow-list entries |
| `policy-gate/test_policy_gate.py` | Expanded from 5 to 60 regression and CLI tests |
| `policy-gate/README.md` | Policy schema, matching semantics, exit codes, validation, limitations |
| `policy-gate/pre-commit.example` | Correct shebang and `--staged` index scanning |
| `.github/workflows/crypto-policy-gate.yml` | Unit-test step, read-only permissions, manual-run base resolution |
| `README.md` | Clean project overview, repository layout, run/test instructions, capabilities and limitations |

Not modified: `binary-scanner/` (Rust), `samples/`, `docs/`, the Week 1 DOCX
report, and all git history.

## 9. Testing and Validation Results

Full details are in `reports/WEEK_2_TEST_REPORT.md`. Summary of actual results:

| Validation | Result |
|---|---|
| Week 1 suite before changes | 5 tests, OK |
| Week 2 suite after changes | **60 tests, OK** (`Ran 60 tests in 17.191s`) |
| Same suite in a disposable clone | **60 tests, OK** |
| Python bytecode compilation | exit `0` |
| Policy YAML load | 4 rules, 6 global excludes, no warnings |
| Workflow YAML parse | valid, job `policy-gate` present |
| Gate on the real 8-file Week 2 diff | PASS, exit `0` |
| Prose containing `DESCRIBES the MODES` | PASS, exit `0` (baseline: false positive) |
| Real `DES.new(...)` usage | FAIL, exit `1` with file/line evidence |
| JSON output | valid JSON array, one object, summary on stderr |
| Malformed policy | exit `2`, no traceback |
| Week 1 fixtures (allow-list removed in memory) | MD5, SHA1, DES, RC4 still detected |

Not executed, and therefore not claimed:

- `cargo check` / `cargo test`: no Rust toolchain in the environment and no Rust
  files changed this week.
- A live GitHub Actions run: requires the push/PR; the workflow was parsed and its
  exact commands were executed locally.
- CycloneDX schema validation: still a Week 1 placeholder and out of scope here.

## 10. Challenges and Solutions

| Challenge | Risk | Solution |
|---|---|---|
| False positives on short names | Developers disable the gate | Regex rules with word boundaries; literal matching kept for precise API names |
| Tightening detection could lose true positives | Weak crypto slips through | Regression tests for `DES`, `DES/ECB`, `DES_encrypt`, `3DES`, `DESede`, `TripleDES`, `EVP_des_cbc`; fixture verification |
| Changing policy semantics could break Week 1 | Regression | `patterns` remains literal and case-sensitive; regex is additive |
| Config errors looked like violations | CI reports the wrong failure | Dedicated `GateError`/`PolicyError`, exit code `2`, no traceback |
| JSON mode was unusable | No automation possible | Pure JSON on stdout, summaries on stderr |
| Windows console crashed on BOM | Local pre-commit unreliable | UTF-8 stdio reconfiguration and `utf-8-sig` decoding |
| Pre-commit hook scanned the wrong content | False sense of security | `--staged` reads index blobs; hook example rewritten |
| Path normalisation truncated `.github/` | Exclusions/allow-lists could misbehave | Explicit `./` removal; regression test |
| No Rust toolchain available | Cannot verify Rust changes | Did not touch Rust; documented and deferred to Week 3 |
| Branch already fully merged | Risk of duplicating Week 1 work | Audit first; selected only unimplemented, reproduced defects |

## 11. Security Relevance

The policy gate is a preventive control in the software development lifecycle.
Its security value depends on three properties that this work directly improves:

1. **Accuracy.** A gate that flags `DESCRIPTION` as DES trains reviewers to ignore
   it. Word-boundary regexes reduce false positives while retaining real detection.
2. **Fail-closed configuration.** A broken policy now stops the pipeline with
   exit `2`. It can no longer be mistaken for either a pass or a code violation.
3. **Timing.** `--staged` checks the exact content being committed, not the
   previous commit. This moves detection to the earliest possible point and makes
   the documented pre-commit control real rather than aspirational.

Additional governance benefits:

- Every finding carries the rule, severity, evidence, reason and replacement, so
  the report is usable in review and audit.
- Allow-lists require a written justification and are explicit in version control.
- Documentation exclusions are deliberate and reviewable, avoiding "policy
  theatre" where migration documents cannot be merged.
- Deterministic, deduplicated output makes CI results reproducible.

Scope honesty: this is a policy/signature gate, not a vulnerability scanner. It
does not prove the absence of weak cryptography, does not perform deep data-flow
analysis, and does not evaluate key sizes or protocol configuration yet.

## 12. Contribution to Post-Quantum Readiness

PQC migration is a governance problem as much as a cryptographic one. An
organisation cannot plan a migration without an inventory it trusts, and it cannot
enforce a migration without controls that developers accept.

This contribution supports PQC readiness in four concrete ways:

1. **Trustworthy signals.** Reducing false positives makes cryptographic findings
   credible enough to drive remediation work.
2. **Enforced deprecation.** MD5, SHA-1, DES/3DES and RC4 are blocked at change
   time, preventing new cryptographic debt while PQC migration is planned.
3. **Auditability.** Policy, evidence and justifications are version-controlled,
   which is necessary for governance and future migration reporting.
4. **Agility.** Path scoping and a validated, declarative policy make it practical
   to add quantum-vulnerable algorithm classes (for example RSA/ECC key transport)
   as advisory rules in a later iteration.

The gate does **not** detect post-quantum algorithms, measure quantum risk or
certify PQC compliance. Those capabilities remain future work. What Week 2
contributes is the reliable enforcement layer that such capabilities will need.

## 13. GitHub Branch and Commit Details

| Item | Value |
|---|---|
| Repository | `https://github.com/darshanug/CryptoBOM-Guard` |
| Remote alias | `team` |
| Branch | `member2-final-report` |
| Base commit | `ed2f3ec81ee0aba387a2ad768f481fbade43eb3a` |
| Remote branch state before push | `ed2f3ec` (identical to local base, no divergence) |
| Push refspec | `HEAD:refs/heads/member2-final-report` |
| Commit message | `Harden policy gate: precise matching, validation and staged scanning` |
| Commit SHA | Created after this report was written; recorded by `git log` and in the final delivery summary |

Safety properties observed: no new branch, no rebase, no merge, no force push, no
reset, no push to `main`, explicit staging only. The branch is an ancestor of
`team/main`; the new commits are a normal fast-forward extension of it.

## 14. Remaining Tasks

1. Install a Rust toolchain and run `cargo check` / `cargo test` for the binary
   scanner; add PE import-table and container-layer tests.
2. Observe the first GitHub Actions run for this branch and record the result.
3. Add advisory rules for quantum-vulnerable public-key algorithms (RSA, ECDSA,
   DH) and a `--fail-on` severity threshold so they warn before they block.
4. Add allow-list review metadata (owner, expiry) to prevent permanent exceptions.
5. Replace the placeholder CycloneDX validation report with real CLI evidence.
6. Add a CI matrix (Python 3.11/3.12) and a Windows job to keep the cross-platform
   guarantees honest.
7. Consider changed-line-only scanning to avoid surfacing pre-existing violations
   in touched files, if contributor feedback shows it is a problem.
8. Benchmark the gate on a large diff (regex compilation is already one-time, but
   real-world numbers would be useful).

## 15. Week 3 Development Plan

Proposed Week 3 scope, in priority order:

1. **Rust scanner reliability:** add PE import symbol extraction, validate the
   signature database at load time (reject invalid hex/duplicate ids), make tar
   layer extraction cleanup-safe, and add integration tests with crafted binaries.
2. **PQC governance rules:** add a separate advisory rule set for RSA/ECDSA/DH
   with `--fail-on` support, so migration warnings do not initially block builds.
3. **CBOM integration:** emit gate findings in a shape that can feed the CycloneDX
   CBOM generator, with a stable schema version.
4. **CI hardening:** Windows + Ubuntu matrix, a real policy-gate run on a pull
   request, and artifact upload of JSON findings.
5. **Documentation evidence:** record a genuine CycloneDX schema validation run.

Success criteria: `cargo test` green with new scanner tests, the gate green on a
real PR, an advisory PQC rule demonstrated without blocking, and CI results
recorded in the Week 3 report.

---

**Evidence index**

- `reports/GITHUB_HISTORY_AUDIT.md` - history, branch and remote verification
- `reports/WEEK_2_TEST_REPORT.md` - executed commands and actual outputs
- `policy-gate/test_policy_gate.py` - 60 automated tests
- `.github/workflows/crypto-policy-gate.yml` - CI definition


