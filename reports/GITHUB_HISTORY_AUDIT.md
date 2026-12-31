# GitHub History Audit - CryptoBOM-Guard (Member 2, Week 2)

- **Audit date:** 2026-12-14
- **Repository:** https://github.com/darshanug/CryptoBOM-Guard
- **Local working copy:** `C:\Users\HP\Downloads\Intership infocat\CryptoBOM-Guard-Member2-Code`
- **Role:** Member 2 - Post-Quantum Cryptographic Readiness and Cryptographic Governance
- **Method:** read-only inspection of git metadata before any source edit. The
  remote was fetched with `git fetch team --prune --no-tags`; no branch, commit or
  file was modified during the audit.

## 1. Safety verification

| Check | Command | Result |
|---|---|---|
| Repository detected | `git rev-parse --show-toplevel` | `C:/Users/HP/Downloads/Intership infocat/CryptoBOM-Guard-Member2-Code` |
| Current branch | `git branch --show-current` | `member2-final-report` (expected branch) |
| Working tree | `git status --porcelain=v1 -b` | clean, no staged/unstaged/untracked changes |
| Tracking branch | `git branch -vv` | `member2-final-report ed2f3ec [team/member2-final-report]` |
| Remote alias | `git remote -v` | `team` -> `https://github.com/darshanug/CryptoBOM-Guard.git` |
| Fetch | `git fetch team --prune --no-tags` | succeeded; `team/main` advanced `4e048c2..f810f09` |
| Local vs remote branch | `git rev-parse HEAD team/member2-final-report` | both `ed2f3ec81ee0aba387a2ad768f481fbade43eb3a` |
| Merge conflicts | - | none |
| Suspicious state | - | none; no rebase, merge, bisect or stash in progress |

The audit did **not** switch branches, reset, clean, stage or push anything.

## 2. Repository and remote topology

```text
origin  https://github.com/SHIVA25052007/CryptoBOM-Guard-Team.git (fetch/push)
team    https://github.com/darshanug/CryptoBOM-Guard.git          (fetch/push)
```

`origin` is a separate team repository; `main` tracks `origin/main` at
`67366bf`. The submission repository for Member 2 work is `team`, and the working
branch tracks `team/member2-final-report`. All delivery commands must therefore
name `team` explicitly. Pushing to `origin` would not update the submitted
repository.

## 3. Branch state and comparison with `team/main`

| Ref | SHA | Meaning |
|---|---|---|
| `HEAD` / `member2-final-report` / `team/member2-final-report` | `ed2f3ec` | Week 1 work, fully pushed |
| `team/main` | `f810f09` | latest main after other members' merges |

Command results:

```text
$ git log team/main..HEAD
(no output)

$ git log HEAD..team/main
f810f09 Merge pull request #10 from darshanug/member2-final-report
bc4e4ec Merge pull request #9 from darshanug/member2-final-report
c8aaa68 Merge pull request #8 from darshanug/member2-final-report
4e048c2 Merge pull request #6 from darshanug/member2-final-report
5446767 Merge pull request #2 from darshanug/member2-final-report

$ git diff team/main...HEAD --stat
(no output)

$ git merge-base --is-ancestor HEAD team/main
exit code 0 (HEAD is an ancestor of team/main)
```

**Interpretation:** every Member 2 commit currently on the branch is already
merged into `team/main` through pull requests #2, #6, #8, #9 and #10. The branch
is an ancestor of main, has no divergence from its own remote, and has no
outstanding unmerged work. The five merge commits in `HEAD..team/main` are the
only difference, and they contain the branch's own history.

This means Week 2 must add genuinely new work. Re-committing or re-implementing
Week 1 functionality would create duplicate history and is out of scope.

## 4. Previous contributions verified at HEAD

| Commit | Date (git) | Pull request | Contribution | Present at HEAD |
|---|---|---|---|---|
| `78e8466` | 2026-12-04 | initial | Repository initial commit | yes |
| `1d07dcc` | 2026-12-09 | #2 | Member 2 final internship report (`reports/Member2_CryptoBOM_Guard_Final_Report.docx`) | yes |
| `f672643` | 2026-12-10 | #6 | Member 2 implementation: Rust binary scanner, Python policy gate, policy and signatures, GitHub Actions workflow, mock repository samples, schema-validation notes | yes |
| `91ffe2c` | 2026-12-10 | #8 | Policy gate scanning fix (skip detector-definition files, path normalisation) | yes |
| `d25c5c3` | 2026-12-10 | #9 | Project overview added to `README.md` | yes |
| `17c7cd5` | 2026-12-11 | #10 | Automated policy gate unit tests (5 tests) | yes |
| `ed2f3ec` | 2026-12-11 | #10 | Policy allow-list entries for intentional test fixtures | yes |

Verification of the known contribution list against the actual tree:

| Claimed work | Evidence in repository | Status |
|---|---|---|
| Rust binary scanner | `binary-scanner/src/main.rs` (345 lines), `Cargo.toml`, `signatures.json` (5 byte signatures, 4 symbol signatures) | present |
| Python cryptographic policy gate | `policy-gate/policy_gate.py`, `policy.yaml` (4 rules), `pre-commit.example` | present |
| Cryptographic signatures and policy configuration | `binary-scanner/signatures.json`, `policy-gate/policy.yaml` | present |
| GitHub Actions workflow | `.github/workflows/crypto-policy-gate.yml` | present |
| Mock repository samples | 5 intentional weak-crypto fixtures: Python, C++, Java, Go, TLS config | present |
| Schema validation documentation | `docs/SCHEMA_VALIDATION_REPORT.md` | present, but placeholder rows (`YYYY-MM-DD`) - not real validation evidence |
| Policy gate fixture improvements | 6 allow-list entries in `policy.yaml` | present |
| README updates | project overview and module descriptions | present |

The scanner and gate were not re-run as part of the audit itself; they were
executed during Week 2 validation and the results are recorded in
`reports/WEEK_2_TEST_REPORT.md`.

## 5. Current outstanding changes

At audit start: **none**. `git status --porcelain=v1` produced no output.
There were no stashes, no untracked files and no uncommitted user work that could
be endangered by later staging.

## 6. Repository observations and risks

1. **Two remotes with different owners.** `main` tracks `origin/main`, a different
   repository, while the submission branch tracks `team`. Every push must be
   addressed to `team` and to `refs/heads/member2-final-report`. No push to either
   repository's `main` is permitted.
2. **Remote branch cleanup.** The fetch pruned a stale remote branch
   `team/revert-6-member2-final-report`. Its tip commit was
   `9b2b561 Revert "Add Member 2 CryptoBOM Guard implementation"`, which is **not**
   an ancestor of `team/main` (`git merge-base --is-ancestor` returned 1). The
   revert was never merged, so it does not affect the submitted code.
3. **Branch is behind main by merge commits only.** This is normal for a merged
   feature branch. It does not indicate lost work, and no rebase or merge is
   needed.
4. **Windows line endings.** `core.autocrlf=true` is configured locally; git will
   normalise committed text. Cross-platform path handling in the gate was checked
   explicitly during Week 2.
5. **Documentation placeholder.** The schema validation report still contains
   template dates and example rows. It should not be cited as completed
   validation until real CycloneDX CLI output is attached (Week 3 task).

## 7. Duplicate-work risks

| Potential duplicate | Risk | Mitigation taken |
|---|---|---|
| Re-implementing the Rust scanner | High - already complete for its documented scope | Left untouched; no Rust changes in Week 2 |
| Re-adding policy gate unit tests | High - 5 tests already exist | Extended the existing suite instead of replacing it |
| Re-fixing detector-file exclusions | High - fixed in `91ffe2c` | Kept the fix and made it configurable, not reverted |
| Re-writing the README overview | Medium - added in `d25c5c3` | Preserved all existing content; added run/test/limitations sections only |
| Adding a new workflow | Medium - workflow already exists | Hardened the existing workflow with test execution and base-ref resolution |
| Changing policy rules without tests | Medium | Every rule change is covered by new regression tests |

## 8. Baseline defects found before implementation

These were reproduced against the unmodified Week 1 code and are the evidence
used to select the Week 2 task.

### 8.1 False positive on ordinary words containing "DES"

`policy-gate/policy.yaml` used the literal pattern `"DES"`, which is a plain
substring match. A documentation/comment line:

```text
// DESCRIBES the MODES of operation for the module
```

was reported as a `DES` violation. The same applies to `NODES`, `MODES`,
`DESCRIPTION` and similar identifiers. This is a genuine false positive that can
block a pull request for prose, not cryptography.

### 8.2 Broken JSON output

Running with `--format json` printed a human-readable line before the JSON array
and the violation summary after it. The resulting stdout is not valid JSON and
cannot be consumed by automation.

### 8.3 Wrong exit code and traceback for policy errors

- Malformed YAML (`banned_algorithms: [`) produced a Python traceback and exit
  code `1`, which CI interprets as "violations found" instead of "gate is broken".
- An empty policy file produced `AttributeError: 'NoneType' object has no
  attribute 'get'` and exit code `1`.
- The README documented exit code `2` for configuration errors, but the code never
  implemented that contract.

### 8.4 Windows console crash while reporting

Evidence containing a UTF-8 BOM caused
`UnicodeEncodeError: 'charmap' codec can't encode character '\ufeff'` on a
Windows console. The violation report crashed halfway through, so the local
pre-commit experience was unreliable even though the detection itself worked.

### 8.5 Ineffective pre-commit example

The example hook ran a diff against `origin/main..HEAD`. Before a commit, the
staged content is not in `HEAD`, so the hook scanned the previous commit instead
of the change being committed. New and partially staged files were not checked.

## 9. Recommended Week 2 development task

**Selected: policy gate accuracy, validation and CI reliability.**

Scope:

1. precise regex matching for short algorithm names (eliminate the `DES` false
   positive without losing real `DES`/`3DES` detection);
2. policy schema validation with a distinct configuration-error exit code (`2`);
3. correct, machine-readable JSON output;
4. index-based staged scanning for a working pre-commit hook;
5. configurable path scoping/exclusions, including documentation;
6. file-size and encoding hardening;
7. a regression suite covering normal, abnormal and edge-case inputs;
8. CI running the gate's own tests before evaluating a pull request.

Why not the Rust scanner this week:

- The scanner has no uncommitted work and its last change predates the current
  branch tip.
- No Rust toolchain (`cargo`, `rustc`) is installed in this environment. A Rust
  change could not be compiled or tested, and reporting untested Rust code as
  verified would be dishonest. The scanner is therefore a Week 3 candidate once
  a toolchain is available.

Why this is not duplicate work:

- Week 1 added a basic gate and five tests; it did not implement regex matching,
  policy validation, JSON correctness, staged scanning, size limits or the
  documented exit-code contract.
- The defects above were reproduced, not assumed.

## 10. Safety constraints for the implementation

- Work only on `member2-final-report`.
- Do not create branches, rebase, merge, force-push or reset.
- Stage explicit files only; never `git add .`.
- Do not push to `main` or to `origin`.
- Do not modify the Week 1 report, samples or Rust scanner unless required by the
  selected task (none of them were required).
- Stop and report if `team/member2-final-report` differs from local `HEAD` or if
  the remote advances unexpectedly.
