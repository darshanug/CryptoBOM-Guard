# CryptoBOM-Guard

**Automated Cryptographic Inventory & Crypto-Agility Engine**

**Domain:** Post-Quantum Readiness & Cryptographic Governance

## Project Overview

CryptoBOM-Guard is a security-focused project designed to help organizations discover, inventory, assess, and manage cryptographic assets across software repositories, compiled binaries, container images, and live TLS endpoints.

With the growing concern of *Harvest Now, Decrypt Later* attacks, organizations need visibility into legacy cryptographic algorithms and a practical path toward Post-Quantum Cryptography (PQC) readiness. The current modules focus on **discovery and governance of existing cryptography**; they do not claim to detect or validate post-quantum implementations yet.

The project aims to automate cryptographic discovery and governance through the following key modules:

### Key Modules

- **Multi-Layer Crypto Scanner:** Rust binary signature scanning is implemented in this repository. A Tree-sitter source-code layer is implemented to detect algorithms, library imports, key sizes, and weak cryptographic practices in source files.
- **Passive TLS Fingerprinter:** A separate project module that uses Go to inspect TLS handshakes and identify negotiated cipher suites and certificate metadata.
- **CBOM Generator:** A separate project module that produces a Cryptographic Bill of Materials (CBOM) using the CycloneDX standard to represent discovered cryptographic assets.
- **Crypto-Agility Dashboard:** A separate project module that uses React and D3.js to visualize cryptographic inventory, security risks, and remediation progress.
- **Quantum Risk Scoring:** Helps identify cryptographic assets that may be vulnerable to future quantum computing threats.
- **CI/CD Policy Gate:** Checks changed files against cryptographic security policies and helps prevent the introduction of deprecated algorithms (implemented in this repository).

## Repository Layout

```text
CryptoBOM-Guard/
├── .github/workflows/        CI workflows for the policy gate and Rust scanner
├── binary-scanner/           Rust signature scanner and signature database
├── policy-gate/              Python policy gate, policy, tests and pre-commit example
├── samples/mock-repo/        Intentional weak-crypto fixtures per language
├── docs/                     CBOM schema validation notes
└── reports/                  Internship and week-by-week reports
```

## Python AST scanner

The current scanner uses Tree-sitter to inspect Python, Java, Go, and C/C++
source files. It reports detected libraries and cryptographic patterns in a
JSON report, including the file, line, algorithm, severity, and rule that
matched. It is a static-analysis aid; review findings in the context of the
application before making changes.

### Set up

```sh
cd scanner-python
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Scan a project

```sh
python ts_scanner.py path/to/source --out findings.json
```

The scanner prints a summary to the terminal and writes the detailed findings
to `findings.json`. Omit `--out findings.json` to print the JSON report to the
terminal instead.

See [scanner-python/README.md](scanner-python/README.md) for supported rules,
sample inputs, and the scanner-specific test instructions.

## Policy Gate

The policy gate blocks pull requests that introduce deprecated cryptography in
changed files. It is configured entirely through `policy-gate/policy.yaml`.

Capabilities:

- changed-file scanning for pull requests (`git diff` against the base branch)
- staged-index scanning for pre-commit hooks (`--staged`)
- untracked-file scanning for local checks (`--include-untracked`)
- literal rules plus precise regular expressions (for example, `DES` with word
  boundaries so that `DESCRIPTION` and `MODES` are not flagged)
- per-rule and global path scoping, allow-lists with mandatory justification
- fail-fast policy validation and CI-safe exit codes
  (`0` clean, `1` violation, `2` configuration/git error)
- pure JSON output for automation (`--format json`)

Run it:

```bash
python policy-gate/policy_gate.py \
  --policy policy-gate/policy.yaml \
  --repo . \
  --base origin/main \
  --head HEAD
```

Pre-commit usage:

```bash
cp policy-gate/pre-commit.example .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

See `policy-gate/README.md` for the full policy schema and matching semantics.

## Binary Scanner

The Rust scanner performs byte-constant and ELF-symbol matching against
`binary-scanner/signatures.json`. It accepts a single file, a directory, or a
`docker save` tar archive and emits findings as JSON.

```bash
cd binary-scanner
cargo run -- --input <file-or-directory> --signatures signatures.json
cargo test
```

A Rust toolchain is required to build and test this module. Current coverage is
signature-based (AES/SHA/RSA/DES constants and ELF crypto symbols); PE import
symbol extraction and source/AST scanning are not implemented in this scanner.

Scanner behaviour:

- Byte signatures report the first matching offset per signature per scanned
  file; empty or malformed `pattern_hex` entries are skipped without aborting
  the scan, and empty ELF symbol patterns never match.
- Empty files and text-like files (fewer than roughly 10% non-text bytes in the
  first 1024 bytes) are skipped. A missing `--input` path, an invalid signature
  database, or an unreadable tar archive exits non-zero with an error on stderr;
  unreadable files encountered during a file or directory scan are skipped with
  a warning.
- Archive entries whose paths would escape the extraction directory (for
  example `../` entries in an outer tar or in a nested `layer.tar`) are skipped
  with a warning instead of being written outside the scanner's temporary
  directory.
- The scanner exits `0` when a scan completes, even when findings are reported.

Automated tests live in `binary-scanner/src/main.rs` (unit tests for signature
matching, database loading, file handling, and ELF symbol detection) and
`binary-scanner/tests/cli.rs` (end-to-end CLI tests for JSON output, exit codes,
directory scanning, and tar/layer archives). Tests use isolated temporary
fixtures and require no network access or external tools.

Validation commands (run from `binary-scanner/`):

```bash
cargo fmt --all -- --check
cargo test
cargo check
cargo clippy --all-targets --all-features -- -D warnings
```

GitHub Actions runs these four Rust checks on `ubuntu-latest` through the
dedicated **Rust Binary Scanner** workflow
(`.github/workflows/rust-binary-scanner.yml`), independently of the Python
Policy Gate workflow. It runs on pushes to `member2-final-report`, on pull
requests targeting `main` or `master`, and on manual dispatch
(`workflow_dispatch`). Results are available in the repository's **Actions**
tab.

## Running the Tests

Policy gate (Python 3.9+, PyYAML recommended for YAML policies):

```bash
python -m unittest discover -s policy-gate -p "test_*.py" -v
```

Binary scanner (Rust):

```bash
cd binary-scanner
cargo test
```

The Crypto Policy Gate workflow runs the policy-gate unit tests and then the
gate itself on the pull request diff. The Rust Binary Scanner workflow is
independent and runs the four Rust checks listed above.

## Current Capabilities

- Scan Python, Java, Go and C/C++ source using Tree-sitter
- Calculate initial quantum exposure scores for AST findings

- Detect MD5, SHA-1, DES/3DES and RC4 usage in changed source files
- Detect AES, SHA-1, SHA-256, RSA and DES constants plus common crypto symbols in binaries
- Scan `docker save` layer archives for crypto signatures
- Enforce policy exceptions through a documented allow-list
- Provide evidence and remediation guidance for every finding
- Validate the policy itself before evaluating code

## Known Limitations

- Algorithm coverage is policy/ signature driven, not exhaustive.
- The binary scanner does not yet parse PE import tables or Go symbol tables.
- The policy gate scans whole files, so a touched file may surface pre-existing
  violations; it does not analyse only added lines.
- Initial quantum-risk scoring is available for AST findings.
  Extended binary and TLS scoring is pending integration.
- TLS, CBOM and dashboard modules are undergoing final integration.

## Week 2 Documentation

- `reports/GITHUB_HISTORY_AUDIT.md` - repository and contribution audit
- `reports/WEEK_2_PROGRESS_REPORT.md` - Week 2 technical progress report
- `reports/WEEK_2_TEST_REPORT.md` - tests executed and their results

## Project Goal

To improve cryptographic visibility, strengthen security governance, support
Post-Quantum Cryptography migration planning, and help organizations move toward
crypto-agile infrastructure.
