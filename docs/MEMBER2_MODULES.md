# Member 2 Modules

This document covers the three Member 2 modules in this repository:

- `binary-scanner`
- `policy-gate`
- `schema-validation`

Verification date: **2026-12-30**. Commands were run from the paths stated below. Rust checks used Rust/Cargo `1.100.1` in WSL/Linux. Python checks used Python `3.14.4`, PyYAML `6.0.3`, `jsonschema 4.19.2`, and `referencing 0.36.2` in WSL/Linux. The policy gate evidence runs used Windows Python `3.15.2` with PyYAML `6.0.4`.

## 1. Binary Scanner (`binary-scanner`)

### Purpose

`binary-signature-engine` is a Rust CLI that scans binary files, directories, and tar archives for cryptographic constants and OpenSSL-style symbols, then emits JSON findings. It performs byte-constant matching on binary-like files and ELF `.symtab`/`.dynsym` symbol matching for ELF files. It recognizes plain tar archives, classic Docker `<layer>/layer.tar` archives, and OCI layout archives (`index.json` plus `blobs/sha256/`).

### Required inputs

- `--input <INPUT>` (required): a file, directory, or `.tar` archive.
- `--signatures <SIGNATURES>`: path to the signature database JSON; defaults to `signatures.json` in the current directory.
  - The database is a JSON object with a required `signatures` array and an optional `symbols` array.
  - Constant entries require `id`, `algorithm`, `type`, `pattern_hex`, and `severity`; `description` is optional.
  - Symbol entries require `id`, `algorithm`, `symbol`, and `severity`.
- Optional flags: `--output <OUTPUT>`, `--max-file-size <BYTES>` (default `536870912`), `--format <array|object|cbom>`, and `--field-map <FILE>` (valid only with `--format cbom`).

### Execution commands (copied from `binary-scanner/README.md` and verified)

Run from `binary-scanner/`:

```bash
cargo build --release
cargo run -- --input /tmp/cbom-demo/sample.bin --signatures signatures.json
./target/release/binary-signature-engine --input /tmp/cbom-demo/sample.bin --signatures signatures.json
cargo run -- -i /tmp/cbom-demo/sample.bin -s signatures.json -o /tmp/cbom-demo/findings.json
cargo run -- --help
cargo run -- --input /tmp/cbom-demo/tree --signatures signatures.json
./target/release/binary-signature-engine --input /tmp/cbom-demo/extra/classic-layers.tar --signatures signatures.json
./target/release/binary-signature-engine --input /tmp/cbom-demo/image.tar --signatures signatures.json
./target/release/binary-signature-engine --input /tmp/cbom-demo/extra/symdemo --signatures signatures.json
```

Verification results:

- `cargo build --release`: exit 0; produced `target/release/binary-signature-engine`.
- Single-file `cargo run` and release-binary runs against `/tmp/cbom-demo/sample.bin`: exit 0; two findings, `AES_SBOX_63_7C_77_7B` at offset `0x10` and `SHA1_INIT_H0` at offset `0x20`.
- Short-flag `-i`/`-s`/`-o` run: exit 0; wrote two findings to `/tmp/cbom-demo/findings.json` and printed `[ok] 2 findings written to /tmp/cbom-demo/findings.json` to stderr.
- `--help`: exit 0; printed all current CLI options and defaults.
- Directory run against `/tmp/cbom-demo/tree`: exit 0; only `nested/app.bin` at offset `0x4` was reported; `clean.bin`, `empty.bin`, and text file `notes.txt` were skipped.
- Classic layer archive run against `/tmp/cbom-demo/extra/classic-layers.tar`: exit 0; reported `usr/lib/liba.so` with `layer_id: "layer_a"` and offset `0x8`.
- OCI archive scan against `/tmp/cbom-demo/image.tar`: exit 0; reported archive-relative paths with `layer_id: "1a77f6c71cf1"`. The Docker daemon was not running in this environment, so the README's Docker fixture creation commands (`docker import` and `docker save`) were not executed; `/tmp/cbom-demo/image.tar` was populated from the checked-in `samples/mock-repo/binary_fixtures/weak_image_oci.tar` for this scan verification.
- ELF symbol scan against `/tmp/cbom-demo/extra/symdemo` (a small ELF compiled locally with `MD5_Init`): exit 0; reported `OPENSSL_MD5_INIT` with evidence `symbol/import matched: MD5_Init`.

The README fixture creation block was executed to create `/tmp/cbom-demo/sample.bin`, `/tmp/cbom-demo/tree/`, and `/tmp/cbom-demo/rootfs.tar`; the classic-layers fixture block was also executed. The checked-in `signatures.json` was used for every scan.

### Output format

- Default `--format array`: pretty-printed JSON array of finding objects.
- `--format object`: `{"findings": [...]}` with no other top-level fields.
- `--format cbom`: `{"findings": [...]}` in the team common findings contract, optionally with top-level metadata from a `--field-map`.
- Each finding has `source_type`, `file_path`, `matched_signature`, `algorithm`, `severity`, `confidence`, `evidence`, and `scanner`; `layer_id` and `offset` are omitted when absent. `source_type` is `"binary"` for file/directory scans and `"container_layer"` for archive entries.
- With `--format cbom`, the built-in default mapping emits the contract fields `source`, `file`, `host`, `line`, `algorithm`, `library`, `key_size`, and `severity`, plus the scanner pass-through fields; `source` is `"binary"`, `host`/`line`/`library`/`key_size` are `null`, and severity is mapped as `info -> info`, `warning -> medium`, `high -> high`, anything else -> `unknown`. `layer_id` is preserved when present and omitted for plain files. `--field-map` is applied on top of these defaults.
- Archive-relative `file_path` values always use `/` separators on all platforms.
- Exit codes: `0` for a completed scan (including empty results and skipped unsafe archive entries/layers with warnings), `1` for runtime/input/signature/output/archive errors, `2` for CLI usage errors.

### Tests

Run from `binary-scanner/`:

```bash
cargo test
cargo fmt --all -- --check
cargo check
cargo clippy --all-targets --all-features -- -D warnings
```

Real current results:

- `cargo test`: **24 unit tests + 48 CLI tests = 72 passed, 0 failed** (exit 0).
- `cargo fmt --all -- --check`: exit 0.
- `cargo check`: exit 0.
- `cargo clippy --all-targets --all-features -- -D warnings`: exit 0.

The earlier count in `binary-scanner/README.md` (23 unit + 48 CLI = 71) predates the added forward-slash path unit test; the current suite has 72 tests.

### Known limitations

- **ELF symbols only, no PE symbol extraction:** ELF `.symtab`/`.dynsym` symbols are parsed and matched. PE files receive byte-constant scanning only; PE import/symbol table extraction is not implemented. Other object formats and unparseable files receive constant scanning only.
- **Text and empty files are skipped:** files are classified with a simple first-1024-byte heuristic; files with at most 10% non-text bytes (or empty files) are skipped before scanning.
- **OCI and decompression limits:** each OCI layer is capped at 1 GiB of decompressed bytes and 100,000 entries; total OCI entries across the archive are capped at 500,000. OCI `index.json`/manifest JSON blobs are capped at 4 MiB and manifest nesting at 8 levels. Exceeding a limit or encountering a corrupt gzip layer, missing blob, or bad `index.json` prints a warning and skips the affected layer/archive while exiting 0.
- **File size limit:** default per-file limit is **512 MiB** (`536870912` bytes), configurable with `--max-file-size`; `0` disables the limit. Files are read fully into memory, so the limit bounds per-file memory use.
- **Windows test status:** the team reports **67 Windows tests passed**; I did not run the test suite natively on Windows. Five CLI tests are gated with `#[cfg(unix)]` (72 - 5 = 67 runnable on Windows). My native Windows attempt was blocked by Application Control; cross-target `cargo check --tests --target x86_64-pc-windows-gnu` and Windows-target clippy were check-only and did not execute tests.
- **CBOM contract:** the default CBOM field mapping follows the team's findings contract (required contract fields plus scanner pass-through fields such as `layer_id`, `offset`, `matched_signature`, `confidence`, and `scanner`); team validation accepts additional fields. `source_type` is omitted from default CBOM output unless explicitly mapped.
- **Archive handling:** directory scans do not follow symlinks; unsafe tar entry paths and link targets are skipped with warnings. Plain directory scans have no entry cap, while OCI archives have the entry limits above. Matching reports only the first occurrence per signature per file, and algorithm coverage is signature-database driven, not exhaustive.

### Pending requirements

- PE import symbol extraction and Go symbol table parsing are not implemented.
- Source/AST scanning is a separate planned scanner layer and is not part of this binary scanner.
- The scanner exports findings (`--format cbom` for the common findings contract) but does not assemble a full CycloneDX CBOM document; CBOM generation and quantum-risk scoring are handled by other project modules.
- The README's Docker fixture example requires a running Docker daemon, which was unavailable for this verification run.

## 2. Policy Gate (`policy-gate`)

### Purpose

`policy_gate.py` is a lightweight Python CI/CD gate that fails when banned or deprecated cryptographic algorithms appear in changed files. It is policy-driven through `policy-gate/policy.yaml`, supports literal substring `patterns` and Python `regex` rules, per-rule and global path scoping, allow-list entries with mandatory justifications, staged-index scanning, and untracked-file scanning. It uses exit codes `0` (clean), `1` (policy violations), and `2` (configuration or git execution error).

### Required inputs

- `--policy <FILE>`: required policy file (YAML or JSON; YAML requires PyYAML). The bundled policy is `policy-gate/policy.yaml`.
- A Git repository and valid refs for changed-file mode (`--base`, `--head`); staged mode reads the Git index; `--include-untracked` adds untracked files.
- The default policy scans changed files for MD5, SHA-1, DES/3DES, and RC4, excludes documentation/detector-definition paths, and allowlists intentional fixtures/schema files.
- Python 3 with `PyYAML` for YAML policies. In this environment: Python `3.14.4` and PyYAML `6.0.3` in WSL; Python `3.15.2` and PyYAML `6.0.4` on Windows used for the evidence runs below.

### Execution commands (copied from `policy-gate/README.md` and verified)

Run from the repository root:

```bash
python policy-gate/policy_gate.py \
  --policy policy-gate/policy.yaml \
  --repo . \
  --base origin/main \
  --head HEAD
```

```bash
python policy-gate/policy_gate.py \
  --policy policy-gate/policy.yaml \
  --repo . \
  --staged
```

```bash
python policy-gate/policy_gate.py \
  --policy policy-gate/policy.yaml \
  --repo . \
  --base origin/main \
  --head HEAD \
  --include-untracked
```

```bash
python policy-gate/policy_gate.py --policy policy-gate/policy.yaml --repo . \
  --base origin/main --head HEAD --format json
```

Verification results from the repository root:

- CI/changed-file mode: exit 0; `[policy-gate] Scanning 64 changed file(s)...` and `PASS - no banned/deprecated cryptography found in changed files.`
- Staged mode (`--staged`): exit 0; `[policy-gate] No changed files detected. PASS`.
- Local working-tree mode (`--include-untracked`): exit 0; `Scanning 66 changed file(s)...` and `PASS - no banned/deprecated cryptography found in changed files.`
- JSON mode (`--format json`): exit 0; stdout was the valid JSON array `[]` (no violations), with the PASS status line on stderr.

The WSL environment has no `python` command by that name; verification exposed Python `3.14.4` through a temporary `python` symlink so the exact README command forms above were exercised.

### Output format

- Default text output: `[policy-gate] Scanning N changed file(s)...`, then either `PASS - no banned/deprecated cryptography found in changed files.` or `FAILED - N violation(s) found:` followed by per-violation blocks:
  - ` - <file>:<line> [<severity>] <algorithm>`
  - `evidence: ...`, `reason: ...`, `fix: Replace with ...`
  - ends with `Policy gate exit code: 1`.
- With no changed files, prints `[policy-gate] No changed files detected. PASS` and exits 0.
- `--format json` writes a pure JSON array to stdout; each violation object has `file`, `line`, `algorithm`, `severity`, `replacement`, `message`, and `evidence`. Violation runs exit 1; PASS/FAILED summaries go to stderr.
- Exit code `2` is used for invalid policy/configuration or git execution errors, with a diagnostic on stderr and no false pass/violation classification.

### Tests

From the repository root:

```bash
python -m unittest discover -s policy-gate -p "test_*.py" -v
```

Real current result: **68 tests passed, 0 failed** (exit 0), covering policy parsing/validation, matching precision, path scoping, allowlists, binary/oversize handling, CLI modes (changed, staged, untracked, JSON), and error paths.

### Known limitations

- **Regex rules, no AST integration:** the gate uses policy literal substring patterns and Python regular expressions over text lines; it does not parse source code and does not consume AST scanner output.
- **All severities fail:** violations fail the gate at `high`, `warning`, and `info` alike; severity is reporting metadata until a `--fail-on` threshold is added.
- **Whole-file scanning:** the gate scans the full content of each changed file, not only added lines, so touching a file can surface pre-existing violations.
- **Documentation and detector exclusions:** default policy excludes `*.md`, `docs/*`, `reports/*`, and detector-definition files (`policy-gate/policy.yaml`, `binary-scanner/signatures.json`, `binary-scanner/src/main.rs`), plus allowlisted fixtures/schema files.
- **Trusted regexes:** user-supplied regexes run through Python's `re` module with no match timeout; do not load policy files from untrusted sources.
- **Coverage is policy-driven:** the default policy covers MD5, SHA-1, DES/3DES, and RC4 only; algorithms not listed in the policy are not reported.
- **Skipped files:** binary files (NUL byte in the first 8 KiB) and files larger than `--max-file-bytes` (default 2 MiB) are skipped with a warning where applicable; path matching normalizes to POSIX paths for Windows/Linux consistency.

### Pending requirements

- A `--fail-on` severity threshold is not implemented.
- Integration with AST scanner findings is not implemented; the gate does not consume AST scanner output.
- Added-lines-only diff scanning is not implemented; the whole changed file is scanned.
- Additional algorithm coverage requires adding policy rules; the default rules are not exhaustive.
- The system Python's PEP 668 externally-managed setup means dependency installation may require a virtual environment or managed package install (`PyYAML` is needed for the bundled YAML policy).

## Policy gate evidence

These two runs were executed on **2026-12-30** in a temporary Git worktree detached at `team/main` (`ce7984f92f455bf56bfea03d52c64c8316894916`), not on `member2-final-report`. In each run, the new file `services/demo/checksum.py` was an untracked file scanned with the README's `--include-untracked` mode. The worktree was removed after the runs. The command was invoked using Windows Python `3.15.2` from the worktree root:

```bash
python policy-gate/policy_gate.py --policy policy-gate/policy.yaml --repo . --base team/main --head HEAD --include-untracked
```

### (a) Weak file: `hashlib.md5` and `hashlib.sha1` -> FAILED, exit 1

File content:

```python
# DEMO ONLY: intentionally weak, never merge
import hashlib


def weak_digests(data: bytes) -> tuple[str, str]:
    first = hashlib.md5(data).hexdigest()
    second = hashlib.sha1(data).hexdigest()
    return first, second
```

Exact output:

```text
[policy-gate] Scanning 1 changed file(s)...

[policy-gate] FAILED - 2 violation(s) found:

 - services/demo/checksum.py:6 [high] MD5
   evidence: first = hashlib.md5(data).hexdigest()
   reason:   MD5 is broken and must not be used for security purposes.
   fix:      Replace with SHA-256 or SHA-3
 - services/demo/checksum.py:7 [high] SHA1
   evidence: second = hashlib.sha1(data).hexdigest()
   reason:   SHA-1 is deprecated and vulnerable to collision attacks.
   fix:      Replace with SHA-256 or SHA-3

Policy gate exit code: 1
```

Process exit code: **1**.

### (b) Clean file: `hashlib.sha256` -> PASS, exit 0

File content:

```python
# DEMO ONLY: clean cryptographic hashing example
import hashlib


def strong_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
```

Exact output:

```text
[policy-gate] Scanning 1 changed file(s)...
[policy-gate] PASS - no banned/deprecated cryptography found in changed files.
```

Process exit code: **0**.

## 3. Schema Validation (`schema-validation`)

### Purpose

`validate_cbom.py` validates a CBOM JSON file against the official CycloneDX 1.6 or 1.7 JSON schema using bundled schema files and Python's `jsonschema` library. Validation is fully offline: the unmodified official CycloneDX schemas are checked into `schema-validation/schemas/` (1.6 files in `schemas/1.6/`, 1.7 files at the top of `schemas/`).

### Required inputs

- Positional `cbom` argument: path to a UTF-8 JSON CBOM file (UTF-8 BOM accepted).
- A CBOM `specVersion` of `"1.6"` or `"1.7"` unless overridden with `--spec-version <1.6|1.7>`.
- Python 3.10+ with `jsonschema>=4.18` and `referencing` (installed as a jsonschema dependency). Verified environment: Python `3.14.4`, `jsonschema 4.19.2`, `referencing 0.36.2`.
- The README dependency command is:

  ```bash
  python3 -m pip install "jsonschema>=4.18"
  ```

  On this system's externally managed Python, that exact command is rejected with PEP 668 (`externally-managed-environment`); the required packages were already installed, so validation ran. On PEP 668 systems, use a virtual environment or the OS package manager.

### Execution commands (copied from `schema-validation/README.md` and verified)

Run from the repository root:

```bash
python3 schema-validation/validate_cbom.py path/to/cbom.json
python3 schema-validation/validate_cbom.py --spec-version 1.6 path/to/cbom.json
```

These were verified from the repository root using a CBOM example extracted from `team/feature/cbom-engine:cbom/examples/cbom.json` (`specVersion: "1.6"`) at `/tmp/cbom-schema-example.json`:

- `python3 schema-validation/validate_cbom.py /tmp/cbom-schema-example.json` -> output `OK`, exit 0.
- `python3 schema-validation/validate_cbom.py --spec-version 1.6 /tmp/cbom-schema-example.json` -> output `OK`, exit 0.

### Output format

- Valid CBOM: prints `OK` to stdout and exits `0`.
- Schema violations: prints `INVALID: N schema error(s) in <file>:` followed by one `  <json-path>: <message>` line per error (sorted deterministically), and exits `1`.
- Missing/unreadable file, invalid UTF-8/JSON, missing or unsupported `specVersion`, unsupported `--spec-version`, or bad arguments: error message on stderr and exit `2`.

### Tests

From the repository root:

```bash
python3 -m unittest discover -s schema-validation -p "test_*.py" -v
```

Real current result: **12 tests passed, 0 failed** (exit 0), covering valid/invalid CBOMs for 1.6 and 1.7, JSON-path error output, `--spec-version` override/unsupported values, missing/unknown `specVersion` errors, missing files, broken JSON, and usage errors.

### Known limitations

- Supports only CycloneDX **1.6** and **1.7** schemas bundled in `schema-validation/schemas/`; other versions are rejected unless a supported version is selected with `--spec-version`.
- Requires third-party `jsonschema` and `referencing`; it is not a stdlib-only validator, and system Python dependency installation can be blocked by PEP 668.
- Performs JSON Schema validation only; it does not validate semantic completeness of findings, cryptographic correctness, or the team's findings-contract rules (those are handled by the team CBOM validator/processor).
- Schema files are bundled and validation does not fetch remote schemas; supporting a new schema version requires adding its schema files and updating `SCHEMA_SETS`.

### Pending requirements

- No support for CycloneDX schema versions beyond 1.6 and 1.7 is implemented.
- No standalone/dependency-free packaging of the validator or its Python dependencies is provided; environments need `jsonschema>=4.18` and `referencing`.
- Findings-contract/semantic validation for the team CBOM engine is outside this script and remains a separate validation step.
