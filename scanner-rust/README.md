# CryptoBOM-Guard Native Rust AST Scanner (`scanner-rust`)

Native Rust + Tree-sitter AST scanner supporting **Python**, **Java**, **Go**, and **C/C++** cryptographic inventory, weak algorithm detection, key-size extraction, and scan-completeness tracking.

`scanner-rust` does **not** invoke Python. It emits the same common findings JSON contract as `scanner-python/ts_scanner.py` so the existing Python risk engine (`scanner-python/risk_scoring.py`), CBOM engine (`cbom/cbom_engine.py`), CycloneDX 1.6 validators, and policy gate (`policy-gate/policy_gate.py`) consume it directly.

`scanner-python/` is retained as the reference and compatibility implementation, and `scanner-python/risk_scoring.py` remains the risk-scoring engine (`cryptobom-risk-v2`).

## Dependencies (Pinned in `Cargo.lock`)

- `tree-sitter 0.25.10`
- `tree-sitter-python 0.25.0`
- `tree-sitter-java 0.23.5`
- `tree-sitter-go 0.25.0`
- `tree-sitter-cpp 0.23.4`
- `regex 1.13.2`, `serde 1.0.230`, `serde_json 1.0.158`, `clap 4.6.10`

## Build & Test

From `scanner-rust/`:

```powershell
cargo build --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

## Usage

Scan a file or directory (exits `0` when `scan_status == "complete"`, `2` on invalid config or incomplete scan):

```powershell
.\target\debug\scanner-rust.exe ..\samples\mock-repo --out findings.json
```

Resource-limit flags (matching `scanner-python/ts_scanner.py` defaults):

- `--max-file-bytes` (default `2097152` — 2 MiB)
- `--max-total-bytes` (default `134217728` — 128 MiB)
- `--max-visited-entries` (default `50000`)
- `--max-source-files` (default `10000`)
- `--max-depth` (default `64`)
- `--allow-incomplete` (exit `0` instead of `2` when `scan_status == "incomplete"`, preserving partial findings)

## Downstream Pipeline (Rust AST → Risk Engine → CBOM → Validation)

```powershell
# 1. Native Rust AST scan
.\scanner-rust\target\debug\scanner-rust.exe samples\mock-repo --out rust-findings.json

# 2. Risk scoring (Python risk engine, cryptobom-risk-v2)
python scanner-python\risk_scoring.py rust-findings.json --out rust-scored.json

# 3. CycloneDX 1.6 CBOM generation & validation
python cbom\cbom_engine.py rust-scored.json
python cbom\schema_validator.py
python schema-validation\validate_cbom.py cbom\cbom-output.json
```

## Policy Gate Integration

Run changed-file policy enforcement with the native Rust backend:

```powershell
python policy-gate\policy_gate.py --policy policy-gate\policy.yaml --repo . --base origin/main --head HEAD --ast-backend rust
```

The gate scans the actual changed source file bytes with `scanner-rust`, **fails closed** (exit `2`) if the binary is missing, crashes, times out, returns malformed JSON, or reports `scan_status != "complete"` / `parse_errors`, never silently falls back to Python/regex-only mode, and preserves line-scoped allowlist semantics.

## Known Security & Verification Limitations

- **Windows TOCTOU limitation:** Windows stdlib does not expose atomic `O_NOFOLLOW` + POSIX inode/dev `fstat` identity verification. `fs_guard.rs` applies pre/post-open `symlink_metadata()` / `file.metadata()` checks, `FILE_ATTRIBUTE_REPARSE_POINT (0x0400)` filtering, canonical root containment, and bounded reads (`max_file_bytes + 1`).
- **Unix verification:** The `#[cfg(unix)]` path uses per-OS `O_NOFOLLOW | O_NONBLOCK` constants and `ino`/`dev` comparison; Linux CI execution is defined in `.github/workflows/rust-ast-scanner.yml` and remains **pending** until run on GitHub Actions.
- **Symlink tests on Windows:** File symlink creation requires elevated privileges / Developer Mode on Windows; the symlink test exercises the real OS check when creation succeeds.
- **Static analysis scope:** Single-file intra-procedural AST matching; does not replace full data-flow analysis, binary scanning, or TLS inspection.
