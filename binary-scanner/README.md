# Binary Scanner (`binary-signature-engine`)

`binary-signature-engine` is a Rust CLI that scans binaries, directories and tar archives for cryptographic constants and OpenSSL-style symbols, then emits JSON findings.

The commands and outputs in this guide were run from the `binary-scanner/` directory in Bash/WSL on Linux against the bundled `signatures.json`.

## 1. What it does

- **ELF constants and OpenSSL symbols**
  - Performs a byte/constant scan on every binary-like file using the hex patterns in the signature database.
  - For files that parse as ELF, also inspects the `.symtab` and `.dynsym` symbol tables and matches configured symbol names (exact or substring match).
  - The bundled `signatures.json` includes ELF symbol signatures for `MD5_Init`, `SHA1_Init`, `EVP_des_cbc` and `RSA_generate_key`.
  - Symbol findings have no byte `offset` and report `symbol/import matched: <symbol>` as evidence.
  - Constant scanning also runs on non-ELF/unknown object formats and on files that fail ELF parsing, without crashing; symbol scanning is skipped for those files.
- **Directories**
  - Recursively walks a directory without following symlinks and scans regular files.
  - Skips empty files and text files using a simple heuristic on the first 1024 bytes (more than 10% non-text bytes means binary-like).
- **`docker save`-style tar images and plain tars**
  - Any input file whose name ends in `.tar` (case-insensitive) is extracted to a temporary workspace first.
  - **OCI layout (Docker 29):** If the extracted archive has `index.json` and `blobs/sha256/`, the scanner parses `index.json`, follows the manifest blob(s) to their layer digests in order, and scans each layer blob. Gzip-compressed layers are detected by their `1f 8b` magic bytes and decompressed with `flate2`; uncompressed tar layers are read directly. Each finding's `layer_id` is the first 12 hex characters of the layer digest.
  - **Classic layer layout:** If the archive contains `layer.tar` files (e.g. `layer_a/layer.tar`), each layer is scanned separately and the finding's `layer_id` is taken from the layer's parent directory name.
  - If neither an OCI layout nor layer tars are found, the archive is treated as a plain tar: scanned files are reported with `source_type: "container_layer"` and `layer_id: "tar"`.
  - Archive entries and link targets are validated before extraction; unsafe paths are skipped with a warning (see Section 8).
  - OCI layers are bounded to prevent decompression bombs: 1 GiB of decompressed data per layer, 100,000 entries per layer, and 500,000 entries total across the OCI archive. Exceeding a limit, a corrupt gzip layer, a missing blob, or a bad `index.json` prints a warning and skips the affected layer/archive while continuing with exit 0.
- **File size limit and warnings**
  - Files larger than 512 MiB are skipped before being read, with a warning; use `--max-file-size <BYTES>` to change the limit (`0` disables it).
  - Unreadable files and directory-walk errors print `[warn] skipping <path>: <error>` and scanning continues.
- **JSON output**
  - Writes a pretty-printed JSON array of findings to stdout, or to a file with `--output`.
  - With `--format object`, wraps the findings as `{"findings": [...]}` instead (the default remains `--format array`).
  - With `--format cbom`, wraps and reshapes findings using a configurable field mapping (see Section 5).
  - Emits `[]` (or `{"findings": []}` with `--format object`, or `{"findings": []}` plus optional metadata with `--format cbom`) when nothing matched and exits successfully.

## 2. Build and run

From `binary-scanner/`:

```bash
cargo build --release
```

This produces `target/release/binary-signature-engine`.

Run from source:

```bash
cargo run -- --input /tmp/cbom-demo/sample.bin --signatures signatures.json
```

Run the release binary:

```bash
./target/release/binary-signature-engine --input /tmp/cbom-demo/sample.bin --signatures signatures.json
```

Write findings to a file using short flags:

```bash
cargo run -- -i /tmp/cbom-demo/sample.bin -s signatures.json -o /tmp/cbom-demo/findings.json
```

Observed stderr:

```text
[ok] 2 findings written to /tmp/cbom-demo/findings.json
```

### CLI flags

Output of `cargo run -- --help`:

```text
Scan binaries and container layers for crypto signatures

Usage: binary-signature-engine [OPTIONS] --input <INPUT>

Options:
  -i, --input <INPUT>            File, directory, or .tar (docker save output) to scan
  -s, --signatures <SIGNATURES>  Signature database JSON [default: signatures.json]
  -o, --output <OUTPUT>          Output JSON file (defaults to stdout when omitted)
      --max-file-size <BYTES>    Maximum file size in bytes to scan (0 = no limit) [default: 536870912]
      --format <FORMAT>          Output format: array, object, or CBOM export [default: array] [possible values: array, object, cbom]
      --field-map <FILE>         JSON field mapping file for --format cbom
  -h, --help                     Print help
```

| Flag | Description |
| --- | --- |
| `-i, --input <INPUT>` | Required. File, directory, or `.tar` (docker save-style archive) to scan. |
| `-s, --signatures <SIGNATURES>` | Path to the signature database JSON. Defaults to `signatures.json`. |
| `-o, --output <OUTPUT>` | Write pretty-printed JSON findings to this file instead of stdout; status is printed to stderr. |
| `--max-file-size <BYTES>` | Maximum size of a file to scan in bytes. Defaults to `536870912` (512 MiB); files above the limit are skipped with a warning and never read. `0` disables the limit. |
| `--format <FORMAT>` | Output format: `array` (default) emits a JSON array of findings; `object` emits `{"findings": [...]}` with no other top-level fields; `cbom` emits `{"findings": [...]}` in the team common findings contract, with each finding shaped by the default field mapping or a `--field-map` override and optional metadata. Applies to stdout and `--output`. |
| `--field-map <FILE>` | JSON field mapping file for `--format cbom`, applied on top of the built-in default mapping. Uses the built-in default mapping when omitted; only valid with `--format cbom`. |
| `-h, --help` | Print help and exit with code 0. |

## 3. Example

The demo fixtures below were created under `/tmp/cbom-demo` and scanned with the bundled `signatures.json`. They were generated with the following commands:

```bash
rm -rf /tmp/cbom-demo
mkdir -p /tmp/cbom-demo/tree/nested /tmp/cbom-demo/rootfs/opt/demo
python3 - <<'PY'
from pathlib import Path
import tarfile

base = Path("/tmp/cbom-demo")
aes = bytes.fromhex("637c777bf26b6fc5")
sha1 = bytes.fromhex("67452301")

(base / "sample.bin").write_bytes(
    b"\xff" * 16 + aes + b"\x00" * 8 + sha1 + b"\x00" * 8
)
(base / "tree" / "nested" / "app.bin").write_bytes(
    b"\xff" * 4 + aes + b"\x00" * 8
)
(base / "tree" / "clean.bin").write_bytes(b"\xff" * 32)
(base / "tree" / "empty.bin").write_bytes(b"")
(base / "tree" / "notes.txt").write_bytes(b"A" * 128 + aes + b"B" * 256)
(base / "rootfs" / "opt" / "demo" / "app.bin").write_bytes(
    b"\xff" * 8 + aes + b"\x00" * 8
)
with tarfile.open(base / "rootfs.tar", "w") as tar:
    tar.add(base / "rootfs" / "opt", arcname="opt")
PY
docker import /tmp/cbom-demo/rootfs.tar cbom-demo:latest
docker save -o /tmp/cbom-demo/image.tar cbom-demo:latest
```

### Single file

```bash
cargo run -- --input /tmp/cbom-demo/sample.bin --signatures signatures.json
```

Result: exit 0, two findings (AES S-box at `0x10`, SHA-1 H0 at `0x20`); full JSON is shown in Section 4.

### Directory

The `tree/` fixture contains `nested/app.bin`, `clean.bin`, `empty.bin`, and a `notes.txt` that embeds the AES pattern as text. Only the nested binary is reported; text, empty and clean files are skipped.

```bash
cargo run -- --input /tmp/cbom-demo/tree --signatures signatures.json
```

Actual output:

```json
[
  {
    "source_type": "binary",
    "file_path": "/tmp/cbom-demo/tree/nested/app.bin",
    "offset": "0x4",
    "matched_signature": "AES_SBOX_63_7C_77_7B",
    "algorithm": "AES",
    "severity": "info",
    "confidence": "high",
    "evidence": "matched constant bytes 637c777bf26b6fc5",
    "scanner": "binary-signature-engine"
  }
]
```

### `docker save` tar

Docker 29.10.1 with the containerd image store writes an OCI layout (`index.json` and `blobs/sha256/...`) with gzip-compressed layer blobs. The scanner follows `index.json` to the manifest and then scans each layer blob, using the first 12 hex characters of the layer digest as `layer_id`. The actual Docker command and scan were:

```bash
docker save -o /tmp/cbom-demo/image.tar cbom-demo:latest
./target/release/binary-signature-engine --input /tmp/cbom-demo/image.tar --signatures signatures.json
```

Actual output (exit 0):

```json
[
  {
    "source_type": "container_layer",
    "file_path": "opt/demo/app.bin",
    "layer_id": "4990a97b48e9",
    "offset": "0x8",
    "matched_signature": "AES_SBOX_63_7C_77_7B",
    "algorithm": "AES",
    "severity": "info",
    "confidence": "high",
    "evidence": "matched constant bytes 637c777bf26b6fc5",
    "scanner": "binary-signature-engine"
  }
]
```

Classic `<layer-id>/layer.tar` archives are still supported. Such an archive can be built with this Python fixture:

```bash
mkdir -p /tmp/cbom-demo/extra
python3 - <<'PY'
from pathlib import Path
import io
import tarfile

base = Path("/tmp/cbom-demo/extra")
aes = bytes.fromhex("637c777bf26b6fc5")


def make_tar(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


inner = make_tar([("usr/lib/liba.so", b"\xff" * 8 + aes + b"\x00" * 8)])
(base / "classic-layers.tar").write_bytes(make_tar([("layer_a/layer.tar", inner)]))
PY
```

Then scan it:

```bash
./target/release/binary-signature-engine --input /tmp/cbom-demo/extra/classic-layers.tar --signatures signatures.json
```

Actual output (exit 0):

```json
[
  {
    "source_type": "container_layer",
    "file_path": "usr/lib/liba.so",
    "layer_id": "layer_a",
    "offset": "0x8",
    "matched_signature": "AES_SBOX_63_7C_77_7B",
    "algorithm": "AES",
    "severity": "info",
    "confidence": "high",
    "evidence": "matched constant bytes 637c777bf26b6fc5",
    "scanner": "binary-signature-engine"
  }
]
```

An ELF symbol scan (a small binary defining `MD5_Init`) produced:

```bash
./target/release/binary-signature-engine --input /tmp/cbom-demo/extra/symdemo --signatures signatures.json
```

```json
[
  {
    "source_type": "binary",
    "file_path": "/tmp/cbom-demo/extra/symdemo",
    "matched_signature": "OPENSSL_MD5_INIT",
    "algorithm": "MD5",
    "severity": "high",
    "confidence": "high",
    "evidence": "symbol/import matched: MD5_Init",
    "scanner": "binary-signature-engine"
  }
]
```

## 4. Output format

By default (`--format array`) the scanner emits a JSON array. With `--format object` it emits a single JSON object whose only top-level field is `findings`, holding the same array:

```json
{
  "findings": []
}
```

The object wrapper is the extension point for additional top-level fields in a future output schema. In both formats, when there are matches each finding has the following fields (all fields are always present except `layer_id` and `offset`, which are omitted when absent):

| Field | Meaning |
| --- | --- |
| `source_type` | `"binary"` for single-file/directory scans, or `"container_layer"` for findings inside a tar archive or Docker layer. |
| `file_path` | Path that was scanned. For files and directories this is the input path plus the relative path; inside an archive it is the relative path within the tar/layer (for example `usr/lib/liba.so`). |
| `layer_id` | Present only for archive findings. For OCI layer blobs, it is the first 12 hex characters of the layer digest (for example `4990a97b48e9`); for a classic `layer.tar`, it is the layer's parent directory name (for example `layer_a`); for a plain tar it is `"tar"`. Omitted for normal file/directory findings. |
| `offset` | First matching byte offset as a hex string such as `"0x8"`. Omitted for ELF symbol findings because they have no byte offset. |
| `matched_signature` | The `id` of the matched entry from the signature database. |
| `algorithm` | The `algorithm` value copied from the matched signature entry. |
| `severity` | The `severity` value copied from the matched signature entry (for example `info`, `warning`, or `high`). |
| `confidence` | Currently always `"high"`. |
| `evidence` | For constants: `matched constant bytes <pattern_hex>`. For symbols: `symbol/import matched: <symbol>`. |
| `scanner` | Always `"binary-signature-engine"`. |

Only the first occurrence of a given byte pattern per signature per file is reported. Symbol findings omit `offset`; non-archive findings omit `layer_id`.

Real JSON example from the classic layer scan in Section 3:

```json
[
  {
    "source_type": "container_layer",
    "file_path": "usr/lib/liba.so",
    "layer_id": "layer_a",
    "offset": "0x8",
    "matched_signature": "AES_SBOX_63_7C_77_7B",
    "algorithm": "AES",
    "severity": "info",
    "confidence": "high",
    "evidence": "matched constant bytes 637c777bf26b6fc5",
    "scanner": "binary-signature-engine"
  }
]
```

When no findings match, the output is `[]` with `--format array`, `{"findings": []}` with `--format object`, and `{"findings": []}` plus any configured metadata with `--format cbom`. With `--output`, the same JSON for the selected format is written to the file and a status line like `[ok] 2 findings written to /tmp/cbom-demo/findings.json` is written to stderr.

## 5. CBOM export

`--format cbom` emits `{"findings": [...]}` like `--format object`, but each finding follows the CBOM engine's common findings contract from `team/feature/cbom-engine` (`docs/findings-format.md` and `cbom/validator.py`). The default `--format array` and `--format object` outputs are unchanged. When `--field-map <FILE>` is omitted, the built-in default mapping is used; `--field-map` is accepted only with `--format cbom`.

By default every CBOM finding contains all eight required contract fields (`source`, `file`, `host`, `line`, `algorithm`, `library`, `key_size`, `severity`) plus the scanner's pass-through fields:

| Scanner value | Default CBOM output |
| --- | --- |
| `file_path` | `file`: the path that was scanned |
| `layer_id` | `layer_id`: kept when present; omitted for plain files |
| `offset` | `offset`: omitted when absent, such as for ELF symbol findings |
| `matched_signature` | `matched_signature` |
| `algorithm` | `algorithm` |
| `severity` | `severity`, normalized through a value map (see below) |
| `confidence` | `confidence` |
| `evidence` | `evidence` |
| `scanner` | `scanner` |
| constant | `source`: `"binary"` |
| constant | `host`: `null` |
| constant | `line`: `null` |
| constant | `library`: `null` |
| constant | `key_size`: `null` |

The default severity value map is: `info` → `info`, `warning` → `medium`, `high` → `high`, and any other severity value → `unknown`. This guarantees the emitted severity is one of the contract's accepted values (`critical`, `high`, `medium`, `low`, `info`, `unknown`). Missing optional fields are omitted unless `null_if_missing` is enabled. `source_type` is not part of the built-in default mapping, but it can be added explicitly in a field-map file. The team validator accepts additional fields, so pass-through fields such as `layer_id`, `offset`, `matched_signature`, `confidence`, and `scanner` are retained alongside the required contract fields.

A field-map file is a JSON object applied **on top of** the built-in default mapping: scanner fields and settings not mentioned keep their default behavior. Scanner field entries map a recognized scanner field name to an output field name, overriding the default output name for that field. The recognized scanner fields are `source_type`, `file_path`, `layer_id`, `offset`, `matched_signature`, `algorithm`, `severity`, `confidence`, `evidence`, and `scanner`. Any other scanner field name is an error (exit 1, with a message naming the unknown field). The file may also contain:

- `"constants": { ... }`: a JSON object whose fields are added to every finding; entries override matching default constants.
- `"metadata": { ... }`: a JSON object whose fields are added at the top level next to `"findings"`.
- `"value_maps": { "<scanner field>": { "original": "mapped", ... } }`: a JSON object whose keys are recognized scanner fields and whose values are JSON objects mapping string values to replacement JSON values. Entries are merged into the default value maps, so overriding one severity (for example `warning`) keeps the other default mappings, including the `"*"` fallback that maps any other severity to `unknown`.
- `"null_if_missing": true`: emit `null` for mapped optional fields that are absent. The default is `false`, which omits them.

Example value-map override (this file can contain only the override and still emit the full default CBOM contract):

```json
{
  "value_maps": {
    "severity": {"warning": "medium"}
  }
}
```

Example custom mapping combining renames, constants, metadata, a value-map override, and nullable optional fields:

```json
{
  "file_path": "binary_path",
  "constants": {"producer": "binary-scanner"},
  "metadata": {"schema": "cbom-export", "version": 1},
  "value_maps": {
    "severity": {"warning": "low", "high": "critical"}
  },
  "null_if_missing": true
}
```

With `--format cbom` and this map, the scanned path is emitted as `"binary_path"` instead of `"file"`, the other default fields and constants are retained, `"producer": "binary-scanner"` is added, missing optional fields such as `layer_id` become `null`, `warning`/`high` severities become `low`/`critical` while the remaining default severity mappings still apply, and the top-level object has `"schema"` and `"version"` alongside `"findings"`.

Checked-in sample outputs, `default-map.json` (which mirrors the complete built-in default, including constants and the severity value map), and the stdlib-only helper `check_with_team_validator.py` are in `examples/cbom/`; `examples/cbom/README.md` contains the exact commands that generated them and how to validate them with a checkout of `team/feature/cbom-engine`.

## 6. Signature database

The signature database is a JSON object with a required `signatures` array and an optional `symbols` array (treated as empty if omitted). A UTF-8 BOM at the start of the JSON file is accepted. Missing files, invalid UTF-8, invalid JSON, or missing required fields cause an error.

Byte signature entries look like this existing entry from `signatures.json`:

```json
{
  "id": "SHA1_INIT_H0",
  "algorithm": "SHA-1",
  "type": "constant",
  "pattern_hex": "67452301",
  "severity": "high",
  "description": "SHA-1 initial hash constant H0"
}
```

- `id`, `algorithm`, `type`, `pattern_hex`, and `severity` are required; `description` is optional and defaults to an empty string.
- `pattern_hex` is decoded as hex bytes and searched in the file's bytes. Invalid hex, odd-length hex, or empty patterns are skipped without aborting the scan.
- `type` and `description` are parsed for schema compatibility; matching currently uses the other fields.

To add a byte signature, copy an existing entry inside the `signatures` array, keep the comma placement valid, and give it a unique `id`. For example, this added copy of the SHA-1 entry was tested in a temporary copy of the database:

```json
{
  "id": "SHA1_INIT_H1",
  "algorithm": "SHA-1",
  "type": "constant",
  "pattern_hex": "efcdab89",
  "severity": "high",
  "description": "SHA-1 initial hash constant H1"
}
```

Scanning a binary containing `efcdab89` at offset `0x4` with that database produced:

```json
[
  {
    "source_type": "binary",
    "file_path": "/tmp/cbom-demo/custom.bin",
    "offset": "0x4",
    "matched_signature": "SHA1_INIT_H1",
    "algorithm": "SHA-1",
    "severity": "high",
    "confidence": "high",
    "evidence": "matched constant bytes efcdab89",
    "scanner": "binary-signature-engine"
  }
]
```

ELF symbol entries use the `symbols` array:

```json
{ "id": "OPENSSL_MD5_INIT", "algorithm": "MD5", "symbol": "MD5_Init", "severity": "high" }
```

All four fields (`id`, `algorithm`, `symbol`, `severity`) are required for symbol entries. A non-empty `symbol` matches when an ELF symbol name is equal to it or contains it as a substring.

## 7. Exit codes

| Exit code | Meaning |
| --- | --- |
| `0` | Successful scan, including `[]` results, `--help`, and archives where unsafe entries or corrupt/missing OCI layers were skipped with warnings. |
| `1` | Runtime error: missing input, unreadable/missing/malformed signature database, invalid/unreadable `--field-map`, output write failure, or archive extraction failure. Errors are printed to stderr and stdout is empty. |
| `2` | CLI usage error from argument parsing, such as an unknown flag or missing required `--input`. |

Observed runs confirming these codes:

```text
./target/release/binary-signature-engine --input /tmp/cbom-demo/missing.bin --signatures signatures.json
Error: input not found: /tmp/cbom-demo/missing.bin
-> exit 1

./target/release/binary-signature-engine --input /tmp/cbom-demo/sample.bin --signatures /tmp/cbom-demo/extra/bad.json
Error: parsing signature db
-> exit 1

./target/release/binary-signature-engine --bogus
error: unexpected argument '--bogus' found
-> exit 2

./target/release/binary-signature-engine --signatures signatures.json
error: the following required arguments were not provided:
  --input <INPUT>
-> exit 2
```

## 8. Security notes

- **Unsafe tar entries are skipped.** Before extraction, every outer and layer entry path is validated. Empty paths, NUL bytes, backslashes, absolute paths, Windows drive/UNC prefixes, and any `..` parent-directory components are rejected. `.` components are ignored. Rejected entries print a warning to stderr and scanning continues with the remaining safe entries; the process still exits 0.
  - Outer/plain tar warning prefix: `[warn] skipping unsafe tar entry: <path>`
  - Layer warning prefix: `[warn] skipping unsafe layer entry <layer_id>: <path>`
  - An actual scan of an archive containing `../escape.bin`, `/abs/escape.bin`, `..\win\escape.bin`, and `safe/app.bin` printed:
    ```text
    [warn] skipping unsafe tar entry: ../escape.bin
    [warn] skipping unsafe tar entry: /abs/escape.bin
    [warn] skipping unsafe tar entry: ..\win\escape.bin
    ```
    and returned one finding for `safe/app.bin` (exit 0).
  - NUL bytes in an entry path or link target are rejected by the path validator, so such entries are skipped with the same warning behavior.
- **Symlinks and hardlinks are validated.** Symlink targets must also be relative-safe; links without targets, unreadable targets, or unsafe targets are skipped. Hardlinks must point to an already-extracted regular file inside the extraction root, otherwise they are skipped. Directory scans do not follow symlinks.
- **OCI layers are bounded and fail safe.** OCI layer blobs are decompressed only after validating the layer digest (`sha256:` plus 64 hex characters) and are read into a temporary workspace using the same path and link validation as other archives. Decompression is capped at 1 GiB of decompressed bytes per layer, 100,000 entries per layer, and 500,000 entries across the OCI archive; exceeding a cap, hitting a corrupt gzip stream, a missing manifest/layer blob, or a malformed `index.json` prints a `[warn] OCI ...` message and skips the affected layer/archive without crashing (exit 0). Manifest JSON blobs and `index.json` are capped at 4 MiB, manifest nesting at 8 levels, and duplicate/cyclic digest references are ignored.
- **Stripped and non-ELF files do not crash.** If ELF/object parsing fails, the scanner still runs the byte/constant scan and reports any constant matches (symbol scanning is simply skipped). A stripped ELF copy of the symbol demo produced `[]` and exit 0; a non-ELF binary such as `sample.bin` scanned normally.
- **Text and empty files are skipped** by the binary heuristic before scanning. Malformed or empty hex patterns in the database are ignored without affecting valid signatures.
- **Temporary workspaces** for tar extraction are created under the system temp directory and removed automatically on success or failure.

## 9. Running tests

Run from `binary-scanner/`:

```bash
cargo test
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
```

Observed results:

- `cargo test`: **23 unit tests + 48 CLI tests = 71 passed**, 0 failed, exit 0.
- `cargo check`: exit 0.
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets --all-features -- -D warnings`: exit 0.

## 10. Limits and performance

- **File size:** default limit is **512 MiB** (`536870912` bytes) per file, configurable with `--max-file-size <BYTES>`; `0` means no limit. Oversized files are skipped using metadata before opening and print `[warn] skipping <path>: file size <n> exceeds --max-file-size limit of <limit> bytes`. Files under the limit are still read fully into memory, so worst-case memory use for one file is the configured limit (about 512 MiB by default).
- **File count and traversal:** directory and archive entries are scanned sequentially; symlinks are not followed. There is no entry cap for plain directory scans, while OCI layers remain capped at 100,000 entries per layer and 500,000 total. Unreadable files or directories print `[warn] skipping <path>: <error>` and scanning continues.
- **Signature matching:** hex patterns are decoded once per run instead of once per file. Matching still uses a linear per-signature `windows` search over the file bytes, with one finding per signature per file.
- **Measured 64 MiB scan:** on this WSL/Linux setup, a 64 MiB file with the AES S-box at `0x3FFF000` was scanned with the bundled `signatures.json` (offset reported as `"0x3FFF000"`, exit 0):
  - `cargo run --release`: **4.16 s and 5.17 s** wall time on two warm runs (Cargo freshness check/startup accounted for about 3.2–4.0 s of that).
  - `target/release/binary-signature-engine` directly: **0.89 s and 0.91 s** wall time (first run 1.04 s).
- **Measured test suite:** the CLI tests include the 64 MiB scan, a directory with 2,000 small files, and the output-format tests; all 48 CLI tests completed in **4.21 s** during `cargo test` (debug profile).
