# CryptoBOM-Guard Risk Register

This register records cryptographic discovery risks, scanner security-hardening
risks, and project/operational delivery risks for **CryptoBOM-Guard**, together
with the scope and limits of `cryptobom-risk-v1` (formula marker
`cryptobom-risk-v2`) and `cryptobom-status-v1`. It supports CBOM, dashboard,
and final release governance; it is **not** a formal compliance attestation.

*Last updated: 1 January 2027 (`integration/final-release-v2`, baseline commit
`cc1d929a5df6ae0303b493ad68a1dcf69664a39d`).*

## Scoring Methodology

The official Member 1 task sheet requires the eight columns below (`Risk ID`,
`Description`, `Likelihood`, `Impact`, `Score`, `Mitigation`, `Owner`, `Status`)
without prescribing a numeric scale. This register uses a standard **1–5**
likelihood and impact scale:

- **Likelihood (L):** `1` = Rare · `2` = Unlikely · `3` = Possible · `4` = Likely · `5` = Almost Certain
- **Impact (I):** `1` = Negligible · `2` = Minor · `3` = Moderate · `4` = Major · `5` = Severe / Critical
- **Score (`L × I`, range `1–25`):**
  - `1–4`: **Low**
  - `5–9`: **Medium**
  - `10–14`: **High**
  - `15–25`: **Critical**

Owners reflect actual project workstream responsibilities (`Member 1`: AST &
risk scoring; `Member 2`: binary/container scanner, policy gate, schema
validation; `Member 3`: TLS fingerprinter, remediation bot, discovery audit;
`Member 4`: CBOM engine, dashboard, final docs/integration; `Team`: shared).
Risks are **not** marked resolved without supporting verification evidence.

---

## 1. Cryptographic & Classification Risks (`RR-01` – `RR-07`)

| Risk ID | Description | Likelihood | Impact | Score | Mitigation | Owner | Status |
| --- | --- | :---: | :---: | :---: | --- | --- | --- |
| RR-01 | RSA, ECC, DH, and similar classical public-key assets are vulnerable to future quantum attacks ("Harvest Now, Decrypt Later"). | 4 | 5 | 20 (Critical) | Scanner findings marked `shor-vulnerable` receive `quantum_status: vulnerable` and elevated risk scores. Surface finding, algorithm, and reported key size when present for PQC migration planning (e.g., hybrid `X25519MLKEM768`). | Member 1 / Member 4 | Open (residual — RSA-2048 cert remains `68 high` in hybrid demo) |
| RR-02 | Known broken primitives (`DES`, `3DES`, `RC4`, `MD5`, `SHA-1`) may be used in source, binary, or config assets. | 4 | 5 | 20 (Critical) | Explicit `broken` category and known broken algorithm patterns receive `quantum_status: broken`; `policy-gate` fails PRs introducing deprecated primitives (exit `1`). Treat as present-day weaknesses and prioritize remediation. | Member 1 / Member 2 | Mitigated in CI gate (open in legacy assets until remediated) |
| RR-03 | Some findings lack sufficient evidence to establish quantum safety or vulnerability (generic imports, unclassified algorithms, missing public-key size context). | 4 | 3 | 12 (High) | Keep `quantum_status: unknown` (never coerce to `safe`). Historical 47-sample AST set included `20 unknown`; published 59-finding CBOM keeps `10` scored unknown assets and `5` unscored TLS native child assets (`30/45` classified). Use source evidence for follow-up. | Member 1 / Member 4 | Open (residual — causes honest `N/A` readiness score) |
| RR-04 | A `safe` label could overstate assurance when algorithm, configuration, or evidence is incomplete. | 2 | 5 | 10 (High) | Assign `safe` only to recognized `ML-KEM`, `ML-DSA`, or `SLH-DSA` findings explicitly categorized as PQC/post-quantum/quantum-safe and rated low or informational. Historical 47-sample AST set contains `0 safe`. | Member 1 / Member 4 | Mitigated (conservative classification enforced) |
| RR-05 | Symmetric algorithms can be affected by Grover's algorithm, where key size and mode determine whether evidence supports a vulnerable label. | 3 | 3 | 9 (Medium) | Mark Grover-impacted findings `vulnerable` when reported key size is below `256` bits; distinguish `AES-128` vs `AES-256` exposure margins. Missing size or mode/context remains `unknown`. Do not infer safety from a 256-bit size alone. | Member 1 | Mitigated (residual — missing mode/size stays `unknown`) |
| RR-06 | TLS cipher-suite names do not always reveal negotiated key exchange (especially TLS 1.3), and TLS 1.2 negotiated groups are not currently collected. | 4 | 3 | 12 (High) | Emit `key_exchange`, `negotiated_group`, `offered_cipher_suites`, `supported_groups`, and `certificate_dns_names` when present; treat missing exchange/certificate evidence as incomplete. Active inspection is required for certificate validity/verification; lab IP-SAN failure is preserved accurately. | Member 3 / Member 4 | Open limitation (documented in `docs/tls-fingerprinter-notes.md`) |
| RR-07 | Binary signature findings may omit key-size data. | 3 | 2 | 6 (Medium) | Still classify public-key findings by identified algorithm and emit `key_size_status: not-reported` when size is absent. Preserve missing key sizes without inventing values; retain `confidence`, signature, and offset evidence. | Member 2 / Member 1 | Mitigated (limitation preserved explicitly) |

---

## 2. Project & Operational Risks (`PR-01` – `PR-06`)

| Risk ID | Description | Likelihood | Impact | Score | Mitigation | Owner | Status |
| --- | --- | :---: | :---: | :---: | --- | --- | --- |
| PR-01 | **Scanner false negatives** — weak or quantum-vulnerable cryptography missed in source code, binaries, configs, or TLS captures due to obfuscation, unsupported syntax, aliasing, or unmodeled APIs. | 3 | 5 | 15 (Critical) | Multi-layer scanning (`scanner-rust` AST + `binary-scanner` + `tls-fingerprinter` + `policy-gate` config rules). Verified `71/71` reconstructed independent AST audit assertions, `173/173` Python/Rust parity, `27/27` sample source checks, `10/10` Docker E2E match, and `5/5` automated Nginx config detections. Cross-file dataflow and extensionless configs remain out of scope. | Member 1 / Member 2 / Member 3 | Partially mitigated (residual — general real-world false negatives possible) |
| PR-02 | **Missed binaries and container layers** — compiled executables skipped due to stripping, unusual ELF layouts, nested/OCI image formats, or BuildKit metadata blobs. | 3 | 4 | 12 (High) | `binary-scanner` uses `goblin` + constant/symbol signatures, handles stripped binaries without crashing (`stripped_service.elf` `3/3` matched), and unpacks classic & OCI `docker save` tar layers (`10/10` match, `missed=0 extra=0`, exit `0`). Non-fatal BuildKit in-toto/SLSA provenance attestation warning documented; Member 3's separately reported `27/27` binary/container cross-check artifact remains pending verification. | Member 2 | Partially mitigated (residual — `27/27` cross-check pending; provenance warning non-fatal) |
| PR-03 | **Remediation bot modifying the wrong configuration or breaking live TLS services** — incorrect host/service mapping, applying unsafe templates, or opening PRs for already-safe services. | 2 | 5 | 10 (High) | Dry-run mode enabled by default; normalized host/port mapping with regression tests; explicit safe-service skipping (`safe-service-test.log`: PR count unchanged `2 → 2`); mixed-report filtering fix (`46b2d9f` / `789ba21`); human review required before merging generated PRs (`pr-2.json`, `pr.json`). `nginx` template runtime-verified (`after/tls10.log`); Apache/Go/Java templates verified via generation matrix only. | Member 3 | Mitigated (residual — Apache/Go/Java runtime verification not performed) |
| PR-04 | **CBOM schema validation failures or corrupted/incomplete inventory ingestion** — malformed findings, duplicate `bom-ref`s, dangling dependencies, or `scan_status: incomplete` silently treated as clean. | 2 | 4 | 8 (Medium) | Strict finding validation (`cbom/validator.py`), unique `bom-ref` & dependency integrity checks (`0` dangling refs across `55` edges), conservative duplicate/incomplete `scan_status` rejection, and dual CycloneDX 1.6 validators (`cbom/schema_validator.py`, `schema-validation/validate_cbom.py`). Published CBOM `FE260B25...` passes both validators (`179/179` CBOM tests, `12/12` schema tests). | Member 4 / Member 2 | Mitigated (ongoing CI validation required on updates) |
| PR-05 | **Project deadline slips** (final submission deadline: **3 January 2027**) — late integration bugs, unverified CI checks, or unfinished presentation materials. | 2 | 4 | 8 (Medium) | Code frozen at `cc1d929` on `integration/final-release-v2` with PR `#21` open and `4/4` GitHub Actions checks `success`. Remaining items are bounded: finalize presentation slides, verify live 5s browser auto-refresh, update Projects board, and obtain merge approval before Jan 3. | Team / Member 4 | Open (monitoring — ~2 days remaining until deadline) |
| PR-06 | **API token or credential leakage** — hardcoding GitHub tokens, committing private keys, or exposing sensitive packet captures/local secrets in Git history or logs. | 2 | 5 | 10 (High) | Remediation bot reads tokens strictly from environment variables / GitHub Secrets (never hardcoded). `.gitignore` excludes secrets/temp files; release hygiene scan reported `SECRET_HITS=0` and `ARTIFACT_PATHS=0`. Residual risk from manual developer commits or external test repo tokens remains managed via review and secret rotation if exposed. | Team / Member 3 | Mitigated (ongoing vigilance — never commit tokens or keys) |

---

## 3. Scanner Security Hardening Register (`SR-01` – `SR-07`)

| Risk ID | Description | Likelihood | Impact | Score | Mitigation | Owner | Status |
| --- | --- | :---: | :---: | :---: | --- | --- | --- |
| SR-01 | Silent skipping of unreadable or invalid UTF-8 files | 3 | 4 | 12 (High) | `ts_scanner.scan_path_with_stats()` and `scanner-rust` warn to stderr, record `skipped_files`, mark `scan_status: "incomplete"`, and exit non-zero by default (`--allow-incomplete` opt-out). | Member 1 | Mitigated & verified in tests |
| SR-02 | Unbounded file/directory reads and traversal exhaustion | 3 | 3 | 9 (Medium) | Incremental traversal with `DEFAULT_MAX_FILE_BYTES` (2 MiB), `DEFAULT_MAX_TOTAL_BYTES` (128 MiB, counting failed/growing reads), `DEFAULT_MAX_VISITED_ENTRIES` (50,000), `DEFAULT_MAX_SOURCE_FILES` (10,000), and `DEFAULT_MAX_DEPTH` (64). | Member 1 | Mitigated & verified in tests |
| SR-03 | Symlink/junction traversal & non-atomic Windows TOCTOU | 2 | 4 | 8 (Medium) | `followlinks=False`, error handler, Windows `FILE_ATTRIBUTE_REPARSE_POINT` check (`#[cfg(windows)]`), canonical containment, pre/post-open identity checks, and Unix `O_NOFOLLOW`/`O_NONBLOCK`. Windows stdlib lacks kernel-atomic `O_NOFOLLOW`. | Member 1 | Partially mitigated (platform limits open) |
| SR-04 | Silent partial/empty results on syntax errors or policy-gate fallback | 3 | 4 | 12 (High) | `scan_source_with_meta()` reports `tree.root_node.has_error`; `policy_gate.py` fails closed on missing scanner interface, syntax errors, invalid UTF-8/oversized supported files, and incomplete external `--ast-findings`. | Member 1 / Member 2 | Mitigated & verified in CI (`53150956059`) |
| SR-05 | Implausible or fractional key sizes accepted | 2 | 3 | 6 (Medium) | Integer-only positive key-size check plus algorithm-aware bounds (`AES`: 128/192/256; `3DES`: 112/128/168/192; `DES`: `<= 64`; `RSA`/`DSA`/`DH`: `<= 16384`; `ECC`: `<= 1024`; PQC excluded from classical bounds; general cap `<= 65536`). Invalid metadata cannot produce `safe`. | Member 1 | Mitigated & verified in tests |
| SR-06 | Python Tree-sitter AST deviation from original Rust AST spec | 1 | 3 | 3 (Low) | Native Rust + Tree-sitter AST scanner (`scanner-rust/`, `Cargo.lock`) is now implemented as the primary backend with `173/173` exact Python/Rust parity, `71/71` reconstructed audit assertions, and green Windows + Ubuntu CI (`53116405089`, `53150956074`). Python scanner retained only as reference/compatibility backend. | Member 1 / Member 4 | Mitigated (historical deviation closed by `scanner-rust`) |
| SR-07 | Cross-file / inter-procedural dataflow & extensionless config files | 3 | 3 | 9 (Medium) | Single-file local AST analysis only; `policy-gate` config rules are extension-scoped (`samples/mock-repo/configs/tls.conf` `5/5` detected). Extensionless config files remain outside current rule coverage. | Team | Open limitation |

---

## Method and Metadata

- Risk scores remain `0–100` under `cryptobom-risk-v1` with formula marker
  `cryptobom-risk-v2` (sensitivity, retention, exact token matching, mixed-TLS
  authentication checks, distinct `AES-128` vs `AES-256` Grover exposure
  margins, invalid key-size rejection, and per-service aggregation).
- The separate `quantum_status` field uses `safe`, `vulnerable`, `broken`, or
  `unknown`, identified by `risk_scoring.quantum_status_methodology` set to
  `cryptobom-status-v1`.
- `unknown` is the default when evidence does not meet documented criteria.
- Binary, TLS, AST, and config-adapter findings use the same scorer; UTF-8 BOM
  JSON inputs are supported.

See [scanner-python/README.md](../scanner-python/README.md),
[scanner-rust/README.md](../scanner-rust/README.md),
[docs/tls-fingerprinter-notes.md](tls-fingerprinter-notes.md), and
[docs/final-acceptance-checklist.md](final-acceptance-checklist.md) for full
scoring rules, scanner limits, and release verification evidence.
