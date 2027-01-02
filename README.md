# CryptoBOM-Guard

**Automated Cryptographic Inventory & Crypto-Agility Engine**

*Domain: Post-Quantum Readiness & Cryptographic Governance · Infotact Solutions Frontier Cybersecurity Engineering (Vol. IV, Project 2)*

## Release Status

| Item | Status |
|---|---|
| **Main branch (`origin/main`)** | `b7d4544eb5c8af79355c1f07732e4748d4e08215` (PR `#21` merged) |
| **Post-merge CI (`53183853295`, `Rust AST Scanner`)** | `ubuntu-latest` **success** · `windows-latest` **success** |
| **PR `#21` CI (`cfdc057`)** | **4 / 4 jobs success** (`Rust AST` Ubuntu & Windows, `Rust Binary Scanner`, `Crypto Policy Gate`) |
| **Documentation Closure PR (`#22`)** | Open (`fix/final-compliance-closure -> main`) |
| **Fresh Automated Regression Suite** | **625 / 625 passed, 0 failed** (9 modules, Phase 20) |
| **Published Combined CBOM** | `59` findings · `45` crypto assets · `19` observations · `62.9` avg risk · Readiness `N/A` (`30/45` safety classified, `40/45` exposure assessed) |

---

## Problem Statement

Organizations face an urgent **"Harvest Now, Decrypt Later" (HNDL)** threat from future cryptographically relevant quantum computers, yet rarely have complete visibility into where legacy or quantum-vulnerable primitives (`RSA`, `ECC`, `DH`, `SHA-1`, `MD5`, `DES`, `RC4`) are embedded across source code, compiled binaries, container images, server configurations, and live TLS endpoints. Manual auditing across microservices does not scale.

## Enterprise Use Case

A CISO preparing cloud infrastructure for Post-Quantum Cryptography (PQC) migration integrates CryptoBOM-Guard into CI/CD pipelines and security reviews. The platform parses multi-language ASTs, inspects ELF binaries and Docker/OCI layers, fingerprints TLS handshakes, enforces cryptographic policy gates on pull requests, compiles a standardized **CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)**, scores HNDL exposure risk, visualizes dependencies and readiness in a React/D3.js dashboard, and generates hardened hybrid-PQC (`X25519MLKEM768`) remediation pull requests.

## Project Objectives

- Discover cryptographic imports, algorithm calls, weak modes, and key sizes across Python, Java, Go, and C/C++ source code.
- Identify hardcoded cryptographic constants and OpenSSL symbols inside ELF binaries (including stripped binaries) and Docker/OCI container layers.
- Capture and analyze TLS `ClientHello`/`ServerHello` handshakes, cipher suites, supported groups, negotiated groups, and X.509 certificate metadata (including `certificate_dns_names`).
- Automatically detect weak TLS/cipher settings in configuration files and fail PRs introducing deprecated cryptography.
- Normalize, validate, deduplicate, and export findings into a schema-valid **CycloneDX 1.6 CBOM** with ownership and native dependency graphs.
- Score quantum exposure (`0–100`) using algorithm weakness, data sensitivity, and retention period, with honest `unknown` / `N/A` handling.
- Visualize assets, dependency graphs, service risk rankings, evidence, readiness metrics, and verified remediation lifecycle progress.
- Generate safe, reviewable server remediation proposals (Nginx, Apache, Go, Java) and automated GitHub pull requests with explicit safe-service skipping.

## Implemented Capabilities

- **Native Rust + Tree-sitter AST Scanner (`scanner-rust/`):** Implements the official Rust + Tree-sitter AST requirement for Python, Java, Go, and C/C++ with `173/173` exact finding parity against the retained Python reference scanner (`scanner-python/`), fail-closed parse-error handling, bounded traversal, and symlink/reparse-point guards.
- **Rust Binary & Container Scanner (`binary-scanner/`):** Scans ELF binaries, stripped binaries, classic Docker tars, and OCI image archives for cryptographic constants and OpenSSL symbols.
- **Passive TLS Fingerprinter (`tls-fingerprinter/`):** Go (`gopacket` + `libpcap`) analyzer extracting protocol versions, offered/selected cipher suites, supported/negotiated groups, certificate metadata, `certificate_dns_names`, and active-inspection verification statuses.
- **Quantum Risk Scoring Engine (`scanner-python/risk_scoring.py`):** Produces `0–100` scores under `cryptobom-risk-v1` / `cryptobom-risk-v2` and separate `cryptobom-status-v1` quantum statuses (`safe`, `vulnerable`, `broken`, `unknown`), distinguishing `AES-128` vs `AES-256` margins, mixed TLS authentication exposure, invalid key sizes, and per-service rollups.
- **CycloneDX 1.6 CBOM Engine (`cbom/`):** Normalizes, validates, deduplicates, and maps findings (`ast`, `binary`, `tls`, `config`), preserving ownership (`cbom/config/final-ownership-map.json`), native dependency graphs, full TLS metadata, `metadata.tools`, and remediation lifecycle records (`cbom/config/final-lifecycle.json`).
- **Dual CycloneDX 1.6 Schema Validators (`cbom/schema_validator.py`, `schema-validation/validate_cbom.py`):** Strict JSON Schema validation covering CycloneDX 1.6 cryptographic assets.
- **Automated Remediation Bot (`remediation-bot/`):** Consumes risk-scored findings, generates hardened Nginx/Apache/Go/Java configurations (with hybrid `X25519MLKEM768`), enforces dry-run defaults and path-traversal guards, skips safe/unmapped services, flags binary findings as `REVIEW REQUIRED`, and opens GitHub PRs via env-var token auth.
- **CI/CD Policy Gate (`policy-gate/`):** Scans changed files via Git diff with the native Rust AST backend, enforces extension-scoped TLS 1.0/1.1 & weak-cipher config rules, supports line-scoped allowlists with justification, and fails closed on missing dependencies or incomplete scans.
- **React + D3.js Dashboard (`dashboard/`):** Interactive force-directed dependency graph, service risk rankings, evidence expansion panels, algorithm/severity filtering, Quantum Readiness Score & trend snapshots, remediation lifecycle progress, bounded 10 MiB streaming fetch, and live 5-second automatic refresh.

---

## System Architecture

```mermaid
flowchart TD
    A["Source Code (Python, Java, Go, C/C++)"] --> D["Native Rust AST Scanner (scanner-rust/)"]
    A2["Reference / Compatibility"] -.-> D2["Python AST Scanner (scanner-python/)"]
    B["ELF Binaries & Docker/OCI Layers"] --> E["Rust Binary Scanner (binary-scanner/)"]
    C["Live TLS / PCAP Captures"] --> F["Go TLS Fingerprinter (tls-fingerprinter/)"]
    CFG["TLS Config Files (e.g., tls.conf)"] --> PG["Policy Gate Config Rules (policy-gate/)"]

    D --> G["Common Findings JSON"]
    E --> G
    F --> G
    PG --> CA["Config Adapter (cbom/config_adapter.py)"] --> G

    G --> K["Quantum Risk Scoring (risk_scoring.py / v2)"]
    K --> H["CycloneDX 1.6 CBOM Engine (cbom/)"]
    OWN["Ownership & Lifecycle Maps"] --> H
    H --> I["Combined CBOM (combined-cbom.json)"]
    I --> V["Dual CycloneDX 1.6 Validators"]
    I --> J["React & D3.js Dashboard (5s Auto-Refresh)"]

    K --> L["Remediation Bot (remediation-bot/)"]
    L --> M["Dry-Run Preview / Hardened Configs / GitHub PR"]
    M --> LC["Rescan-Verified Lifecycle Evidence"] --> H

    PR["Changed PR Files"] --> PG2["CI/CD Policy Gate (Rust AST Backend)"] --> RES["Pass (0) or Fail (1)"]
```

---

## Complete Module Descriptions

| Module | Path | Language / Tech | Primary Owner | Responsibility |
|---|---|---|---|---|
| **Native Rust AST Scanner** | `scanner-rust/` | Rust, Tree-sitter, `Cargo.lock` | Member 1 / Member 4 | Primary AST scanner for Python, Java, Go, C/C++ with filesystem & completeness hardening |
| **Python AST & Risk Engine** | `scanner-python/` | Python, Tree-sitter | Member 1 | Retained reference AST scanner + `risk_scoring.py` (`cryptobom-risk-v2`, `cryptobom-status-v1`) |
| **Binary & Container Scanner** | `binary-scanner/` | Rust (`goblin`, tar/OCI) | Member 2 | ELF signature/symbol scanning, stripped binaries, Docker/OCI image layers |
| **CI/CD Policy Gate** | `policy-gate/` | Python, YAML, GitHub Actions | Member 2 | Changed-file enforcement, Rust AST backend, extension-scoped TLS 1.0/1.1 config rules, allowlist |
| **TLS Fingerprinter** | `tls-fingerprinter/` | Go (`gopacket`, `libpcap`) | Member 3 | Live/PCAP TLS handshake & X.509 certificate metadata (incl. `certificate_dns_names`) |
| **Auto-Remediation Bot** | `remediation-bot/` | Go, GitHub REST API | Member 3 | Nginx/Apache/Go/Java templates, dry-run preview, safe-service skip, PR automation |
| **CBOM Engine** | `cbom/` | Python, CycloneDX 1.6 | Member 4 | Normalization, validation, dedup, ownership, native deps, `config_adapter.py`, lifecycle |
| **Schema Validation** | `schema-validation/` | Python, `jsonschema` | Member 2 | Independent CycloneDX 1.6 JSON Schema validator and regression tests |
| **Crypto-Agility Dashboard** | `dashboard/` | React, Vite, D3.js | Member 4 | Dependency graph, risk inventory, service rankings, readiness, trends, lifecycle, auto-refresh |

## Technology Stack

- **Systems / Scanners:** Rust (`tree-sitter`, `goblin`, `serde`, `clap`), Go (`gopacket`, `libpcap`, `crypto/x509`)
- **Analysis / Policy / CBOM:** Python 3 (`tree-sitter`, `PyYAML`, `jsonschema`, `referencing`), CycloneDX 1.6 JSON Schema
- **Visualization:** React, Vite, D3.js, ESLint
- **CI/CD & Testing:** GitHub Actions (`windows-latest`, `ubuntu-latest`), Cargo Test / Clippy / fmt, Go Test / Vet, Python `unittest`, Node `--test`, `npm audit`

## Repository Structure

```text
scanner-rust/        Native Rust + Tree-sitter AST scanner (primary backend)
scanner-python/      Reference Python AST scanner and risk_scoring.py (cryptobom-risk-v2)
binary-scanner/      Rust ELF binary and Docker/OCI container scanner
tls-fingerprinter/   Go TLS ClientHello/ServerHello & X.509 fingerprinter
remediation-bot/     Go remediation generator, templates & GitHub PR bot
cbom/                CycloneDX 1.6 engine, ownership/lifecycle configs & combined-cbom.json
dashboard/           React + D3.js interactive Crypto-Agility dashboard
policy-gate/         Changed-file CI/CD cryptographic policy gate & pre-commit example
schema-validation/   Independent CycloneDX 1.6 schema validator
samples/             Controlled multi-language mock-repo, ANSWER_KEY.md & binary fixtures
evidence/            Captured TLS, hybrid-e2e, remediation PR & E2E verification evidence
docs/                Audit, risk register, demo script, screenshots & module reports
reports/             Historical milestone and hardening reports
.github/             Issue templates and CI workflows (AST, Binary, Policy Gate)
```

---

## Official Week 1–4 Requirements & Implementation Mapping

| Week / Milestone | Official PDF Requirement | Member | Implementation & Evidence | Classification |
|---|---|---|---|---|
| **W1** | Rust + Tree-sitter AST scanner (Py, Java, Go, C++) | M1 | `scanner-rust/` (`14/14` tests, `71/71` reconstructed audit, `173/173` parity, CI `53183853295`). Earlier Python AST retained in `scanner-python/` as reference/compatibility backend. | **Implemented and verified** |
| **W1** | Go TLS fingerprinter (live + PCAP, ClientHello/ServerHello, X.509 cert) | M3 | `tls-fingerprinter/` (`17/17` tests incl. `certificate_dns_names` & JSON serialization, `tls10.pcap` replay, live-vs-offline notes) | **Implemented and verified** |
| **W1** | Common findings JSON format, `.gitignore`, issue templates | M4 | `docs/findings-format.md`, `.gitignore`, `.github/ISSUE_TEMPLATE/` | **Implemented and verified** |
| **W1** | `samples/mock-repo/` multi-language fixtures & answer key | M2 | `samples/mock-repo/ANSWER_KEY.md` (`19/19` automated + `27/27` binary/OCI fixture rows) | **Implemented and verified** |
| **W2** | Rust ELF binary & Docker/OCI layer scanner (no crash on stripped) | M2 | `binary-scanner/` (`67/67` Windows tests, `27/27` overlapping fixture rows, `10/10` Docker E2E) | **Implemented and verified** |
| **W2** | CycloneDX 1.6 CBOM generator (`metadata`, dedup, owner, deps) | M4 | `cbom/` (`179/179` tests, `metadata.tools`, `5` apps, `6` libs, `55` edges, `0` dangling refs) | **Implemented and verified** |
| **Mid** | Discovery Audit (`docs/discovery-audit.md`) | M3 | `19/19` mock answer key (`13` active AST + `1` header + `5` config), `27/27` binary/OCI rows, `10/10` Docker E2E | **Implemented and verified** |
| **Mid** | Strict CycloneDX 1.6 schema validation | M2 | `schema-validation/validate_cbom.py` & `cbom/schema_validator.py` (`12/12` tests, both pass on published CBOM) | **Implemented and verified** |
| **W3** | Quantum risk scoring (0–100, RSA-1024 Critical, hybrid Low, per-service) | M1 | `scanner-python/risk_scoring.py` (`82/82` tests; `Mosca's inequality` optional, not used) | **Implemented and verified** |
| **W3** | Auto-remediation bot (Nginx/Apache/Go/Java, dry-run, real PR, safe skip) | M3 | `remediation-bot/` (`34/34` tests, PRs `#2` & `#3`, `after/tls10.log` Nginx runtime-verified; `go vet` & `javac` pass) | **Implemented but partially verified** *(Apache/Go/Java not tested against live TLS servers)* |
| **W3** | Risk register (`docs/risk-register.md`, 8 required columns & named risks) | M1 | `20` rows (`RR-01..07`, `PR-01..06`, `SR-01..07`), 1–5 `L × I` scoring | **Implemented and verified** |
| **W4** | CI/CD Policy Gate (changed files, MD5/SHA-1 fail, clean pass, allowlist, workflow) | M2 | `policy-gate/` (`101/101` tests, Rust backend, full-repo `0` viol, PRs `#16`/`#17`, CI `53182393157`) | **Implemented and verified** |
| **W4** | React + D3.js dashboard (graph, readiness, trend, filters, auto-refresh) | M4 | `dashboard/` (`119/119` tests, live Chrome + 9 `final-v2/` PNGs, 5s auto-refresh, `0` console/net errors) | **Implemented and verified** |
| **Final** | README, demo script, screenshots | M4 | `README.md`, `docs/final-demo-script.md`, `docs/demo-evidence/final-v2/` | **Implemented and verified** |
| **Admin** | Presentation slides, viva, social media video, Projects board, cloud deploy | Team | External internship deliverables (`infotact-project-execution-handbook-v2.0.pdf`); cloud deploy not required by `PROJECT.pdf` | **Pending or unsupported** *(external / non-code)* |

---

## Installation & Prerequisites

- **Python 3.11+** (with `pip`)
- **Rust & Cargo** (stable toolchain matching `Cargo.lock`)
- **Go 1.24+** (matching `tls-fingerprinter/go.mod` and `remediation-bot/go.mod`)
- **Node.js 20+** and **npm**
- **Git**
- **libpcap** (Linux/macOS) or **Npcap** (Windows) for live TLS capture (PCAP replay works offline)

Install Python dependencies (from repository root):

```bash
python -m pip install -r cbom/requirements.txt -r scanner-python/requirements.txt jsonschema pyyaml
```

*(Windows PowerShell: use `python` or your virtual environment's `python.exe`.)*

---

## Running Each Module (Windows & Linux)

### 1. Source Code Scanning — Native Rust AST Scanner (Primary)

```powershell
# Windows PowerShell
cd scanner-rust
cargo build --locked --release
.\target\release\scanner-rust.exe ..\samples\mock-repo
cd ..
```

```bash
# Linux / macOS
cd scanner-rust
cargo build --locked --release
./target/release/scanner-rust ../samples/mock-repo
cd ..
```

Python reference / compatibility backend:

```bash
python scanner-python/ts_scanner.py samples/mock-repo --out findings-local.json
```

### 2. Binary & Docker/OCI Container Scanning

```powershell
# Windows PowerShell
cd binary-scanner
cargo build --locked --release
.\target\release\binary-signature-engine.exe --input ..\samples\mock-repo\binary_fixtures --signatures signatures.json --format cbom
# Docker / OCI archive scan:
docker save -o "$env:TEMP\my-image.tar" my-image:tag
.\target\release\binary-signature-engine.exe --input "$env:TEMP\my-image.tar" --signatures signatures.json --format cbom
cd ..
```

```bash
# Linux / macOS
cd binary-scanner
cargo build --locked --release
./target/release/binary-signature-engine --input ../samples/mock-repo/binary_fixtures --signatures signatures.json --format cbom
# Docker / OCI archive scan:
docker save -o /tmp/my-image.tar my-image:tag
./target/release/binary-signature-engine --input /tmp/my-image.tar --signatures signatures.json --format cbom
cd ..
```

### 3. TLS Fingerprinting (PCAP & Live)

```powershell
# Windows PowerShell — offline PCAP replay (writes tls-findings.json in cwd)
cd tls-fingerprinter
go run . weak-tls-lab\tls10.pcap
# Live interface capture (requires Npcap & capture privileges):
go run . -i "<interface>"
cd ..
```

```bash
# Linux / macOS — offline PCAP replay (writes tls-findings.json in cwd)
cd tls-fingerprinter
go run . weak-tls-lab/tls10.pcap
# Live interface capture (requires libpcap & capture privileges):
go run . -i "<interface>"
cd ..
```

*(Run a built binary from a temporary directory when you do not want to overwrite `tls-fingerprinter/tls-findings.json`.)*

### 4. Quantum Risk Scoring

```bash
python scanner-python/risk_scoring.py findings-local.json --out scored-findings.json
```

*(Supports JSON arrays and report objects across AST, binary, TLS, and config findings, including UTF-8 BOM inputs.)*

### 5. CBOM Generation & Dual Schema Validation

**Option A — Load the pre-validated published combined CBOM (`59` findings, `45` assets):**

```powershell
# Windows PowerShell
python schema-validation/validate_cbom.py cbom/examples/combined-cbom.json
Copy-Item cbom/examples/combined-cbom.json dashboard/public/cbom.json -Force
```

```bash
# Linux/macOS
python schema-validation/validate_cbom.py cbom/examples/combined-cbom.json
cp cbom/examples/combined-cbom.json dashboard/public/cbom.json
```

- **Windows CRLF checkout SHA-256:** `FE260B258685AE047C1451C1112B5DBBE61CB5998C3358909F2167AFE0F3E5BF`
- **Git LF blob SHA-256:** `15F709A77361DF97C2C277FC6E5864770209E62E03CA394F93B657C86E1AA114`
- **Git blob SHA-1:** `3c0b3de5c6981beb579ee97b6ec7109c012d32c9`

*(The two published CBOM copies match byte-for-byte within the same line-ending representation. Git LF storage and Windows CRLF checkouts produce different byte sequences and therefore different SHA-256 hashes; both files share the identical Git blob SHA-1 on `origin/main` and `cfdc057`.)*

**Option B — Generate a new inventory (`cbom/cbom-output.json`) and validate with both validators:**

```bash
python cbom/cbom_engine.py findings-local.json binary-scanner/examples/cbom/binary-fixtures.json tls-fingerprinter/tls-findings.json
python cbom/schema_validator.py
python schema-validation/validate_cbom.py cbom/cbom-output.json
```

*(Note: `cbom/schema_validator.py` reads `cbom/cbom-output.json` directly, whereas `schema-validation/validate_cbom.py` accepts a file path. Option B does not overwrite `cbom/examples/combined-cbom.json`.)*

### 6. React & D3.js Dashboard

```bash
cd dashboard
npm ci
npm run dev
```

Open the local URL printed by Vite. Key features: overview KPIs, Quantum Readiness Score (honest `N/A` when classification or scan completeness is insufficient), D3.js force-directed native dependency graph, Top Risky Services, expandable finding evidence (incl. `certificate_dns_names`, `negotiated_group`, `offered_cipher_suites`, `supported_groups`, verification status), search & severity filters, historical trend chart, remediation lifecycle panel, and 5-second automatic refresh.

### 7. Remediation Bot & Safety Controls

```powershell
# Windows PowerShell — dry-run preview (default, writes no files & opens no PR)
cd remediation-bot
go run . -input ..\evidence\member3-final\hybrid-e2e\before\tls-scored.json -output-dir "$env:TEMP\rem-preview" -dry-run
# Live GitHub PR mode (authorized test repos only; prompt securely without echoing token)
$sec = Read-Host -Prompt "Enter GitHub Token" -AsSecureString
$env:GITHUB_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
go run . -input "<scored.json>" -output-dir "$env:TEMP\rem-out" -github-owner "<owner>" -github-repo "<repo>" -github-publish
Remove-Item Env:GITHUB_TOKEN -ErrorAction SilentlyContinue
cd ..
```

```bash
# Linux / macOS — dry-run preview (default, writes no files & opens no PR)
cd remediation-bot
go run . -input ../evidence/member3-final/hybrid-e2e/before/tls-scored.json -output-dir /tmp/rem-preview -dry-run
# Live GitHub PR mode (authorized test repos only; read token without shell history exposure)
read -rsp "Enter GitHub Token: " GITHUB_TOKEN && echo && export GITHUB_TOKEN
go run . -input "<scored.json>" -output-dir /tmp/rem-out -github-owner "<owner>" -github-repo "<repo>" -github-publish
unset GITHUB_TOKEN
cd ..
```

Safety controls: dry-run default, normalized host/port mapping, explicit safe-service skipping (`safe-service-test.log`), `REVIEW REQUIRED` for binary findings, path-traversal/symlink rejection, and strict env-var token auth. Generated remediation proposals and test-repo PRs do **not** represent deployed production fixes.

### 8. CI/CD Policy Gate Demonstration

```powershell
# Windows PowerShell
python policy-gate\policy_gate.py --repo . --policy policy-gate\policy.yaml --ast-backend rust --rust-scanner scanner-rust\target\release\scanner-rust.exe
```

```bash
# Linux / macOS
python policy-gate/policy_gate.py --repo . --policy policy-gate/policy.yaml --ast-backend rust --rust-scanner scanner-rust/target/release/scanner-rust
```

Full-repository check result on release baseline: `413` tracked files (`20` non-excluded binaries skipped → `393` reported candidate files; `76` excluded paths; `317` non-excluded text files scanned), **`0` violations, `0` errors** (`exit 0`).

Verified GitHub Actions demonstration PRs (closed, unmerged):
- Weak cryptography PR (`#16`, expected failure): run [`52740938098`](https://github.com/darshanug/CryptoBOM-Guard/actions/runs/52740938098) (`failure`), binary [`52740938044`](https://github.com/darshanug/CryptoBOM-Guard/actions/runs/52740938044) (`success`)
- Compliant cryptography PR (`#17`, expected pass): run [`52741088289`](https://github.com/darshanug/CryptoBOM-Guard/actions/runs/52741088289) (`success`), binary [`52741088249`](https://github.com/darshanug/CryptoBOM-Guard/actions/runs/52741088249) (`success`)

---

## Latest Verified Automated Testing Results

### Fresh Local Phase 20 Full 9-Suite Regression (**625 / 625 passed, 0 failed**)

*Executed locally on the Phase 20 working tree (`integration/final-release-v2` @ `1647710`, identical application source code to `cc1d929`, `cfdc057`, and merged `main` @ `b7d4544`). Remote GitHub Actions CI results are reported separately below.*

| Module | Passed | Failed | Checks |
|---|---:|---:|---|
| CBOM engine (`cbom`) | 179 | 0 | `unittest discover` |
| React dashboard (`dashboard`) | 119 | 0 | `npm test`, `eslint`, `vite build`, `npm audit` (`0` vuln) |
| CI/CD policy gate (`policy-gate`) | 101 | 0 | `unittest discover` (incl. Rust backend & TLS 1.0/1.1 rules) |
| AST scanner & risk scoring (`scanner-python`) | 82 | 0 | `unittest discover` (must run from `scanner-python/`) |
| Binary scanner (`binary-scanner`, Windows) | 67 | 0 | `cargo test --locked` (`24` unit + `43` CLI) |
| Remediation bot (`remediation-bot`, Go) | 34 | 0 | `go vet ./...`, `go test -v ./...` |
| TLS fingerprinter (`tls-fingerprinter`, Go) | 17 | 0 | `go vet ./...`, `go test -v ./...` |
| Native Rust AST scanner (`scanner-rust`) | 14 | 0 | `cargo fmt --check`, `cargo clippy --locked -D warnings`, `cargo test --locked` |
| Schema validation (`schema-validation`) | 12 | 0 | `unittest discover` |
| **Fresh Total** | **625** | **0** | **Zero failures** |

*Historical totals (retained for traceability): `0effc5f` (`462`), `dc05cbe` (`509`), `4aeccd9`/`4a7fb16` (`549`), `146f645`/`5e4477a` (`569`), `0258851` (`623`). Go counts represent top-level tests. Member 2 additionally reported `72` passing Linux binary scanner tests (not added to the Windows total).*

### Audit, Parity, E2E & Published CBOM Summary

- **Reconstructed AST audit (`scanner-rust/verify_independent_audit.py`):** `71 / 71` assertions passed (reconstructed from the 4 fixture files; standalone original 71-row file was absent).
- **Exact Python/Rust finding parity:** `173 / 173` exact matches (`samples/mock-repo` `40`, `scanner-python/samples` `47`, audit fixtures `86`).
- **Official 19-case mock answer key:** `19 / 19` accounted & automated (`13` active AST + `1` AST header presence + `5` automated `policy-gate` config detections).
- **Binary/container fixture audit (`binary-signature-engine`):** `27 / 27` exact fixture-row matches (`13/13` `binary_fixtures/`, `7/7` `weak_image_classic.tar`, `7/7` `weak_image_oci.tar`; overlapping on `weak_service.elf`, not 27 unique vulnerabilities).
- **Docker E2E verification (`docs/evidence/docker-e2e-verification.md`):** `10 / 10` exact match (`missed=0 extra=0`, exit `0`; non-fatal BuildKit provenance attestation warning).
- **Live isolated headless Chrome verification:** `59` findings, `45` assets (`30/45` safety classified, `40/45` [`88.9%`] exposure assessed), `19` obs, `62.9` avg risk, `N/A` readiness, D3 graph (`64` SVG nodes, `61` edges/paths), MD5 filter (`Showing 10 of 45`), severity filter, reset, `40` expandable evidence panels (incl. TLS cert metadata), live 5-second auto-refresh (`N/A → 33.3% → 50.0% → N/A`, `5` polls), `0` console/network errors. Fresh screenshots saved in `docs/demo-evidence/final-v2/`.
- **Remediation progress:** `1 / 46` (`2.17%`) `rescan_verified` (`TLS-127-0-0-1-8460-002F`, residual `RSA-2048` `68 high`); proposed recommendations & opened PRs never count as verified fixes.
- **GitHub Actions CI:** PR `#21` (`cfdc057`) `4/4` jobs green (`53182393162`, `53182393130`, `53182393157`); post-merge `main` (`b7d4544`) `Rust AST Scanner` (`53183853295`) green on both Ubuntu & Windows.

---

## Real-World Open-Source Testing Evidence

See [docs/real-world-testing/README.md](docs/real-world-testing/README.md):
- **`psf/requests` (`c184a0aa7339f34552864ca8adcd1b9b5191e9ea`, native Rust AST, 2 Jan 2027):** `37` files, `0` skipped, `0` parse errors, **`14` findings** (`9` library imports, `1` `MD5`, `2` `SHA-1`, `1` `SHA-256`, `1` `SHA-512`; `+2` inventory findings vs historical Python scan `12`).
- **`pallets/itsdangerous` (`672971d66a2ef9f85151e53283113f33d642dabd`, native Rust AST, 2 Jan 2027):** `15` files, `0` skipped, `0` parse errors, **`5` findings** (`4` library imports, `1` `SHA-1` `broken/high`).

*(Algorithm detection does not prove runtime exploitability.)*

## Security Considerations

- Discovery is rule-based and signature-based — **non-exhaustive** (cannot guarantee zero false negatives on arbitrary codebases or obfuscated binaries).
- Never commit API tokens, credentials, or private keys (release hygiene scan: `SECRET_HITS=0`, `XSS_HITS=0`, `npm audit`: `0` known vulnerabilities).
- Algorithm-aware integer-only key-size validation rejects implausible or fractional values; invalid metadata cannot produce a `safe` status.
- Fail-closed AST & policy enforcement on syntax errors, invalid UTF-8, oversized files, and incomplete reports (`scan_status: incomplete` rejected by default).
- Incomplete inventory handling: Quantum Readiness is withheld (`N/A`) whenever classification or scan completeness is insufficient.
- Remediation proposals and test-repo pull requests do **not** establish deployed production fixes.
- Branch protection rules on `main` could **not** be independently verified via the unauthenticated GitHub REST API (`HTTP 401 Unauthorized`).
- Bounded file-size, aggregate-byte, entry-count, source-file, and directory-depth limits; symlink/reparse-point and identity guards.
- Dashboard enforces a 10 MiB streaming response limit and minimum 1000 ms refresh interval.
- Remediation bot enforces dry-run defaults, safe-service skipping, and path-traversal/symlink rejection.

## Known Limitations & Implementation Deviations

- **Rust vs Python AST history:** The original project spec proposed Rust + Tree-sitter; Week 1–4 initially shipped Python + Tree-sitter (`scanner-python/`). Native Rust + Tree-sitter (`scanner-rust/`) now fulfills the original requirement as the primary backend while `scanner-python/` remains retained for reference and hosts `risk_scoring.py`.
- **Full-inventory Quantum Readiness (`N/A`):** Intentionally withheld because safety classification is `30/45` (`66.7%`) and combined `scan_status` is `unverified`. Numeric readiness (`33.3% → 50.0%`) is verified on controlled complete snapshots.
- **Authoritative production metadata:** `[DEMO]` ownership, Tier-0 criticality, sensitivity, and retention values are controlled demonstration inputs, not production CMDB evidence.
- **TLS metadata limits:** TLS 1.2 negotiated groups are not currently collected; certificate validity/verification statuses require active inspection; lab self-signed/IP-SAN verification failure is preserved accurately.
- **Remediation template runtime checks:** `nginx.conf` is runtime-verified (`after/tls10.log`); `go_tls.go` passes `go vet` (`go1.26.5`); `java_tls.java` compiles (`javac 25.0.2`); `apache.conf` is generation-verified only. Live PRs `#2`/`#3` are historical evidence on `Afifafirdous/cryptobom-remediation-test`.
- **Policy gate scope:** Extension-scoped TLS 1.0/1.1 config rules do not cover extensionless config files.
- **Docker provenance warning:** Non-fatal BuildKit in-toto/SLSA provenance attestation warning on stderr during OCI archive scanning (`10/10` findings matched, exit `0`).
- **Remediation bot UTF-8 BOM:** Go `encoding/json` rejects UTF-8 BOM inputs (`0` project-generated JSON files contain a BOM).
- **Windows TOCTOU:** Windows stdlib lacks kernel-atomic `O_NOFOLLOW` + POSIX inode/dev `fstat` (mitigated via pre/post-open identity and reparse-point checks).
- **Unlocated historical artifact:** Member 3's separately reported `27/27` binary/container remediation cross-check artifact has not been located (distinct from the reproduced `27/27` overlapping fixture-row audit).
- **External submission items:** Final Review slides, viva, attendance, social media video, and GitHub Projects board updates remain outside the repository. Cloud production deployment is outside `PROJECT.pdf` scope.

## Documentation Links

- [Common Findings Format](docs/findings-format.md) · [CBOM Mapping](docs/cbom-mapping.md) · [Ownership & Dependencies](cbom/OWNERSHIP_AND_DEPENDENCIES.md)
- [Native Rust AST Scanner](scanner-rust/README.md) · [Python AST & Risk Scoring](scanner-python/README.md)
- [Binary Scanner](binary-scanner/README.md) · [Member 2 Modules](docs/MEMBER2_MODULES.md) · [Docker E2E Evidence](docs/evidence/docker-e2e-verification.md)
- [Policy Gate](policy-gate/README.md) · [Schema Validation](schema-validation/README.md) · [Schema Report](docs/SCHEMA_VALIDATION_REPORT.md)
- [TLS Fingerprinter Notes](docs/tls-fingerprinter-notes.md) · [Remediation Bot](remediation-bot/README.md) · [Member 3 Report](docs/member3-final-report.md)
- [CBOM Engine](cbom/README.md) · [Dashboard](dashboard/README.md) · [Combined CBOM Example](cbom/examples/combined-cbom.json)
- [Risk Register (8-Column)](docs/risk-register.md) · [Discovery Audit](docs/discovery-audit.md) · [Real-World Testing](docs/real-world-testing/README.md)
- [Dashboard Screenshots (`final-v2/`)](docs/demo-evidence/README.md) · [Final Demo Script](docs/final-demo-script.md) · [Final Acceptance Checklist](docs/final-acceptance-checklist.md) · [Week 4 Demo Guide](docs/week4-demo-guide.md)

## Final Project Acceptance Summary

- **Already merged into `main` (`b7d4544`, PR `#21`):** All four member workstreams (`scanner-rust/`, `scanner-python/risk_scoring.py`, `binary-scanner/`, `policy-gate/`, `tls-fingerprinter/`, `remediation-bot/`, `cbom/`, `schema-validation/`, `dashboard/`), published `59`-finding CycloneDX 1.6 CBOM, 8-column `docs/risk-register.md`, `docs/discovery-audit.md`, `docs/final-acceptance-checklist.md`, `625/625` local regression suite (`1647710`), `173/173` exact Python/Rust parity, `71/71` reconstructed AST assertions, `19/19` automated mock answer-key detections, `27/27` overlapping binary/container fixture rows, `10/10` Docker E2E match, dual CycloneDX 1.6 validators, live headless Chrome verification + 5s auto-refresh, PR `#21` CI (`4/4` green on `cfdc057`), and post-merge `main` CI (`53183853295` green on Ubuntu & Windows).
- **Documentation & evidence closure pending merge (PR `#22`, `fix/final-compliance-closure`, open):** Updated `README.md`, `docs/final-demo-script.md`, `docs/real-world-testing/README.md` (Phase 24 native Rust OSS scans), and `docs/demo-evidence/final-v2/` (9 fresh headless Chrome screenshots). These updates are **not** yet on `main`.

## Contribution Guidelines

Develop on feature branches, run relevant regression suites before opening a pull request, never commit tokens or keys, and obtain teammate review before merging to `main`.
