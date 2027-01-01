# CryptoBOM-Guard

**Automated Cryptographic Inventory & Crypto-Agility Engine**

Domain: Post-Quantum Readiness and Cryptographic Governance

## Overview

CryptoBOM-Guard discovers cryptographic assets across source code,
compiled binaries, container images and TLS network traffic.

It combines scanner findings into a standardized CycloneDX 1.6
Cryptographic Bill of Materials (CBOM), integrates quantum risk
metadata and visualizes cryptographic dependencies through a
React and D3.js dashboard.

The project also includes a cryptographic policy gate and a
remediation bot to support migration planning.

## Project Objectives

- Discover cryptographic algorithms and weak implementations.
- Identify cryptographic signatures in binaries and containers.
- Inspect TLS cipher suites and certificate metadata.
- Generate and validate a standardized cryptographic inventory.
- Assess quantum exposure and prioritize cryptographic risks.
- Visualize dependencies and quantum readiness.
- Support remediation planning and automated pull requests.
- Prevent deprecated cryptography through CI/CD policies.

## Architecture

```mermaid
flowchart TD
    A[Source Code] --> D[AST Scanner]
    B[Binaries and Containers] --> E[Binary Scanner]
    C[TLS Traffic] --> F[TLS Fingerprinter]

    D --> G[Common JSON Findings]
    E --> G
    F --> G

    G --> H[CBOM Engine]
    H --> I[CycloneDX 1.6 CBOM]
    I --> J[React and D3 Dashboard]

    G -. Risk enrichment .-> K[Quantum Risk Scoring]
    K -. Risk metadata .-> H

    K -. Targeted findings .-> L[Remediation Bot]
    L -. Recommendation integration .-> H
    L --> M[Configuration Preview or GitHub PR]

    N[Changed Source Files] --> O[CI/CD Policy Gate]
    O --> P[Policy Pass or Fail]
```

Solid arrows represent implemented module workflows.
Dashed arrows represent enrichment and integration paths
that require further end-to-end verification.

## Project Modules

| Module | Technology | Responsibility |
|---|---|---|
| AST Scanner | Python, Tree-sitter | Member 1 |
| Quantum Risk Scoring | Python | Member 1 |
| Binary Scanner | Rust | Member 2 |
| CI/CD Policy Gate | Python, GitHub Actions | Member 2 |
| TLS Fingerprinter | Go, gopacket, libpcap | Member 3 |
| Remediation Bot | Go, GitHub API | Member 3 |
| CBOM Engine | Python, CycloneDX 1.6 | Member 4 |
| Dashboard | React, D3.js | Member 4 |

## Repository Structure

    scanner-python/      Source code scanner and risk scoring
    binary-scanner/      Binary and container signature scanner
    tls-fingerprinter/   Passive TLS analysis
    remediation-bot/     Remediation configuration generation
    cbom/                Inventory generation and validation
    dashboard/           React and D3 visualization
    policy-gate/         Changed-file cryptographic policy checks
    schema-validation/   Independent CBOM validation
    samples/             Intentional test fixtures
    docs/                Technical documentation
    reports/             Project progress reports
    .github/workflows/   Continuous integration workflows

## Prerequisites

- Python 3
- Rust and Cargo
- Go compatible with the module go.mod files
- Node.js and npm compatible with the dashboard dependencies
- Git
- libpcap or a compatible capture environment for TLS analysis

Use the dependency manifests and individual module guides
for installation details.

## Quick Start: Integrated Inventory Demo (Windows PowerShell)

Run the following commands from the repository root.

Install the CBOM dependencies:

    python -m pip install -r cbom/requirements.txt

Option A — Inspect the pre-validated published combined CBOM (`cbom/examples/combined-cbom.json`, 59 findings, 45 cryptographic assets, Windows CRLF checkout SHA-256 `FE260B258685AE047C1451C1112B5DBBE61CB5998C3358909F2167AFE0F3E5BF` / Git LF blob SHA-256 `15F709A77361DF97C2C277FC6E5864770209E62E03CA394F93B657C86E1AA114`):

    python schema-validation/validate_cbom.py cbom/examples/combined-cbom.json
    Copy-Item cbom/examples/combined-cbom.json dashboard/public/cbom.json -Force

Option B — Generate a new inventory to `cbom/cbom-output.json` from previously recorded scanner reports (this does **not** reproduce the exact published 59-finding acceptance dataset), validate it with both CycloneDX 1.6 validators, and publish it to the dashboard:

    python cbom/cbom_engine.py findings-local.json binary-scanner/examples/cbom/binary-fixtures.json tls-fingerprinter/tls-findings.json
    python cbom/schema_validator.py
    python schema-validation/validate_cbom.py cbom/cbom-output.json
    Copy-Item cbom/cbom-output.json dashboard/public/cbom.json -Force

Note: `cbom/cbom_engine.py` writes to `cbom/cbom-output.json` (which `cbom/schema_validator.py` reads directly). It does **not** overwrite `cbom/examples/combined-cbom.json`. Running Option B replaces `dashboard/public/cbom.json`; re-run Option A to restore the published acceptance dataset to the dashboard. `cbom/requirements.txt` installs `jsonschema>=4.18,<5` (including `referencing`), covering both schema validators.

Start the dashboard:

    cd dashboard
    npm ci
    npm run dev

Open the local URL printed by Vite.

Option B uses previously generated scanner reports unless you rerun the scanners first.

## Dashboard Capabilities

- Cryptographic inventory and scanner observations
- Algorithm and severity filtering
- Risk scores and supporting evidence
- Native certificate and public-key relationships
- Interactive D3 dependency graph
- Quantum safety classification colors
- Quantum Readiness Score and historical snapshots
- Service-level risk prioritization
- Remediation recommendation coverage
- Automatic refresh of the loaded CBOM snapshot

Missing risk scores, safety classifications and service mappings
are represented as unavailable rather than invented.

Recommendation coverage does not represent verified fixes.

## Automated Testing

Python dependencies for AST scanning, schema validation and policy gate:

    python -m pip install -r scanner-python/requirements.txt jsonschema pyyaml

AST scanner and risk scoring (**must be run from `scanner-python/`** because
`test_scanner.py` uses a relative `samples/` directory):

    cd scanner-python
    python -m unittest discover -s . -p "test_*.py" -v
    cd ..

From the repository root:

    python -m unittest discover -s cbom -p "test_*.py" -v

    python -m unittest discover -s policy-gate -p "test_*.py" -v

    python -m unittest discover -s schema-validation -p "test_*.py" -v

Schema validation of the published combined CBOM:

    Copy-Item cbom/examples/combined-cbom.json cbom/cbom-output.json -Force
    python cbom/schema_validator.py
    python schema-validation/validate_cbom.py cbom/examples/combined-cbom.json

`cbom/schema_validator.py` expects `cbom/cbom-output.json`, whereas
`schema-validation/validate_cbom.py` accepts a file path argument.

Dashboard:

    cd dashboard
    npm test
    npm run lint
    npm run build

Binary scanner (return to the repository root first):

    cd binary-scanner
    cargo test --locked

TLS fingerprinter and remediation bot:

    go test -v ./...

Run the Go command separately inside each Go module.

## Historical Baseline Verification (`0effc5f`)

*Superseded by the final release verification below; retained for traceability.*

| Check | Historical baseline |
|---|---:|
| AST input findings | 47 |
| Binary input findings | 13 |
| TLS input findings | 1 |
| Total unique findings | 61 |
| Invalid findings | 0 |
| Duplicate findings | 0 |
| Cryptographic asset entries | 43 |
| Scanner observations | 23 |
| Total passing tests across 8 suites | 462 |

One TLS finding can produce multiple related cryptographic
asset entries. Asset entries are therefore not equivalent
to the number of original scanner findings.

These results establish compatibility with the tested inputs.
They do not establish exhaustive discovery accuracy.

## Known Limitations

- The AST scanner uses Python and Tree-sitter rather than
  the Rust implementation originally proposed.
- Discovery is rule-based and signature-based, not exhaustive.
- TLS inspection depends on available handshake evidence.
- Certificate entries represent observed metadata.
- Data sensitivity, retention scoring, per-service risk aggregation, and
  Tree-sitter AST policy gate integration are implemented and locally verified;
  controlled demo service metadata is not authoritative production metadata.
- Remote GitHub Actions verification and required branch protection remain
  pending independent verification.
- Five Nginx configuration weaknesses in `samples/mock-repo/configs/tls.conf`
  were manually verified, not detected by automated AST scanning.
- Actual quantum readiness remains unavailable (`N/A`) when safety
  classifications are incomplete.
- Structured remediation recommendation integration is verified using mocked
  API tests and dry-run previews; live GitHub PR publishing remains unverified.
- The published combined CBOM (`cbom/examples/combined-cbom.json` and
  `dashboard/public/cbom.json`, identical SHA-256 hashes) includes historical
  TLS capture evidence (`weak-tls-lab/tls10.pcap`) and controlled acceptance
  fixtures.
- The Windows binary archive path regression was resolved; all 67 applicable
  Windows tests passed.
- Presentation, final rehearsal, updated dashboard screenshots, team approval,
  and final submission remain pending. Production/cloud deployment is outside
  the original required project scope (not a pending mandatory deliverable).

## Security Guidelines

- Scan only authorized repositories, binaries and network traffic.
- Never commit access tokens, credentials or private keys.
- Use dry-run mode when evaluating remediation configurations.
- Review generated configurations before deployment.
- Publish test pull requests only to authorized repositories.
- Treat intentionally weak cryptographic samples as test fixtures.

## Documentation

- [Common Findings Format](docs/findings-format.md)
- [CBOM Mapping](docs/cbom-mapping.md)
- [CBOM Engine](cbom/README.md)
- [Dashboard](dashboard/README.md)
- [AST Scanner](scanner-python/README.md)
- [Binary Scanner](binary-scanner/README.md)
- [TLS Demonstration](docs/week4-demo-guide.md)
- [Discovery Audit](docs/discovery-audit.md)
- [Policy Gate](policy-gate/README.md)
- [Schema Validation](schema-validation/README.md)
- [Remediation Bot](remediation-bot/README.md)
- [Member 2 Final Module Report](docs/MEMBER2_MODULES.md)
- [Combined CBOM Example](cbom/examples/combined-cbom.json)
- [Dashboard Demonstration Evidence](docs/demo-evidence/README.md)
- [Final Demonstration Script](docs/final-demo-script.md)
- [Final Acceptance Checklist](docs/final-acceptance-checklist.md)

## Contribution Guidelines

Develop on feature branches, use meaningful commits, run
relevant tests and obtain teammate review before merging.

## Project Goal

Improve cryptographic visibility and support evidence-based
migration toward crypto-agile and quantum-resistant systems.

## Independent Real-World Testing (Historical)

*Historical assessment conducted prior to the latest AST scanner and
`cryptobom-risk-v2` updates; not rerun with the latest scanner.*

CryptoBOM-Guard was evaluated against the open-source
Python Requests repository.

- 37 source files scanned.
- 12 cryptographic findings identified.
- 3 legacy algorithm calls manually examined.
- 9 informational library-import observations.
- Both CycloneDX 1.6 schema validators passed.

See the [real-world testing report](docs/real-world-testing/README.md)
for reproduction instructions, findings, limitations,
validated CBOM and dashboard evidence.

## Recorded Module Verification Results

Verification date: 1 January 2027 (`integration/final-release-v2`, all four members integrated).

| Module | Passed tests |
|---|---:|
| CBOM engine (`cbom`) | 179 |
| React dashboard (`dashboard`) | 119 |
| CI/CD policy gate (`policy-gate`, incl. Rust backend & TLS 1.0/1.1 config rules) | 101 |
| AST scanner and risk scoring (`scanner-python`, reference + `risk_scoring.py`) | 82 |
| Binary scanner (`binary-scanner`, Windows) | 67 |
| Remediation bot (`remediation-bot`, Go) | 34 |
| TLS fingerprinter (`tls-fingerprinter`, Go) | 17 |
| Native Rust AST scanner (`scanner-rust`, Tree-sitter) | 14 |
| Independent schema validation (`schema-validation`) | 12 |
| **Total** | **625** |

*Native Rust + Tree-sitter AST scanner (`scanner-rust/`) implements the original Rust AST requirement for Python, Java, Go, and C/C++ with exact finding parity (`173/173`) against the retained Python reference scanner (`scanner-python/`). `scanner-python/risk_scoring.py` remains the risk engine (`cryptobom-risk-v2`). PR `#21` (`cfdc057`) passed `4/4` CI checks and was merged to `main` (`b7d4544`); post-merge CI run `53183853295` passed on both `windows-latest` and `ubuntu-latest`.*

See [`scanner-rust/README.md`](scanner-rust/README.md) and [`cbom/OWNERSHIP_AND_DEPENDENCIES.md`](cbom/OWNERSHIP_AND_DEPENDENCIES.md) for reproducible commands, ownership mapping, native CycloneDX 1.6 dependencies, and lifecycle evidence contracts.

These results were collected freshly across all nine module test runs during Phase 20 (**625/625 passed, 0 failed**).
Go counts represent top-level tests. Prior historical totals: `0effc5f` (462),
`dc05cbe` (509), `4aeccd9`/`4a7fb16` (549), `146f645`/`5e4477a` (569), `0258851` (623).

Member 2 additionally reported 72 passing Linux binary scanner
tests, including five Unix-specific tests, and verified Docker `29.10.1` E2E
OCI image scanning (`docs/evidence/docker-e2e-verification.md`). These are not
added to the Windows total.

### Final End-to-End Acceptance Summary (2 January 2027)

- **Reconstructed AST audit**: `71/71` assertions passed (`scanner-rust/verify_independent_audit.py`).
- **Exact Python/Rust parity**: `173/173` exact match (`samples/mock-repo` 40, `scanner-python/samples` 47, 4 audit fixtures 86).
- **Automated 5-item Nginx config detection (`samples/mock-repo/configs/tls.conf`)**: `5/5` detected by `policy-gate` (`TLS1.0`, `TLS1.1`, `DES`, `RC4`, `MD5`) and exported to CBOM via `cbom/config_adapter.py` (`source: "config"`).
- **Published combined CBOM** (`cbom/examples/combined-cbom.json` & `dashboard/public/cbom.json`, byte-identical — Windows CRLF checkout SHA-256 `FE260B258685AE047C1451C1112B5DBBE61CB5998C3358909F2167AFE0F3E5BF`, Git LF blob SHA-256 `15F709A77361DF97C2C277FC6E5864770209E62E03CA394F93B657C86E1AA114`, Git blob SHA-1 `3c0b3de5c6981beb579ee97b6ec7109c012d32c9`): **59 findings** (`40` Rust AST + `13` binary + `1` post-fix TLS + `5` config), `0` invalid, **45 cryptographic assets** (`40/45` scored, **`30/45` (`66.7%`) classified**: `23` broken, `7` vulnerable, `10` unknown, `5` unscored TLS child assets), `19` scanner observations, `62.9` average risk, `5` apps, `6` libraries, `14` dependency nodes, `55` dependency edges, `scan_status: unverified`, Quantum Readiness Score `N/A`. Both CycloneDX 1.6 validators passed.
- **Reproducible configs**: `cbom/config/final-ownership-map.json` and `cbom/config/final-lifecycle.json` (`TLS-127-0-0-1-8460-002F` genuine `rescan_verified` from Member 3 `hybrid-e2e`, `after/tls10.log` explicit TLS 1.0 rejection, residual `RSA-2048` risk `68 high`; PR `#3` merge status not assumed).
- **Live dashboard evidence**: Verified in isolated headless Chrome against the `59`-finding `FE260B25...` CBOM (overview, D3 graph `64` SVG nodes / `61` edges, MD5 search filter, severity filter, reset, `40` expandable evidence panels, live 5s auto-refresh `N/A → 33.3% → 50.0% → N/A`, `0` console/network errors). *(Historical `31 Dec 2026` baseline screenshots in `docs/demo-evidence/final/` reflect `56` findings / `44` assets / `11193912...`.)*

### Implemented Security Controls

*These controls reduce specific failure and misuse risks; they do not eliminate all security risks.*

- Fail-closed AST scanning and policy enforcement (`scan_source_with_meta()` required; syntax errors, invalid UTF-8, oversized supported source files, and missing Tree-sitter deps fail closed).
- Incomplete scan rejection and completeness propagation (`complete`, `incomplete`, `unverified` determined in a single read and exported to CBOM metadata).
- File-size, aggregate byte, visited-entry, source-file, and directory-depth limits with symlink/reparse-point and `lstat`/`fstat` identity checks.
- Algorithm-aware integer-only key-size validation (invalid key sizes cannot produce `safe` status).
- External `--ast-findings` validation (strictly additive; incomplete external reports rejected).
- Dashboard bounded streaming response-size limit (10 MiB) and refresh-interval normalization with a minimum interval (1000 ms).
- Duplicate `bom-ref` validation for cryptographic assets and observation caps in dashboard parsers.
- Accurate readiness qualification (withholds percentage and warns when inventory is `incomplete` or classifications are incomplete).

### Outstanding Limitations & Pending Items

- Python/Tree-sitter AST implementation instead of the originally proposed Rust AST.
- Official 19-case mock audit has 13 automated active-usage detections, 1 header-presence detection, and 5 manually verified configuration weaknesses (no claim of 100% automated discovery or complete quantum safety).
- Integrated `TLS -> Remediation -> CBOM` E2E verification passed locally using `evidence/e2e/tls-findings-with-service.json`; recreated lab captures (`evidence/recreated-lab/`) and historical captures (`evidence/historical-tls10/`) are distinct from the published `weak-tls-lab/tls10.pcap` replay.
- Member 3 provided live test-repo PR evidence (`https://github.com/Afifafirdous/cryptobom-remediation-test/pull/2`, sample findings) alongside mocked API and dry-run verification; generated remediation proposals do **not** represent deployed production fixes.
- Production policy allow-list has been scoped to reviewed reference-only lines (which never suppress AST findings) and exact inspected data/evidence files; full-repository policy gate checked `331` candidate files (`252` scanned, `46` excluded, `33` binary skipped) with `0` violations and `0` errors, and all 7 production files block injected weak calls.
- Five Member 2 remote GitHub Actions CI runs were independently verified via the GitHub REST API (see *Policy Gate Demonstration* below); required branch protection remains unverified.
- Controlled demonstration metadata (`[DEMO]`) is not authoritative production metadata.
- Updated dashboard screenshots captured (`docs/demo-evidence/final/`); final team approval, presentation, rehearsal, and submission remain pending.

### Policy Gate Demonstration (Verified Remote CI Runs)

- Weak cryptography PR (`closed`, unmerged): https://github.com/darshanug/CryptoBOM-Guard/pull/16
- Compliant cryptography PR (`closed`, unmerged): https://github.com/darshanug/CryptoBOM-Guard/pull/17

Independently verified GitHub Actions runs:
- `52740938098` — `Crypto Policy Gate` on `demo/weak-crypto-gate` (`2fa62e7`): `completed` / **`failure`** (expected)
- `52740938044` — `Rust Binary Scanner` on `demo/weak-crypto-gate` (`2fa62e7`): `completed` / **`success`**
- `52741088289` — `Crypto Policy Gate` on `demo/clean-crypto-gate` (`3575fe6`): `completed` / **`success`** (expected)
- `52741088249` — `Rust Binary Scanner` on `demo/clean-crypto-gate` (`3575fe6`): `completed` / **`success`**
- `52940731208` — `Crypto Policy Gate` on `fix/member2-policy-allowlist` (`09f6639`): `completed` / **`success`**

### Discovery and Remediation Verification

- Official 19-case mock-repo audit: 19/19 accounted for (13 automated active-usage detections, 1 automated header-presence detection, 5 manually verified Nginx configuration entries).
- Original `scanner-python/samples/` planted-weakness checks: 27/27 non-import detections + 20 library imports (47 total).
- Independent 71-case AST audit: 71/71 pass (up from historical 37 pass / 34 fail).
- Mock GitHub PR workflow: eight API operations verified locally; separate live test-repository PR `#2` (`Afifafirdous/cryptobom-remediation-test`) verified with supplied fixture findings (see `docs/discovery-audit.md` §8G). No separate `27/27` binary/container remediation cross-check commit is present.

These results do not establish exhaustive real-world discovery
accuracy or deployed production remediation.
