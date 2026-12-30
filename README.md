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

## Quick Start: Integrated Inventory Demo

Run the following commands from the repository root.

Install the CBOM dependencies:

    python -m pip install -r cbom/requirements.txt

Generate an inventory from the committed scanner reports:

    python cbom/cbom_engine.py findings-local.json binary-scanner/examples/cbom/binary-fixtures.json tls-fingerprinter/tls-findings.json

Validate the generated inventory:

    python cbom/schema_validator.py

On Windows PowerShell, copy the inventory into the dashboard:

    Copy-Item cbom/examples/combined-cbom.json dashboard/public/cbom.json -Force

On Linux or macOS:

    cp cbom/examples/combined-cbom.json dashboard/public/cbom.json

Start the dashboard:

    cd dashboard
    npm ci
    npm run dev

Open the local URL printed by Vite.

This demonstration uses previously generated scanner reports.
It does not perform a new live scan.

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

From the repository root:

    python -m unittest discover -s cbom -p "test_*.py" -v

    python -m unittest discover -s policy-gate -p "test_*.py" -v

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

## Integration Verification

Baseline verified on December 30, 2026:

| Check | Result |
|---|---|
| AST input findings | 47 |
| Binary input findings | 13 |
| TLS input findings | 1 |
| Total unique findings | 61 |
| Invalid findings | 0 |
| Duplicate findings | 0 |
| Cryptographic asset entries | 43 |
| Scanner observations | 23 |
| CBOM automated tests | 162 passed |
| Dashboard automated tests | 99 passed |
| CycloneDX 1.6 schema | Passed |
| Dashboard lint and build | Passed |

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
- Binary and TLS risk metadata integration is verified for tested inputs; data sensitivity and retention scoring remain incomplete.
- Actual quantum readiness requires complete safety classifications.
- Service prioritization requires supplied service mappings.
- Structured remediation recommendation integration is verified using controlled fixtures; live GitHub PR publishing remains unverified.
- The policy gate scans changed files independently rather
  than consuming AST scanner findings.
- The Windows binary archive path regression was resolved; all 67 applicable Windows tests passed.
- Production deployment and complete migration verification
  are outside the verified demonstration.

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

## Independent Real-World Testing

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

Verification date: 30 December 2026 (`fix/final-audit-corrections`, baseline `0effc5f`).

| Module | Passed tests |
|---|---:|
| AST scanner and risk scoring (`scanner-python`, Python/Tree-sitter*) | 60 |
| Binary scanner (Windows) | 67 |
| TLS fingerprinter (Go) | 7 |
| Remediation engine (Go) | 25 |
| CBOM engine (`cbom`) | 162 |
| React dashboard (`dashboard`) | 102 |
| CI/CD policy gate (`policy-gate`, incl. 6 AST integration tests) | 74 |
| Independent schema validation (`schema-validation`) | 12 |
| Total | 509 |

*\*Disclosed deviation: the AST scanner is implemented with Python and Tree-sitter rather than the originally proposed Rust AST.*

These results were collected across separate module test runs.
Go counts represent top-level tests. The prior baseline total at
`0effc5f` was 462 passing tests.

Member 2 additionally reported 72 passing Linux binary scanner
tests, including five Unix-specific tests. These are not added
to the Windows total.

### Final Audit Corrections Summary

- **Independent 71-case AST audit**: 71/71 pass (up from baseline 37 pass / 34 fail).
- **Risk scoring (`cryptobom-risk-v2` formula marker)**: sensitivity, retention, exact token matching, mixed-TLS authentication exposure, distinct `AES-128` vs `AES-256` Grover margins, invalid key-size rejection, UTF-8 BOM CLI support, and per-service explanations.
- **Policy gate AST integration**: GitHub Actions installs `scanner-python/requirements.txt`, staged index content is scanned directly, and missing Tree-sitter dependencies fail closed (exit code `2`).
- **Fresh combined CBOM**: 141 findings (0 invalid), 94 CycloneDX 1.6 components published to `cbom/examples/combined-cbom.json` and `dashboard/public/cbom.json`; both CycloneDX 1.6 validators passed.
- **Remaining external blockers**: Live GitHub PR creation (mocked/dry-run verified only), repository branch protection, and authoritative production service ownership/Tier-0 metadata.

### Policy Gate Demonstration

- Weak cryptography: https://github.com/darshanug/CryptoBOM-Guard/pull/16
- Compliant cryptography: https://github.com/darshanug/CryptoBOM-Guard/pull/17

The respective failure and success results were reported by
Member 2. Both demonstration PRs must remain unmerged.

### Discovery and Remediation Verification

- Original controlled discovery tests: 37/37 detected.
- Additional official mock source combinations: 8/8 detected.
- Official TLS configuration entries: 5/5 manually verified.
- Mock GitHub PR workflow: eight API operations verified.

These results do not establish exhaustive real-world discovery
accuracy or successful live GitHub remediation publishing.
