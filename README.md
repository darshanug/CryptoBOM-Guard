# CryptoBOM-Guard

## Automated Cryptographic Inventory & Crypto-Agility Engine

**Domain:** Post-Quantum Readiness & Cryptographic Governance

**Internship:** Infotact Solutions — Project 2

## Project Overview

CryptoBOM-Guard is a cybersecurity project designed to discover, inventory, assess, and manage cryptographic assets across source code, compiled binaries, container images, and live TLS endpoints.

The project aims to identify deprecated and quantum-vulnerable cryptographic algorithms, strengthen cryptographic security governance, and help organizations prepare for Post-Quantum Cryptography (PQC) migration.

## Problem Statement

Organizations face the growing threat of Harvest Now, Decrypt Later attacks. Traditional public-key cryptographic algorithms such as RSA and ECC are vulnerable to sufficiently powerful quantum computers.

Manually identifying cryptographic assets across large software repositories, microservices, and cloud infrastructures is difficult and time-consuming.

CryptoBOM-Guard aims to automate this process and support organizations in achieving crypto-agility.

## Project Objectives

- Detect cryptographic algorithms, library imports, key sizes, and weak cryptographic practices in source code.
- Identify cryptographic signatures in compiled binaries and container images.
- Analyze TLS handshakes, negotiated cipher suites, and certificate metadata.
- Generate standardized CycloneDX 1.6 Cryptographic Bill of Materials (CBOM).
- Calculate quantum exposure risk scores.
- Recommend and automate cryptographic remediation.
- Visualize cryptographic inventory and quantum readiness through a dashboard.
- Implement CI/CD security policy checks to prevent deprecated cryptographic practices.

## Project Modules

| Module | Target Technology | Responsibility |
|---|---|---|
| AST Scanner | Rust, Tree-sitter | Member 1 |
| Binary Signature Scanner | Rust | Member 2 |
| TLS Fingerprinter | Go, libpcap | Member 3 |
| CBOM Engine | Python, CycloneDX 1.6 | Member 4 |
| Quantum Risk Scoring | To be finalized | Member 1 |
| Remediation Bot | GitHub API | Member 3 |
| CI/CD Policy Gate | Python, GitHub Actions | Member 2 |
| Crypto-Agility Dashboard | React, D3.js | Member 4 |

## Project Architecture

```mermaid
flowchart TD
    A[Source Code] --> D[AST Scanner]
    B[Compiled Binaries and Container Images] --> E[Binary Scanner]
    C[TLS Network Traffic] --> F[TLS Fingerprinter]

    D --> G[Common JSON Findings]
    E --> G
    F --> G

    G --> H[CBOM Engine]
    H --> I[CycloneDX 1.6 CBOM]

    G --> J[Quantum Risk Scoring]
    J --> H
    J --> K[Remediation Bot]

    I --> L[Crypto-Agility Dashboard]
    G --> M[CI/CD Policy Gate]
```

The architecture represents the intended integrated system. Individual modules are developed independently and integrated through a standardized findings format.

## Development Roadmap

### Week 1 — Foundation and Discovery

- Repository setup and contribution guidelines.
- Common findings JSON format.
- AST scanner development.
- TLS fingerprinter development.

### Week 2 — Cryptographic Inventory

- Binary signature scanner development.
- Multi-scanner findings processing.
- CycloneDX 1.6 CBOM generation.
- Duplicate detection and schema validation.
- Initial module integration and testing.

### Week 3 — Risk Assessment and Remediation

- Quantum risk scoring engine.
- Automated cryptographic remediation.
- CBOM risk score integration.
- Cryptographic discovery audit.

### Week 4 — Governance and Visualization

- CI/CD cryptographic policy gate.
- React and D3.js dashboard.
- End-to-end integration and testing.
- Final project documentation and demonstration.

## Documentation

- [Common Findings Format](docs/findings-format.md)
- [Sample JSON Findings](cbom/common-findings.json)
- [CBOM Engine](cbom/README.md)
- [CBOM Mapping](docs/cbom-mapping.md)
- [Binary Scanner](binary-scanner/)
- [TLS Fingerprinter](tls-fingerprinter/)
- [CI/CD Policy Gate](policy-gate/README.md)
- [Dashboard](dashboard/README.md)

## Contribution Guidelines

- Work on individual feature branches.
- Use meaningful commit messages.
- Create pull requests for completed tasks.
- Obtain at least one teammate review before merging.
- Run relevant tests