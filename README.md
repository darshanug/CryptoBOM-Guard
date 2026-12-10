# CryptoBOM-Guard

## Automated Cryptographic Inventory and Crypto-Agility Engine

### Domain

Post-Quantum Readiness and Cryptographic Governance

## Project Overview

CryptoBOM-Guard is a cybersecurity project designed to discover cryptographic algorithms across source code, compiled binaries, container images, and network TLS communications.

The project aims to identify deprecated and quantum-vulnerable cryptographic algorithms and help organizations prepare for post-quantum cryptography migration.

## Problem Statement

Organizations face the Harvest Now, Decrypt Later threat from future quantum computers. Traditional cryptographic algorithms such as RSA and ECC are vulnerable to sufficiently powerful quantum computers.

Manually identifying cryptographic assets across large infrastructures is difficult and time-consuming.

## Project Objectives

- Detect cryptographic algorithms in source code.
- Identify cryptographic signatures in compiled binaries.
- Analyze TLS network communications.
- Generate standardized CycloneDX CBOM reports.
- Calculate quantum exposure risk scores.
- Recommend cryptographic remediation.
- Visualize quantum readiness through a dashboard.
- Implement CI/CD security policy checks.

## Project Modules

| Module | Technology | Responsibility |
|---|---|---|
| AST Scanner | Rust, Tree-sitter | Member 1 |
| Binary Scanner | Rust | Member 2 |
| TLS Fingerprinter | Go, libpcap | Member 3 |
| CBOM Engine | Python, CycloneDX | Member 4 |
| Risk Scoring Engine | To be finalized | Member 1 |
| Remediation Bot | GitHub API | Member 3 |
| CI/CD Policy Gate | CLI | Member 2 |
| Dashboard | React, D3.js | Member 4 |

## Project Architecture

Source Code / Binaries / TLS Traffic
-> Cryptographic Scanners
-> Common JSON Findings
-> CycloneDX CBOM Engine
-> Quantum Risk Scoring
-> Dashboard and Remediation

## Development Roadmap

### Week 1

- Repository setup
- Common findings JSON format
- AST scanner development
- TLS fingerprinter development

### Week 2

- Binary signature scanner
- CycloneDX CBOM generator
- Schema validation

### Week 3

- Quantum risk scoring
- Automated remediation
- CBOM risk score integration

### Week 4

- CI/CD policy gate
- React dashboard
- Final integration and testing
- Project documentation

## Documentation

- [Common Findings Format](docs/findings-format.md)
- [Sample JSON Findings](docs/common-findings.json)
- [CBOM Engine](cbom/README.md)
- [Dashboard](dashboard/README.md)

## Contribution Guidelines

- Work on individual feature branches.
- Use meaningful commit messages.
- Create pull requests for completed tasks.
- Obtain at least one teammate review before merging.
- Never commit passwords, tokens, or private keys.

## Project Status

Currently under development.

## Internship

Infotact Solutions

Project 2 - CryptoBOM-Guard
