# CryptoBOM-Guard - Crypto-Agility Dashboard

## Purpose

Visualize cryptographic inventory, risk metadata, dependencies
and remediation recommendations using React and D3.js.

## Installation

From the dashboard directory:

    npm ci

## Load CBOM Data

From the repository root on Windows PowerShell:

    Copy-Item cbom/cbom-output.json dashboard/public/cbom.json -Force

## Start Dashboard

    cd dashboard
    npm run dev

Open the local URL printed by Vite.

## Dashboard Features

- Original scanner finding counts
- Cryptographic asset inventory
- Scanner observations
- Search and severity filtering
- Risk and evidence inspection
- Interactive cryptographic dependency graph
- Certificate and public-key relationships
- Quantum Readiness Score
- Historical risk and readiness snapshots
- Top Risky Services
- Remediation recommendation coverage

## Metric Definitions

Quantum readiness is the percentage of quantum-safe asset
entries when all entries have valid safety classifications.

Quantum assessment coverage is the percentage assessed for
quantum exposure.

Service priority is based on the highest available asset risk
score within each explicitly supplied service.

Recommendation coverage measures available recommendations,
not applied or verified fixes.

## Data Handling

The dashboard periodically reloads public/cbom.json.

It does not execute scanners or deploy remediation changes.

Missing classifications, risk scores and ownership data
remain unavailable.

## Verification

    npm test
    npm run lint
    npm run build
    npm audit

Verified baseline on December 30, 2026:

- 99 automated tests passed
- ESLint passed
- Production build passed

## Module Owner

Dev Kumar Prajapat - Member 4
