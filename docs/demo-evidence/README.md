# CryptoBOM-Guard Dashboard Demonstration

Date: 30 December 2026

Dataset: Combined AST, binary and TLS scanner reports.

## 1. Dashboard Overview

![Dashboard Overview](01-dashboard-overview.png)

- 61 unique scanner findings
- 43 cryptographic asset entries
- 23 scanner observations
- 38 risk-scored assets
- 5 unscored assets
- Average assessed risk: 73.9/100

## 2. Quantum Readiness and Exposure

![Quantum Readiness](02-quantum-readiness.png)

- Quantum exposure assessment coverage: 88.4%
- Shor-vulnerable assets: 13
- Grover-impacted assets: 25
- Unclassified exposure entries: 5
- Safety classifications available: 35/43

The overall readiness score remains unavailable
because safety classification is incomplete.

## 3. Cryptographic Dependency Graph

![Dependency Graph](03-dependency-graph.png)

The D3.js graph visualizes cryptographic assets,
libraries, observed locations and native asset
relationships using safety classification colors.

## 4. Cryptographic Asset Inventory

![Asset Inventory](04-asset-inventory.png)

Displays algorithms, source, severity, risk scores,
locations and supporting scanner evidence.

## 5. Scanner Observations

![Scanner Observations](05-scanner-observations.png)

Preserves library imports and configuration findings
without incorrectly counting them as native assets.

## 6. Remediation Recommendations

![Remediation Panel](06-remediation-panel.png)

The dashboard prioritizes assets by assessed risk.
The combined dataset currently has no verified
remediation recommendations.

## 7. Historical Risk Trend

![Risk Trend](07-historical-risk-trend.png)

The current session contains one CBOM snapshot.
Multiple snapshots are required to establish a trend.

## 8. Service Risk Ranking

![Service Risk](08-service-risk-ranking.png)

Verified service ownership metadata is currently
unavailable for the combined dataset.

## Scope and Limitations

These screenshots demonstrate controlled project
fixtures, not a production deployment.

Missing classifications, service ownership and
remediation recommendations remain visible rather
than being replaced with fabricated values.

Recommendation availability does not prove that
a security fix has been deployed or verified.
