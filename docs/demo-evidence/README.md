# CryptoBOM-Guard Dashboard Demonstration

This directory contains three sets of dashboard screenshots:

- **Final Release v2 Evidence (2 January 2027)** — captured via isolated headless Chrome from the merged `main` (`b7d4544`) published CBOM (`final-v2/`).
- **Final Acceptance Evidence (31 December 2026)** — historical baseline from `integration/security-final` (`final/`).
- **Historical Baseline Evidence (30 December 2026)** — retained for traceability from the earlier `0effc5f` baseline.

---

## Final Release v2 Evidence (2 January 2027)

Branch: `main` (`b7d4544` / `cfdc057`), captured via isolated headless Chrome (`1440×950`, `0` console errors, `0` failed network requests).

Dataset: Published combined CycloneDX 1.6 CBOM (`cbom/examples/combined-cbom.json` and `dashboard/public/cbom.json`, byte-identical):
- **Windows CRLF checkout SHA-256:** `FE260B258685AE047C1451C1112B5DBBE61CB5998C3358909F2167AFE0F3E5BF`
- **Git LF blob SHA-256:** `15F709A77361DF97C2C277FC6E5864770209E62E03CA394F93B657C86E1AA114`
- **Git blob SHA-1:** `3c0b3de5c6981beb579ee97b6ec7109c012d32c9`
- **Composition:** `59` findings (`40` Rust AST + `13` binary + `1` post-fix TLS + `5` config), `45` crypto assets (`40/45` scored, `30/45` [`66.7%`] classified, `5` unscored TLS child assets), `19` observations, `62.9` avg risk, `scan_status: unverified`, Quantum Readiness Score **`N/A`**.

| # | Screenshot | Section |
|---:|---|---|
| 1 | ![Final v2 Overview](final-v2/01-dashboard-overview.png) | Dashboard Overview (`59` findings, `45` assets, `19` obs, `62.9` avg risk) |
| 2 | ![Final v2 Quantum Readiness](final-v2/02-quantum-readiness.png) | Quantum Readiness Score (`N/A`, `30/45` classified) |
| 3 | ![Final v2 Dependency Graph](final-v2/03-dependency-graph.png) | Native CycloneDX 1.6 Dependency Graph (`64` SVG nodes, `61` edges/paths) |
| 4 | ![Final v2 Top Risky Services](final-v2/04-service-risk-assessment.png) | Top Risky Services & explanations |
| 5 | ![Final v2 Remediation & Lifecycle](final-v2/05-remediation-and-lifecycle.png) | Remediation Recommendations & Lifecycle (`TLS-127-0-0-1-8460-002F`) |
| 6 | ![Final v2 Scanner Observations](final-v2/06-scanner-observations.png) | Scanner Observations (`19` entries incl. config findings) |
| 7 | ![Final v2 Risk Inventory](final-v2/07-risk-inventory.png) | Cryptographic Asset Inventory (unfiltered) |
| 8 | ![Final v2 MD5 Filter](final-v2/08-md5-filter.png) | MD5 Search Filter (`Showing 10 of 45`) |
| 9 | ![Final v2 TLS Metadata](final-v2/09-tls-metadata-evidence.png) | Expanded TLS Metadata (`X25519MLKEM768`, `active_inspection`, `valid`, `failed`, `IP SANs`) |

---

## Final Acceptance Evidence (31 December 2026)

Branch: `integration/security-final` (HEAD `4aeccd9`).

Dataset: Published combined CycloneDX 1.6 CBOM (`cbom/examples/combined-cbom.json` and `dashboard/public/cbom.json`, identical SHA-256 `11193912C5424A2FB3E45EA26814DC1B51B5133C37789CC44AFA832369931620`).

Composition:
- Fresh AST scan (`samples/mock-repo`): `40` findings (`scan_status: complete`).
- Fresh binary scan (`samples/mock-repo/binary_fixtures`): `13` findings.
- TLS PCAP replay (`weak-tls-lab/tls10.pcap`, not a live capture): `1` finding.
- Controlled risk demonstration fixtures (`[DEMO]`): `2` findings.
- Combined CBOM inventory: `56` findings, `0` invalid, `44` cryptographic assets, `scan_status: unverified` (not all contributing sources emit unified scan-completeness metadata).

Note: Screenshot numbering jumps from `08` to `10`; there are nine approved screenshots in `final/`.

### 1. Dashboard Overview

![Final Dashboard Overview](final/01-dashboard-overview.webp)

- `56` unique scanner findings
- `44` crypto asset entries
- `17` scanner observations
- `39` scored assets
- `5` unscored assets
- Average risk score: `61.8`
- Header displays `Loaded CBOM Snapshot` with `Auto-refresh enabled (5s)`

### 2. Quantum Readiness and Exposure

![Final Quantum Readiness](final/02-quantum-readiness.webp)

- Quantum Readiness Score: `N/A` (percentage of quantum-safe assets withheld because safety classification is incomplete)
- Safety classifications available: `29/44`
- Quantum exposure assessment coverage: `88.6%` (`39/44` assessed asset entries)
- Shor-vulnerable: `8`
- Grover-impacted: `30`
- Hybrid PQ: `1`
- Post-quantum: `0`
- Not assessed: `0`
- Unclassified: `5`

Classification coverage measures assessment completeness, not quantum safety. Exposure coverage and readiness are separate metrics.

### 3. Cryptographic Dependency Graph

![Final Dependency Graph](final/03-dependency-graph.webp)

The D3.js dependency graph visualizes observed services and file locations (including `nginx`, `go_service/main.go`, `java_service/src/Main.java`, `java_service/src/WeakCipher.java`, `python_service/legacy_auth.py`, `python_service/weak_keys.py`, `cpp_service/legacy_crypto.cpp`, `binary_fixtures/build_fixtures.py`, `payment-service [Tier-0 DEMO]`, and `modern-tls-service [DEMO]`), libraries (`hashlib`, `crypto/sha1`, `crypto/md5`, `cryptography`, `JCA`, `pycryptodome`, `OpenSSL`), and cryptographic primitives/protocols/certificates (`MD5`, `SHA-1`, `SHA-256`, `RSA`, `DES`, `RC4`, `AES`, `TLS 1.0`, `SHA256-RSA`, `CN=localhost`, `X25519+ML-KEM-768`).

### 4. Cryptographic Asset Inventory

![Final Risk Inventory](final/04-risk-inventory.webp)

Displays `44 of 44 assets` with source, severity, risk score, and file location filters. Default view top rows show static `SHA-256` findings from `binary_fixtures/build_fixtures.py` (`severity: info`, `risk score: 15 low`).

### 5. Service Risk Assessment

![Final Service Risk Assessment](final/05-service-risk-assessment.webp)

Shows service-level risk rollups and explanations:
- `payment-service [Tier-0 DEMO]`: highest assessed risk `100 (critical)`, `1` asset (`1` scored, `0` unscored), `RSA` — controlled demo metadata (`data_sensitivity: high`, `retention_years: 20`, 1024-bit RSA).
- `nginx`: highest assessed risk `68 (high)`, `6` assets (`1` scored, `5` unscored), `AES, RSA, SHA256-RSA` — `data_sensitivity` and `retention_years` remain `unknown`; AES-128 Grover margin noted.
- `modern-tls-service [DEMO]`: highest assessed risk `34 (low)`, `1` asset (`1` scored, `0` unscored) — controlled demo metadata (`hybrid-pq` classification, `data_sensitivity` and `retention_years` remain `unknown`). Algorithm label is shown in full in screenshot 10.

### 6. Remediation Recommendations

![Final Remediation Recommendations](final/06-remediation-recommendations.webp)

- Recommendations available: `1 of 44`
- Recommendation coverage: `2.3%`
- Explicitly states: "Recommendation availability does not establish that a fix has been applied or verified."
- Visible top-priority cards (`RSA` 100/100 for `payment-service [Tier-0 DEMO]`, `DES` 95/100 at `java_service/src/WeakCipher.java:8`, and the headers of `RC4` 95/100 and `RSA` 88/100) display `Awaiting verified remediation recommendation.` / `Recommendation unavailable`.
- Actual Nginx recommendation content and live remediation execution are **not** shown in these screenshots.

### 7. Scanner Observations

![Final Scanner Observations](final/07-scanner-observations.webp)

Displays `17 of 17 observations` (configuration findings, library imports, and scanner rule evidence, such as static `library-import` entries from `binary_fixtures/build_fixtures.py`, `cpp_service/legacy_crypto.cpp`, `go_service/main.go`, and `go_service/weak_tls.go`) separated from cryptographic asset entries.

### 8. MD5 Search Filter

![Final MD5 Filter](final/08-md5-filter.webp)

Demonstrates inventory filtering with query `md5`, displaying `Showing 7 of 44 assets` (visible rows show static `MD5` findings scored `80 critical` across `cpp_service/legacy_crypto.cpp`, `go_service/main.go`, `java_service/src/Main.java`, and `python_service/legacy_auth.py`).

### 10. Modern TLS Risk Explanation

![Final Modern TLS Risk Explanation](final/10-modern-tls-risk-explanation.webp)

Close-up of the controlled `modern-tls-service [DEMO]` card (`X25519+ML-KEM-768`), highest assessed risk `34 (low)`, `1` asset (`1` scored, `0` unscored). Shows the full risk explanation: base severity `low (30)`, `hybrid-pq (+4)`, HNDL key-establishment mitigation note, classical component and authentication caveat, `data_sensitivity unknown (+0)`, `retention_years unknown (+0)`, and the algorithm-level assessment disclaimer.

### Scope and Limitations (Final Evidence)

- Controlled `[DEMO]` service metadata (`payment-service [Tier-0 DEMO]` and `modern-tls-service [DEMO]`) is **not** authoritative production ownership, Tier-0 criticality, sensitivity, or retention evidence.
- Latest TLS evidence comes from a controlled PCAP replay (`weak-tls-lab/tls10.pcap`), not a fresh live capture.
- Remediation recommendation coverage (`1/44`, `2.3%`) does **not** prove a fix has been applied or verified; actual Nginx recommendation content and live PR remediation are not demonstrated in these screenshots.
- Quantum Readiness Score remains `N/A` because safety classifications are incomplete (`29/44`).
- The combined inventory `scan_status` is `unverified` because not all contributing scanner outputs emit unified completeness metadata.

---

## Historical Baseline Evidence (30 December 2026)

*Superseded by the 31 December 2026 Final Acceptance Evidence above; preserved for traceability.*

Dataset: Combined AST, binary and TLS scanner reports (`0effc5f` baseline).

### 1. Dashboard Overview

![Dashboard Overview](01-dashboard-overview.png)

- 61 unique scanner findings
- 43 cryptographic asset entries
- 23 scanner observations
- 38 risk-scored assets
- 5 unscored assets
- Average assessed risk: 73.9/100

### 2. Quantum Readiness and Exposure

![Quantum Readiness](02-quantum-readiness.png)

- Quantum exposure assessment coverage: 88.4%
- Shor-vulnerable assets: 13
- Grover-impacted assets: 25
- Unclassified exposure entries: 5
- Safety classifications available: 35/43

The overall readiness score remains unavailable
because safety classification is incomplete.

### 3. Cryptographic Dependency Graph

![Dependency Graph](03-dependency-graph.png)

The D3.js graph visualizes cryptographic assets,
libraries, observed locations and native asset
relationships using safety classification colors.

### 4. Cryptographic Asset Inventory

![Asset Inventory](04-asset-inventory.png)

Displays algorithms, source, severity, risk scores,
locations and supporting scanner evidence.

### 5. Scanner Observations

![Scanner Observations](05-scanner-observations.png)

Preserves library imports and configuration findings
without incorrectly counting them as native assets.

### 6. Remediation Recommendations

![Remediation Panel](06-remediation-panel.png)

The dashboard prioritizes assets by assessed risk.
The combined dataset currently has no verified
remediation recommendations.

### 7. Historical Risk Trend

![Risk Trend](07-historical-risk-trend.png)

The current session contains one CBOM snapshot.
Multiple snapshots are required to establish a trend.

### 8. Service Risk Ranking

![Service Risk](08-service-risk-ranking.png)

Verified service ownership metadata is currently
unavailable for the combined dataset.

### Scope and Limitations (Historical Baseline)

These screenshots demonstrate controlled project
fixtures, not a production deployment.

Missing classifications, service ownership and
remediation recommendations remain visible rather
than being replaced with fabricated values.

Recommendation availability does not prove that
a security fix has been deployed or verified.
