# Member 3 – Work Plan
## CryptoBOM-Guard: Automated Cryptographic Inventory & Crypto-Agility Engine

**Role:** TLS Fingerprinter, Auto-Remediation Bot and Discovery Audit Lead

**Primary technologies:** Go, gopacket, libpcap, crypto/x509, GitHub/GitLab API

---

## Week 1 – TLS Fingerprinter

**Objective:** Develop a Go-based tool to inspect network traffic and identify TLS configurations.

### Planned tasks
1. Set up the Go module and required dependencies.
2. Implement PCAP file reading and live packet capture.
3. Parse TCP packets and TLS record headers.
4. Identify TLS ClientHello and ServerHello messages.
5. Extract TLS versions, cipher suites and supported groups.
6. Parse X.509 certificates and extract key type, key length, signature algorithm, issuer and validity dates.
7. Generate structured JSON output for observed TLS connections.
8. Test against local TLS servers with different configurations.

**Expected deliverables**
- Go-based TLS Fingerprinter CLI.
- PCAP input and live-capture support.
- TLS and certificate metadata extraction.
- Structured JSON output.
- Sample PCAP files, unit tests and usage documentation.

---

## Week 2 – Team Support and Discovery Audit

**Objective:** Support the team's CBOM integration and prepare for the mid-project review.

### Planned tasks
1. Create PCAP test captures for TLS analysis.
2. Set up local test servers with weak TLS configurations.
3. Help Member 4 map TLS findings into the CBOM format.
4. Lead the Discovery Audit using the mock multi-language repository.
5. Compare detected findings against the provided answer key.
6. Record detection results and identify missed findings.

**Expected deliverables**
- PCAP test captures and weak-TLS test environment.
- Support for TLS-to-CBOM integration.
- Discovery Audit documentation in `docs/discovery-audit.md`.
- Detection-rate results and supporting evidence.

---

## Week 3 – Auto-Remediation Bot

**Objective:** Develop a bot that proposes and creates pull requests to remediate vulnerable TLS configurations.

### Planned tasks
1. Consume vulnerable-service findings from Member 1's risk-scoring output.
2. Prepare configuration templates for Nginx, Apache, Go and Java TLS settings.
3. Include modern TLS configurations and supported hybrid post-quantum key exchange options.
4. Integrate with the GitHub/GitLab REST API.
5. Implement branch creation, configuration updates, commits and pull-request creation.
6. Add a dry-run mode to preview changes without modifying repositories.
7. Read API credentials securely from environment variables.
8. Test the bot using a throwaway repository.

**Expected deliverables**
- Auto-Remediation Bot CLI/service.
- TLS configuration templates.
- Pull-request description template.
- Dry-run functionality.
- Evidence of successful test pull requests.

---

## Week 4 – Integration and Final Review Support

**Objective:** Integrate TLS findings with the dashboard and prepare the final demonstration environment.

### Planned tasks
1. Feed TLS Fingerprinter output into the dashboard/CBOM workflow.
2. Support end-to-end integration testing.
3. Set up local test servers and mock services for the demonstration.
4. Verify the TLS Fingerprinter and Auto-Remediation Bot workflows.
5. Fix integration issues and document usage.
6. Prepare demonstration evidence for the final review.

**Expected deliverables**
- Integrated TLS findings in the dashboard.
- Tested end-to-end workflow.
- Final demonstration environment.
- Usage documentation and review evidence.

---

## Overall Completion Goals

- TLS Fingerprinter successfully identifies TLS configurations and certificate metadata.
- TLS findings can be represented in the project's CBOM workflow.
- Discovery Audit results are documented and compared with the answer key.
- Auto-Remediation Bot can generate appropriate pull requests for vulnerable services.
- The complete workflow is tested and ready for the final demonstration.

**Note:** This is a planned schedule. Tasks and timelines may be adjusted based on integration dependencies, testing results and team requirements.
