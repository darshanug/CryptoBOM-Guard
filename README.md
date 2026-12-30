# CryptoBOM-Guard

CryptoBOM-Guard is a source-code scanner that identifies cryptographic
libraries, algorithms, and weak configurations so they can be reviewed as part
of a software bill of materials (SBOM) workflow.

## Python AST scanner

The current scanner uses Tree-sitter to inspect Python, Java, Go, and C/C++
source files. It reports detected libraries and cryptographic patterns in a
JSON report, including the file, line, algorithm, severity, and rule that
matched. It is a static-analysis aid; review findings in the context of the
application before making changes.

### Set up

```sh
cd scanner-python
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Scan a project

```sh
python ts_scanner.py path/to/source --out findings.json
```

The scanner prints a summary to the terminal and writes the detailed findings
to `findings.json`. Omit `--out findings.json` to print the JSON report to the
terminal instead.

See [scanner-python/README.md](scanner-python/README.md) for supported rules,
sample inputs, and the scanner-specific test instructions.


## Project Overview



**CryptoBOM-Guard – Automated Cryptographic Inventory & Crypto-Agility Engine**



**Domain:** Post-Quantum Readiness & Cryptographic Governance



CryptoBOM-Guard is a security-focused project designed to help organizations discover, inventory, assess, and manage cryptographic assets across software repositories, compiled binaries, container images, and live TLS endpoints.



With the growing concern of *Harvest Now, Decrypt Later* attacks, organizations need visibility into legacy cryptographic algorithms and a practical path toward Post-Quantum Cryptography (PQC) readiness.



The project aims to automate cryptographic discovery and governance through the following key modules:



### Key Modules



- **Multi-Layer Crypto Scanner:** Uses Rust and Tree-sitter to analyze source code and detect cryptographic algorithms, library imports, key sizes, and weak cryptographic practices. It also supports binary signature scanning.

- **Passive TLS Fingerprinter:** Uses Go to inspect TLS handshakes and identify negotiated cipher suites and certificate metadata.

- **CBOM Generator:** Produces a Cryptographic Bill of Materials (CBOM) using the CycloneDX standard to represent discovered cryptographic assets.

- **Crypto-Agility Dashboard:** Uses React and D3.js to visualize cryptographic inventory, security risks, and remediation progress.

- **Quantum Risk Scoring:** Helps identify cryptographic assets that may be vulnerable to future quantum computing threats.

- **CI/CD Policy Gate:** Checks changed files against cryptographic security policies and helps prevent the introduction of deprecated algorithms.



### Project Goal



To improve cryptographic visibility, strengthen security governance, support Post-Quantum Cryptography migration planning, and help organizations move toward crypto-agile infrastructure.

