# CryptoBOM-Guard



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

