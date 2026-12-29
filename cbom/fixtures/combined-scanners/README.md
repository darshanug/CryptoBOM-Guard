# Combined Scanner Integration Fixtures

These fixtures capture scanner outputs used during
the integration verification on 29 December 2026.

| Fixture | Source commit | Findings |
| --- | --- | --- |
| ast.json | 343c94a | 47 |
| binary.json | cb3cf0e | 13 |
| tls.json | 374a5c3 | 1 |

The binary fixture was generated using the Rust scanner
with the CBOM-compatible field mapping configuration.

Binary severity normalization is performed during testing.
Original warning severity is retained as evidence.

Expected integration results:

- 61 scanner findings
- 38 cryptographic asset entries
- 23 scanner observations
- Valid CycloneDX 1.6 output

These are historical integration fixtures, not live
production scan results.

TLS certificate dates represent the captured test
environment and do not establish current validity.
