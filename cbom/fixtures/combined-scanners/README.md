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

### Native binary scanner compatibility

- Source branch: member2-final-report
- Implementation commit: 322eb35
- Generated fixture commit: e8c8260
- Fixture: binary-native.json
- Binary findings: 13
- Severity distribution: 3 info, 6 high, 4 medium

The latest binary scanner emits the common findings contract
directly. External field mapping and severity normalization
are not required for this fixture.

The upstream scanner maps warning to medium. Older fixtures
and the legacy normalizer are retained for backward compatibility.

Combined integration expectations:
- 61 valid findings
- 0 invalid findings
- 0 duplicate findings
- 38 cryptographic asset entries
- 23 scanner observations

These are reproducible test fixtures, not a live production scan.
