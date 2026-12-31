# CryptoBOM-Guard - CBOM Mapping

## Overview

The CBOM engine combines static, binary and TLS scanner
findings into CycloneDX 1.6 cryptographic assets.

## Processing Workflow

1. Load scanner JSON reports.
2. Normalize supported legacy scanner formats.
3. Validate findings.
4. Remove exact duplicates.
5. Classify cryptographic algorithms.
6. Generate cryptographic assets and relationships.
7. Preserve non-asset scanner observations.
8. Validate the CycloneDX document.

## Core Field Mapping

| Input Field | Output Field |
|---|---|
| algorithm | components[].name |
| source | cryptobom-guard:source |
| file | cryptobom-guard:file |
| host | cryptobom-guard:host |
| line | cryptobom-guard:line |
| library | cryptobom-guard:library |
| key_size | cryptobom-guard:key_size |
| severity | cryptobom-guard:severity |
| service | cryptobom-guard:service |
| repository | cryptobom-guard:repository |
| evidence | cryptobom-guard:evidence |

Custom component properties use the cryptobom-guard namespace.

## Risk and Remediation Mapping

| Input Field | Accepted Value |
|---|---|
| risk_score | Number from 0 to 100 |
| risk_level | critical, high, medium, low, info |
| quantum_exposure_score | Number from 0 to 100 |
| quantum_classification | shor-vulnerable, grover-impacted, not-assessed |
| quantum_status | safe, vulnerable, broken, unknown |
| risk_methodology | Non-empty string |
| recommendation | Non-empty string |

These fields are preserved as namespaced component properties.

Missing or null optional values are not fabricated.
Risk calculations remain the responsibility of the risk engine.

## Native Cryptographic Assets

| Asset Type | Representation |
|---|---|
| Algorithm | Cryptographic algorithm component |
| Protocol | Protocol properties and algorithm references |
| Certificate | Observed certificate metadata and references |
| Related crypto material | Observed public-key metadata |

Certificate signature and public-key references connect
related cryptographic assets using their BOM references.

Public-key metadata does not include private key material.

## Extended Scanner Evidence

Binary evidence includes signature identifiers, confidence,
offsets, scanner identifiers and container layer information
when supplied.

TLS evidence includes protocol, cipher suite, key exchange,
encryption algorithm, MAC and certificate metadata.

## Scanner Observations

Library imports, configuration findings and unsupported
algorithm observations are preserved in document metadata.

They are not automatically represented as cryptographic assets.

The original unique scanner finding count is preserved
separately from the generated component count.

## Verified Integration Baseline

December 30, 2026:

| Measurement | Result |
|---|---|
| Static findings | 47 |
| Binary findings | 13 |
| TLS findings | 1 |
| Unique findings | 61 |
| Invalid findings | 0 |
| Algorithm entries | 40 |
| Protocol entries | 1 |
| Certificate entries | 1 |
| Related crypto material entries | 1 |
| Total cryptographic asset entries | 43 |
| Scanner observations | 23 |
| CBOM tests | 149 passed |
| CycloneDX 1.6 validation | Passed |

One scanner finding may produce multiple related asset entries.

## Limitations

- Asset entries do not necessarily represent unique deployed keys.
- Certificate metadata depends on observed handshake evidence.
- Complete risk and safety assessment depends on upstream metadata.
- Service ownership must be explicitly supplied.
- Recommendations do not establish successful remediation.

## Security

Never include credentials, private keys or access tokens
in scanner reports or published CBOM files.

## Maintainer

Member 4 - CBOM Engine and Dashboard
