# Hybrid TLS 1.3 CBOM Integration Test

## Input
Actual TLS 1.3 hybrid handshake finding produced by the TLS fingerprinter.

- Protocol: TLS 1.3
- Cipher suite: TLS_AES_128_GCM_SHA256
- Key exchange: X25519MLKEM768
- Negotiated group: X25519MLKEM768
- Encryption: AES-128-GCM

## Baseline CBOM engine result
- Finding accepted: 1
- Invalid findings: 0
- CycloneDX 1.6 schema validation: PASS
- Key exchange preserved as a custom property.
- negotiated_group was not emitted as a dedicated property.

## Isolated mapping correction
Added negotiated_group to the explicit finding-property mapping
in a temporary copy of generator.py.

## Corrected test result
- Finding accepted: 1
- Invalid findings: 0
- negotiated_group emitted explicitly as X25519MLKEM768.
- TLS 1.3 protocol component generated.
- CycloneDX 1.6 schema validation: PASS.

## Scope and limitation
The mapping correction was tested only in an isolated temporary
copy of the CBOM engine. The shared CBOM engine was not modified.
This does not establish that the correction is integrated into
the team's shared branch.

## Output
- cbom-output.json: corrected, schema-valid hybrid CBOM.
