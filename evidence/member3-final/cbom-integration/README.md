# CBOM integration check (1 Jan 2027)
Engine: cbom/ from origin/integration/final-release. Input: hybrid TLS 1.3 finding; service name added by hand.
Result: valid CycloneDX 1.6; service, risk, protocol, cipher suite, key exchange and main certificate fields preserved.
Not preserved (missing from the field list in cbom/generator.py): negotiated_group, negotiated_group_id,
offered_cipher_suites(_ids), supported_groups / supported_group_ids, certificate_metadata_source,
certificate_validity_status, certificate_verification_status and _error, key_size_status.
