# Hybrid TLS end-to-end run (1 Jan 2027, local lab)
1. Before: nginx on 127.0.0.1:8460 allowing TLS 1.0; detected by the fingerprinter.
2. Risk: 68 (high) from scanner-python/risk_scoring.py (release branch copy).
3. PR: https://github.com/Afifafirdous/cryptobom-remediation-test/pull/3 (1 finding remediated, 1 unsupported test finding skipped).
4. Applied the PR config (only lab certificate paths and listen address changed); nginx -t passed.
5. After: TLS 1.3 with X25519MLKEM768; TLS 1.0 rejected.

Limitations: the risk score remains 68 because the RSA certificate is still Shor-vulnerable, so the connection is not fully quantum-safe. The service name was added to the scanner output by hand.
