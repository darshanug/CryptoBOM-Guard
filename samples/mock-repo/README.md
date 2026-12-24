# Mock Repo (Member 2 - Week 1 support)

This folder contains a small multi-language sample with **intentionally planted weak cryptography** for scanner validation.

## Planted weaknesses (answer key)

| File | Language | Weakness | Expected detection |
|---|---|---|---|
| python_service/legacy_auth.py | Python | `hashlib.md5`, `hashlib.sha1` | AST/policy gate: MD5, SHA-1 |
| java_service/src/Main.java | Java | `MessageDigest.getInstance("MD5")`, `"SHA-1"` | AST/policy gate: MD5, SHA-1 |
| go_service/main.go | Go | `crypto/md5`, `crypto/sha1` | AST/policy gate: MD5, SHA-1 |
| cpp_service/legacy_crypto.cpp | C/C++ | uses `MD5_Init`, `SHA1_Init` symbols / DES reference | Binary scanner: OpenSSL weak symbols; policy gate: SHA1/DES strings |
| configs/tls.conf | Config | TLSv1.0, weak ciphers | Manual/TLS fingerprint review |

Use this repo to validate Member 1's AST scanner, Member 2's binary scanner/policy gate, and Member 3's TLS fingerprinting.
