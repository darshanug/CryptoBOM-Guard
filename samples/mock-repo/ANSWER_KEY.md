# Mock Repo Weak-Crypto Answer Key

One row per intentionally planted weak algorithm, protocol version, or cipher value in `samples/mock-repo`. Every line number below was checked directly against the current file.

| File | Line | Algorithm / setting | Why it is weak |
|---|---:|---|---|
| `samples/mock-repo/python_service/legacy_auth.py` | 5 | `hashlib.md5` (MD5) | MD5 is collision-broken and very fast; using it unsalted for password hashing makes offline cracking trivial. Passwords need a slow, salted KDF such as Argon2id, scrypt, bcrypt, or PBKDF2. |
| `samples/mock-repo/python_service/legacy_auth.py` | 9 | `hashlib.sha1` (SHA-1) | SHA-1 is collision-broken in practice (SHAttered) and is a fast unsalted hash; it is unsuitable for tokens or other security-sensitive hashing. |
| `samples/mock-repo/java_service/src/Main.java` | 6 | `MessageDigest.getInstance("MD5")` | MD5 is collision-broken and too weak for integrity or password-derived digests; SHA-256 or better (and a slow KDF for passwords) should be used instead. |
| `samples/mock-repo/java_service/src/Main.java` | 14 | `MessageDigest.getInstance("SHA-1")` | SHA-1 is collision-broken in practice and deprecated for security uses; SHA-256 or better should be used instead. |
| `samples/mock-repo/go_service/main.go` | 11 | `crypto/md5` / `md5.Sum` (imported on line 4) | MD5 is collision-broken and unsuitable for integrity, credentials, or password hashing; use SHA-256 or better, plus a slow KDF for passwords. |
| `samples/mock-repo/go_service/main.go` | 12 | `crypto/sha1` / `sha1.Sum` (imported on line 5) | SHA-1 is collision-broken in practice and unsuitable for security-sensitive hashing; use SHA-256 or better. |
| `samples/mock-repo/cpp_service/legacy_crypto.cpp` | 10 | OpenSSL MD5 (`MD5_Init`; `MD5_Update` line 11, `MD5_Final` line 12; `#include <openssl/md5.h>` line 1) | MD5 is collision-broken and the legacy OpenSSL MD5 API is unsafe for integrity or credentials; use SHA-256 or better. |
| `samples/mock-repo/cpp_service/legacy_crypto.cpp` | 17 | OpenSSL SHA-1 (`SHA1_Init`; `SHA1_Update` line 18, `SHA1_Final` line 19; `#include <openssl/sha.h>` line 2) | SHA-1 is collision-broken in practice and the legacy OpenSSL SHA-1 API is deprecated for security uses; use SHA-256 or better. |
| `samples/mock-repo/cpp_service/legacy_crypto.cpp` | 3 | DES reference (`#include <openssl/des.h>`; reference only (no call)) | Single DES has a 56-bit key and a 64-bit block, making brute-force and cryptanalytic attacks practical; the DES API is broken and must not be used or referenced. |
| `samples/mock-repo/configs/tls.conf` | 2 | `ssl_protocols` includes `TLSv1` (TLS 1.0) | TLS 1.0 is deprecated by RFC 8996 and relies on legacy CBC/RC4 cipher suites and weak MAC constructions with known attacks (for example BEAST); only TLS 1.2+ (preferably TLS 1.3) should be enabled. |
| `samples/mock-repo/configs/tls.conf` | 2 | `ssl_protocols` includes `TLSv1.1` (TLS 1.1) | TLS 1.1 is deprecated by RFC 8996 and uses legacy CBC/RC4 cipher suites and older PRF/MAC constructions without modern AEAD; only TLS 1.2+ (preferably TLS 1.3) should be enabled. |
| `samples/mock-repo/configs/tls.conf` | 3 | `ssl_ciphers` includes `DES-CBC3-SHA` (3DES) | 3DES is deprecated and its 64-bit block enables Sweet32 birthday attacks, while its effective key strength is reduced; the SHA-1 MAC is also weak. |
| `samples/mock-repo/configs/tls.conf` | 3 | `ssl_ciphers` includes `RC4-SHA` (RC4) | RC4 has keystream biases that allow plaintext recovery and is prohibited for TLS by RFC 7465; the SHA-1 MAC is also weak. |
| `samples/mock-repo/configs/tls.conf` | 3 | `ssl_ciphers` includes `MD5` cipher-list token | MD5 is collision-broken and weak for MAC/integrity protection, so it must not appear in a TLS cipher list. |
| `samples/mock-repo/python_service/weak_keys.py` | 8 | `rsa.generate_private_key(..., key_size=1024)` (RSA-1024) | 1024-bit RSA provides only about 80 bits of classical security and is deprecated/disallowed for new use; use 2048-bit (prefer 3072-bit) RSA or a modern key-agreement/signature algorithm. |
| `samples/mock-repo/python_service/weak_keys.py` | 12 | `algorithms.ARC4` (RC4 via `Cipher`) | RC4 has keystream biases that allow plaintext recovery and is prohibited for TLS by RFC 7465; use AES-GCM or ChaCha20-Poly1305. |
| `samples/mock-repo/java_service/src/WeakCipher.java` | 8 | `Cipher.getInstance("DES")` (DES) | Single DES has a 56-bit key and a 64-bit block, making brute-force and cryptanalytic attacks practical; use AES-GCM instead. |
| `samples/mock-repo/java_service/src/WeakCipher.java` | 13 | `KeyPairGenerator.getInstance("RSA")` with `initialize(1024)` (RSA-1024; generator obtained on line 12) | 1024-bit RSA provides only about 80 bits of classical security and is deprecated/disallowed for new use; use 2048-bit (prefer 3072-bit) RSA. |
| `samples/mock-repo/go_service/weak_tls.go` | 8 | `tls.Config.MinVersion: tls.VersionTLS10` (TLS 1.0) | TLS 1.0 is deprecated by RFC 8996 and relies on legacy CBC/RC4 cipher suites and weak MAC constructions with known attacks (for example BEAST); set `MinVersion` to `tls.VersionTLS12` or `tls.VersionTLS13`. |

**Total planted weaknesses: 19** (Python 4, Java 4, Go 3, C++ 3, `tls.conf` 5).
