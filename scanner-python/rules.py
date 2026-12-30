"""Detection rules for the CryptoBOM-Guard AST scanner.

Each rule says: in this language, on this kind of syntax node (an import or a
call), if the node's text matches this regex, report this algorithm.

To add a new detection, just add one more Rule(...) line to RULES.
Use a named group (?P<bits>\\d+) in the regex to capture a key size.
"""
from dataclasses import dataclass
from typing import Optional

BROKEN = "broken"
QUANTUM = "quantum-vulnerable"
WEAK = "weak-config"
INVENTORY = "inventory"
POST_QUANTUM = "post-quantum"
LIBRARY = "library-import"
LIB = "(library import)"


@dataclass(frozen=True)
class Rule:
    id: str
    lang: str            # python | java | go | cpp
    scope: str           # "import" or "call"
    pattern: str         # regex applied to the node text
    algorithm: str
    library: str         # "@1" means: use regex capture group 1
    category: str
    severity: str        # critical | high | medium | info
    min_safe_bits: Optional[int] = None


RULES = [
    # ------------------------------ Python ------------------------------
    Rule("py-import", "python", "import",
         r"^\s*(?:import|from)\s+(hashlib|hmac|ssl|Crypto|Cryptodome|cryptography|OpenSSL|nacl)\b",
         LIB, "@1", LIBRARY, "info"),
    Rule("py-md5", "python", "call",
         r"""(?i)\bhashlib\.(?:md5\s*\(|new\(\s*["']md5["'])""",
         "MD5", "hashlib", BROKEN, "high"),
    Rule("py-sha1", "python", "call",
         r"""(?i)\bhashlib\.(?:sha1\s*\(|new\(\s*["']sha-?1["'])""",
         "SHA-1", "hashlib", BROKEN, "high"),
    Rule("py-sha256", "python", "call",
         r"""(?i)\bhashlib\.(?:sha256\s*\(|new\(\s*["']sha-?256["'])""",
         "SHA-256", "hashlib", INVENTORY, "info"),
    Rule("py-sha512", "python", "call",
         r"""(?i)\bhashlib\.(?:sha512\s*\(|new\(\s*["']sha-?512["'])""",
         "SHA-512", "hashlib", INVENTORY, "info"),
    Rule("py-des", "python", "call", r"\bDES\.new\s*\(",
         "DES", "pycryptodome", BROKEN, "critical"),
    Rule("py-3des", "python", "call", r"\bDES3\.new\s*\(",
         "3DES", "pycryptodome", BROKEN, "high"),
    Rule("py-rc4", "python", "call", r"\bARC4\.new\s*\(",
         "RC4", "pycryptodome", BROKEN, "critical"),
    Rule("py-rc4-cryptography", "python", "call", r"\balgorithms\.ARC4\s*\(",
         "RC4", "cryptography", BROKEN, "critical"),
    Rule("py-aes-ecb", "python", "call", r"\bAES\.new\s*\(",
         "AES-ECB", "pycryptodome", WEAK, "high"),
    Rule("py-aes-gcm", "python", "call", r"\bAES\.new\s*\(",
         "AES-GCM", "pycryptodome", INVENTORY, "info"),
    Rule("py-aes-cbc", "python", "call", r"\bAES\.new\s*\(",
         "AES-CBC", "pycryptodome", INVENTORY, "info"),
    Rule("py-rsa", "python", "call", r"\bRSA\.generate\s*\(\s*(?P<bits>\d+)",
         "RSA", "pycryptodome", QUANTUM, "medium", 2048),
    Rule("py-rsa-cryptography", "python", "call",
         r"\brsa\.generate_private_key\s*\([^)]*?key_size\s*=\s*(?P<bits>\d+)",
         "RSA", "cryptography", QUANTUM, "medium", 2048),
    Rule("py-ec", "python", "call", r"\bec\.generate_private_key\s*\(",
         "ECC", "cryptography", QUANTUM, "medium"),
    Rule("py-x25519", "python", "call", r"\b(?:x25519\.)?X25519PrivateKey\.generate\s*\(",
         "X25519", "cryptography", QUANTUM, "medium"),
    Rule("py-ml-kem", "python", "call",
         r"""\b(?:oqs\.)?KeyEncapsulation\s*\(\s*["']ML-KEM(?:-(?P<mlkem>\d+))?["']""",
         "ML-KEM", "liboqs", POST_QUANTUM, "info"),
    Rule("py-old-tls", "python", "call",
         r"\bssl\.PROTOCOL_(?:SSLv2|SSLv3|TLSv1|TLSv1_1)\b",
         "TLS<1.2 / SSLv3", "ssl", WEAK, "high"),

    # ------------------------------- Java -------------------------------
    Rule("java-import", "java", "import",
         r"^\s*import\s+(?:static\s+)?((?:javax\.crypto|java\.security|org\.bouncycastle|javax\.net\.ssl)[\w.*]*)",
         LIB, "@1", LIBRARY, "info"),
    Rule("java-des", "java", "call", r'\.getInstance\(\s*"DES(?:/[^"]*)?"',
         "DES", "JCA", BROKEN, "critical"),
    Rule("java-3des", "java", "call", r'\.getInstance\(\s*"DESede(?:/[^"]*)?"',
         "3DES", "JCA", BROKEN, "high"),
    Rule("java-rc4", "java", "call", r'\.getInstance\(\s*"(?:RC4|ARCFOUR)(?:/[^"]*)?"',
         "RC4", "JCA", BROKEN, "critical"),
    Rule("java-md5", "java", "call", r'MessageDigest\.getInstance\(\s*"MD5"',
         "MD5", "JCA", BROKEN, "high"),
    Rule("java-sha1", "java", "call", r'MessageDigest\.getInstance\(\s*"SHA-?1"',
         "SHA-1", "JCA", BROKEN, "high"),
    Rule("java-sha256", "java", "call", r'MessageDigest\.getInstance\(\s*"SHA-?256"',
         "SHA-256", "JCA", INVENTORY, "info"),
    Rule("java-sha512", "java", "call", r'MessageDigest\.getInstance\(\s*"SHA-?512"',
         "SHA-512", "JCA", INVENTORY, "info"),
    Rule("java-aes-ecb", "java", "call", r'Cipher\.getInstance\(\s*"AES(?:/ECB[^"]*)?"\s*\)',
         "AES-ECB", "JCA", WEAK, "high"),
    Rule("java-aes-gcm", "java", "call", r'Cipher\.getInstance\(\s*"AES/GCM[^"]*"\s*(?:,|\))',
         "AES-GCM", "JCA", INVENTORY, "info"),
    Rule("java-aes-cbc", "java", "call", r'Cipher\.getInstance\(\s*"AES/CBC[^"]*"\s*(?:,|\))',
         "AES-CBC", "JCA", INVENTORY, "info"),
    Rule("java-rsa", "java", "call", r'(?:Cipher|KeyPairGenerator)\.getInstance\(\s*"RSA(?:/[^"]*)?"',
         "RSA", "JCA", QUANTUM, "medium"),
    Rule("java-ec", "java", "call", r'KeyPairGenerator\.getInstance\(\s*"(?:EC|ECDSA|ECDH)"',
         "ECC", "JCA", QUANTUM, "medium"),
    Rule("java-x25519", "java", "call",
         r'(?:KeyPairGenerator|KeyAgreement)\.getInstance\(\s*"(?:X25519|XDH)"',
         "X25519", "JCA", QUANTUM, "medium"),
    Rule("java-ml-kem", "java", "call",
         r'(?:KeyPairGenerator|KEM)\.getInstance\(\s*"ML-KEM(?:-(?P<mlkem>\d+))?"',
         "ML-KEM", "JCA", POST_QUANTUM, "info"),
    Rule("java-dh", "java", "call", r'(?:KeyPairGenerator|KeyAgreement)\.getInstance\(\s*"(?:DH|DiffieHellman)"',
         "DH", "JCA", QUANTUM, "medium"),
    Rule("java-keysize", "java", "call", r"\.initialize\(\s*(?P<bits>\d{3,5})\s*[,)]",
         "Asymmetric key size", "JCA", WEAK, "high", 2048),
    Rule("java-old-tls", "java", "call", r'SSLContext\.getInstance\(\s*"(?:SSLv3|TLSv1|TLSv1\.1)"',
         "TLS<1.2 / SSLv3", "JSSE", WEAK, "high"),

    # -------------------------------- Go --------------------------------
    Rule("go-import", "go", "import", r'"((?:golang\.org/x/)?crypto/[a-z0-9/]+)"',
         LIB, "@1", LIBRARY, "info"),
    Rule("go-md5", "go", "call", r"\bmd5\.(?:New|Sum)\s*\(",
         "MD5", "crypto/md5", BROKEN, "high"),
    Rule("go-sha1", "go", "call", r"\bsha1\.(?:New|Sum)\s*\(",
         "SHA-1", "crypto/sha1", BROKEN, "high"),
    Rule("go-sha256", "go", "call", r"\bsha256\.(?:New|Sum256)\s*\(",
         "SHA-256", "crypto/sha256", INVENTORY, "info"),
    Rule("go-sha512", "go", "call", r"\bsha512\.(?:New|Sum512)\s*\(",
         "SHA-512", "crypto/sha512", INVENTORY, "info"),
    Rule("go-des", "go", "call", r"\bdes\.NewCipher\s*\(",
         "DES", "crypto/des", BROKEN, "critical"),
    Rule("go-3des", "go", "call", r"\bdes\.NewTripleDESCipher\s*\(",
         "3DES", "crypto/des", BROKEN, "high"),
    Rule("go-rc4", "go", "call", r"\brc4\.NewCipher\s*\(",
         "RC4", "crypto/rc4", BROKEN, "critical"),
    Rule("go-aes", "go", "call", r"\baes\.NewCipher\s*\(",
         "AES", "crypto/aes", INVENTORY, "info"),
    Rule("go-aes-gcm", "go", "call", r"\bcipher\.NewGCM(?:WithNonceSize|WithTagSize)?\s*\(",
         "AES-GCM", "crypto/cipher", INVENTORY, "info"),
    Rule("go-rsa", "go", "call", r"\brsa\.GenerateKey\s*\([^,]+,\s*(?P<bits>\d+)",
         "RSA", "crypto/rsa", QUANTUM, "medium", 2048),
    Rule("go-ecdsa", "go", "call", r"\becdsa\.GenerateKey\s*\(",
         "ECC", "crypto/ecdsa", QUANTUM, "medium"),
    Rule("go-old-tls", "go", "call",
         r"\bMinVersion\s*:\s*tls\.Version(?:SSL30|TLS10|TLS11)\b",
         "TLS<1.2 / SSLv3", "crypto/tls", WEAK, "high"),
    Rule("go-x25519", "go", "call", r"\becdh\.X25519\s*\(",
         "X25519", "crypto/ecdh", QUANTUM, "medium"),
    Rule("go-ml-kem-768", "go", "call",
         r"\bmlkem\.(?:GenerateKey768|NewDecapsulationKey768|NewEncapsulationKey768)\s*\(",
         "ML-KEM-768", "crypto/mlkem", POST_QUANTUM, "info"),
    Rule("go-ml-kem-1024", "go", "call",
         r"\bmlkem\.(?:GenerateKey1024|NewDecapsulationKey1024|NewEncapsulationKey1024)\s*\(",
         "ML-KEM-1024", "crypto/mlkem", POST_QUANTUM, "info"),

    # ------------------------------ C / C++ -----------------------------
    Rule("cpp-import", "cpp", "import",
         r'#\s*include\s*[<"]((?:openssl|mbedtls|cryptopp|gnutls|botan)/[\w./]+|sodium\.h)[>"]',
         LIB, "@1", LIBRARY, "info"),
    Rule("cpp-md5", "cpp", "call", r"\b(?:MD5_Init|MD5_Update|MD5_Final|MD5|EVP_md5)\s*\(",
         "MD5", "OpenSSL", BROKEN, "high"),
    Rule("cpp-sha1", "cpp", "call", r"\b(?:SHA1_Init|SHA1_Update|SHA1_Final|SHA1|EVP_sha1)\s*\(",
         "SHA-1", "OpenSSL", BROKEN, "high"),
    Rule("cpp-sha256", "cpp", "call", r"\b(?:SHA256_Init|SHA256_Update|SHA256_Final|SHA256|EVP_sha256)\s*\(",
         "SHA-256", "OpenSSL", INVENTORY, "info"),
    Rule("cpp-sha512", "cpp", "call", r"\b(?:SHA512_Init|SHA512_Update|SHA512_Final|SHA512|EVP_sha512)\s*\(",
         "SHA-512", "OpenSSL", INVENTORY, "info"),
    Rule("cpp-des", "cpp", "call",
         r"\b(?:DES_ecb_encrypt|DES_cbc_encrypt|DES_set_key|DES_set_key_checked|EVP_des_(?:ecb|cbc|cfb|ofb))\s*\(",
         "DES", "OpenSSL", BROKEN, "critical"),
    Rule("cpp-3des", "cpp", "call", r"\b(?:EVP_des_ede3[a-z0-9_]*|DES_ede3_cbc_encrypt)\s*\(",
         "3DES", "OpenSSL", BROKEN, "high"),
    Rule("cpp-rc4", "cpp", "call", r"\b(?:RC4_set_key|RC4|EVP_rc4)\s*\(",
         "RC4", "OpenSSL", BROKEN, "critical"),
    Rule("cpp-aes-ecb", "cpp", "call", r"\bEVP_aes_(?:128|192|256)_ecb\s*\(",
         "AES-ECB", "OpenSSL", WEAK, "high"),
    Rule("cpp-aes-gcm", "cpp", "call", r"\bEVP_aes_(?P<bits>128|192|256)_gcm\s*\(",
         "AES-GCM", "OpenSSL", INVENTORY, "info"),
    Rule("cpp-aes-cbc", "cpp", "call", r"\bEVP_aes_(?P<bits>128|192|256)_cbc\s*\(",
         "AES-CBC", "OpenSSL", INVENTORY, "info"),
    Rule("cpp-rsa", "cpp", "call", r"\bRSA_generate_key(?:_ex)?\s*\([^)]*?(?P<bits>\d{3,5})",
         "RSA", "OpenSSL", QUANTUM, "medium", 2048),
    Rule("cpp-ec", "cpp", "call", r"\b(?:EC_KEY_new_by_curve_name|EC_KEY_generate_key)\s*\(",
         "ECC", "OpenSSL", QUANTUM, "medium"),
    Rule("cpp-x25519", "cpp", "call", r"\bEVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_X25519\b",
         "X25519", "OpenSSL", QUANTUM, "medium"),
    Rule("cpp-ml-kem", "cpp", "call",
         r'\bEVP_PKEY_CTX_new_from_name\s*\([^,]+,\s*"ML-KEM(?:-(?P<mlkem>\d+))?"',
         "ML-KEM", "OpenSSL", POST_QUANTUM, "info"),
    Rule("cpp-old-tls", "cpp", "call", r"\b(?:SSLv3_method|TLSv1_method|TLSv1_1_method)\s*\(",
         "TLS<1.2 / SSLv3", "OpenSSL", WEAK, "high"),
]
