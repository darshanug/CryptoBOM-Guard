import hashlib

# INTENTIONAL WEAK CRYPTO (test fixture)
def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()  # weak: MD5


def legacy_token(data: str) -> str:
    return hashlib.sha1(data.encode()).hexdigest()  # weak: SHA-1


def verify_password(password: str, digest: str) -> bool:
    return hash_password(password) == digest
