# DEMO ONLY: clean cryptographic hashing example
import hashlib


def strong_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
