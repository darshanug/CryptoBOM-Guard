# DEMO ONLY: intentionally weak, never merge
import hashlib


def weak_digests(data: bytes) -> tuple[str, str]:
    first = hashlib.md5(data).hexdigest()
    second = hashlib.sha1(data).hexdigest()
    return first, second
