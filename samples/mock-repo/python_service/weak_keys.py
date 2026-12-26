# INTENTIONAL WEAK CRYPTO (test fixture)
from cryptography.hazmat.decrepit.ciphers import algorithms
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher


def generate_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)  # weak: RSA-1024


def rc4_encrypt(key: bytes, plaintext: bytes) -> bytes:
    cipher = Cipher(algorithms.ARC4(key), mode=None)  # weak: RC4
    encryptor = cipher.encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()
