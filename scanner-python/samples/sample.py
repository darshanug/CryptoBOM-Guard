import hashlib
import ssl
from Crypto.Cipher import DES, AES
from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.asymmetric import rsa, ec


def weak_hash(data):
    return hashlib.md5(data).hexdigest()


def another_hash(data):
    return hashlib.sha1(data).hexdigest()


def legacy_cipher(key):
    return DES.new(key, DES.MODE_ECB)


def ecb_mode(key):
    return AES.new(key, AES.MODE_ECB)


def make_rsa_small():
    return RSA.generate(1024)


def make_rsa_ok():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_ec():
    return ec.generate_private_key(ec.SECP256R1())


def old_tls():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)
