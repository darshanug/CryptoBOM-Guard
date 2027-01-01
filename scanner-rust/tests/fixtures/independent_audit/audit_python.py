import hashlib
import hashlib as h
from hashlib import md5 as digest
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA

data = b"controlled-test"

hashlib.md5(data)
hashlib.sha1(data)
hashlib.sha256(data)
hashlib.sha512(data)

h.md5(data)
digest(data)

RSA.generate(1024)
RSA.generate(2048)
RSA.generate(4096)

AES.new(b"1234567890123456", AES.MODE_ECB)
AES.new(b"1234567890123456", AES.MODE_GCM)
AES.new(b"12345678901234567890123456789012", AES.MODE_GCM)

# hashlib.md5(data)

print("hashlib.md5(data)")
