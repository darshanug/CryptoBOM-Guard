package main

import (
    "crypto/md5"
    legacy "crypto/md5"
    "crypto/sha1"
    "crypto/sha256"
    "crypto/sha512"
    "crypto/des"
    "crypto/aes"
    "crypto/cipher"
    "crypto/rsa"
    "crypto/rand"
    "crypto/ecdh"
    "crypto/mlkem"
    "fmt"
)

func main() {
    data := []byte("controlled-test")

    md5.Sum(data)
    sha1.Sum(data)
    sha256.Sum256(data)
    sha512.Sum512(data)

    legacy.Sum(data)

    des.NewCipher(make([]byte, 8))
    des.NewTripleDESCipher(make([]byte, 24))

    rsa.GenerateKey(rand.Reader, 1024)
    rsa.GenerateKey(rand.Reader, 2048)
    rsa.GenerateKey(rand.Reader, 4096)

    aes128, _ := aes.NewCipher(make([]byte, 16))
    aes256, _ := aes.NewCipher(make([]byte, 32))

    cipher.NewGCM(aes128)
    cipher.NewGCM(aes256)

    ecdh.X25519().GenerateKey(rand.Reader)
    mlkem.GenerateKey768()

    // md5.Sum(data)

    fmt.Println("md5.Sum(data)")
}
