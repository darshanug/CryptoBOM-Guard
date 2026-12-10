package main

import (
	"crypto/des"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
)

func main() {
	_ = md5.New()
	_ = sha1.Sum([]byte("x"))
	_, _ = des.NewCipher([]byte("12345678"))
	_, _ = rsa.GenerateKey(rand.Reader, 1024)
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}
