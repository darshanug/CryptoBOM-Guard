package main

import (
    "crypto/md5"
    "crypto/sha1"
    "fmt"
)

// INTENTIONAL WEAK CRYPTO (test fixture)
func main() {
    sumMd5 := md5.Sum([]byte("password"))
    sumSha1 := sha1.Sum([]byte("password"))
    fmt.Printf("%x %x\n", sumMd5, sumSha1)
}
