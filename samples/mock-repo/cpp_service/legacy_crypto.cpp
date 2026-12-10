#include <openssl/md5.h>
#include <openssl/sha.h>
#include <openssl/des.h>
#include <string.h>
#include <stdio.h>

// INTENTIONAL WEAK CRYPTO (test fixture)
void hash_md5(const unsigned char* data, size_t len, unsigned char* out) {
    MD5_CTX ctx;
    MD5_Init(&ctx);
    MD5_Update(&ctx, data, len);
    MD5_Final(out, &ctx);
}

void hash_sha1(const unsigned char* data, size_t len, unsigned char* out) {
    SHA_CTX ctx;
    SHA1_Init(&ctx);
    SHA1_Update(&ctx, data, len);
    SHA1_Final(out, &ctx);
}
