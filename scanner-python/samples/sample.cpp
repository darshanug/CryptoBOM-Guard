#include <openssl/md5.h>
#include <openssl/des.h>
#include <openssl/rsa.h>
#include <openssl/evp.h>
#include <iostream>

int main() {
    unsigned char out[16];
    MD5((const unsigned char*)"data", 4, out);
    const EVP_CIPHER *c = EVP_des_cbc();
    const EVP_CIPHER *a = EVP_aes_128_ecb();
    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();
    RSA_generate_key_ex(rsa, 1024, e, NULL);
    SHA1((const unsigned char*)"data", 4, out);
    return 0;
}
