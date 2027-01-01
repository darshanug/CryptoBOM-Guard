#include <openssl/md5.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/ssl.h>
#include <cstdio>

void audit() {
    EVP_md5();
    EVP_sha1();
    EVP_sha256();
    EVP_sha512();

    EVP_des_cbc();
    EVP_des_ede3_cbc();
    EVP_rc4();

    EVP_aes_128_ecb();
    EVP_aes_128_gcm();
    EVP_aes_256_gcm();
    EVP_aes_256_cbc();

    RSA* rsa = RSA_new();
    BIGNUM* e = BN_new();
    BN_set_word(e, RSA_F4);

    RSA_generate_key_ex(rsa, 1024, e, nullptr);
    RSA_generate_key_ex(rsa, 2048, e, nullptr);
    RSA_generate_key_ex(rsa, 4096, e, nullptr);

    EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);

    EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr);

    TLSv1_method();
    TLSv1_1_method();
    TLS_method();

    // EVP_md5();

    printf("EVP_md5()");
}
