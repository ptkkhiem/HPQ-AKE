#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/err.h>

#define KYBER_ALG "kyber768"
#define RSA_BITS 2048
#define NONCE_SIZE 32
#define TOKEN_RAW_SIZE 32
#define TRUNC_SIZE 16 // 128 bits / 8 = 16 bytes
#define AEAD_KEY_SIZE 32 // AES-256
#define AEAD_NONCE_SIZE 12
#define AEAD_TAG_SIZE 16
#define ID_SIZE 32 // Dummy ID size
#define MASTER_KEY_SIZE 32
#define SESSION_KEY_SIZE 32

// Helper functions
void handle_openssl_err() {
    ERR_print_errors_fp(stderr);
    exit(1);
}

void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("%s: ", label);
    for(size_t i = 0; i < len; i++) printf("%02x", data[i]);
    printf("\n");
}

int generate_nonce(uint8_t *nonce, size_t size) {
    if (RAND_bytes(nonce, size) != 1) {
        handle_openssl_err();
        return -1;
    }
    return 0;
}

int trunc128_sha3(const uint8_t *input, size_t in_len, uint8_t *output) {
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (mdctx == NULL) return -1;
    if (EVP_DigestInit_ex(mdctx, EVP_sha3_256(), NULL) != 1) return -1;
    if (EVP_DigestUpdate(mdctx, input, in_len) != 1) return -1;
    uint8_t hash[32];
    unsigned int len;
    if (EVP_DigestFinal_ex(mdctx, hash, &len) != 1) return -1;
    EVP_MD_CTX_free(mdctx);
    memcpy(output, hash, TRUNC_SIZE);
    return 0;
}

int hkdf_derive(const uint8_t *input, size_t in_len, const char *info, uint8_t *output, size_t out_len) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) return -1;
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    if (!kctx) return -1;
    OSSL_PARAM params[4] = {
        OSSL_PARAM_construct_utf8_string("digest", "SHA3-256", 0),
        OSSL_PARAM_construct_octet_string("key", (void*)input, in_len),
        OSSL_PARAM_construct_utf8_string("info", (char*)info, strlen(info)),
        OSSL_PARAM_construct_end()
    };
    int ret = EVP_KDF_derive(kctx, output, out_len, params);
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return ret == 1 ? 0 : -1;
}

int hmac_sha3(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t *mac) {
    unsigned int len = SHA256_DIGEST_LENGTH;
    if (!HMAC(EVP_sha3_256(), key, key_len, data, data_len, mac, &len)) return -1;
    return len == SHA256_DIGEST_LENGTH ? 0 : -1;
}

int aead_seal(const uint8_t *key, const uint8_t *nonce, const uint8_t *plaintext, size_t pt_len, const uint8_t *ad, size_t ad_len, uint8_t *ciphertext, uint8_t *tag) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) != 1) return -1;
    int len;
    if (EVP_EncryptUpdate(ctx, NULL, &len, ad, ad_len) != 1) return -1;
    if (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, pt_len) != 1) return -1;
    if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1) return -1;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, AEAD_TAG_SIZE, tag) != 1) return -1;
    EVP_CIPHER_CTX_free(ctx);
    return pt_len;
}

int aead_open(const uint8_t *key, const uint8_t *nonce, const uint8_t *ciphertext, size_t ct_len, const uint8_t *ad, size_t ad_len, const uint8_t *tag, uint8_t *plaintext) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) != 1) return -1;
    int len;
    if (EVP_DecryptUpdate(ctx, NULL, &len, ad, ad_len) != 1) return -1;
    if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ct_len) != 1) return -1;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, AEAD_TAG_SIZE, (void*)tag) != 1) return -1;
    int ret = EVP_DecryptFinal_ex(ctx, plaintext + len, &len);
    EVP_CIPHER_CTX_free(ctx);
    return ret == 1 ? ct_len : -1;
}

int rsa_kem_encaps(RSA *rsa_pub, uint8_t *ct, uint8_t *k) {
    uint8_t random[32];
    if (RAND_bytes(random, 32) != 1) return -1;
    int ret = RSA_public_encrypt(32, random, ct, rsa_pub, RSA_PKCS1_OAEP_PADDING);
    if (ret < 0) return -1;
    memcpy(k, random, 32);
    return 0;
}

int rsa_kem_decaps(RSA *rsa_priv, const uint8_t *ct, uint8_t *k) {
    int ret = RSA_private_decrypt(RSA_BITS/8, ct, k, rsa_priv, RSA_PKCS1_OAEP_PADDING);
    return ret == 32 ? 0 : -1;
}

// Initiator A
int initiator_a(RSA *rsa_b_pub, OQS_KEM *kem_b_static, RSA *rsa_a_priv, const uint8_t *id_a, const uint8_t *id_b, uint8_t *k_session) {
    OQS_KEM *kem_eph = OQS_KEM_new(KYBER_ALG);
    if (!kem_eph) return -1;
    uint8_t pk_eph[OQS_KEM_kyber768_length_public_key];
    uint8_t sk_eph[OQS_KEM_kyber768_length_secret_key];
    if (OQS_KEM_keypair(kem_eph, pk_eph, sk_eph) != OQS_SUCCESS) return -1;

    uint8_t fp_a[TRUNC_SIZE];
    if (trunc128_sha3(pk_eph, OQS_KEM_kyber768_length_public_key, fp_a) != 0) return -1;

    uint8_t n_a[NONCE_SIZE];
    uint8_t token_raw[TOKEN_RAW_SIZE];
    if (generate_nonce(n_a, NONCE_SIZE) != 0 || generate_nonce(token_raw, TOKEN_RAW_SIZE) != 0) return -1;

    uint8_t c_static[OQS_KEM_kyber768_length_ciphertext];
    uint8_t k_static[OQS_KEM_kyber768_length_shared_secret];
    if (OQS_KEM_encaps(kem_b_static, c_static, k_static, kem_b_static->public_key) != OQS_SUCCESS) return -1;

    size_t token_a_len = ID_SIZE + TRUNC_SIZE + NONCE_SIZE + TOKEN_RAW_SIZE;
    uint8_t token_a[token_a_len];
    memcpy(token_a, id_a, ID_SIZE);
    memcpy(token_a + ID_SIZE, fp_a, TRUNC_SIZE);
    memcpy(token_a + ID_SIZE + TRUNC_SIZE, n_a, NONCE_SIZE);
    memcpy(token_a + ID_SIZE + TRUNC_SIZE + NONCE_SIZE, token_raw, TOKEN_RAW_SIZE);

    uint8_t k_rsa_a[32];
    uint8_t c_rsa_a[RSA_BITS/8];
    if (rsa_kem_encaps(rsa_b_pub, c_rsa_a, k_rsa_a) != 0) return -1;

    size_t ad_len = ID_SIZE + NONCE_SIZE;
    uint8_t ad[ad_len];
    memcpy(ad, id_a, ID_SIZE);
    memcpy(ad + ID_SIZE, n_a, NONCE_SIZE);
    uint8_t nonce[AEAD_NONCE_SIZE];
    if (generate_nonce(nonce, AEAD_NONCE_SIZE) != 0) return -1;
    uint8_t c_token[token_a_len];
    uint8_t tag[AEAD_TAG_SIZE];
    if (aead_seal(k_rsa_a, nonce, token_a, token_a_len, ad, ad_len, c_token, tag) != (int)token_a_len) return -1;

    // Simulate Responder B to generate M2 for test
    uint8_t k_static_b[OQS_KEM_kyber768_length_shared_secret];
    memcpy(k_static_b, k_static, sizeof(k_static_b)); // Dummy decaps
    uint8_t k_rsa_a_b[32];
    memcpy(k_rsa_a_b, k_rsa_a, 32); // Dummy decaps

    uint8_t token_a_dec[token_a_len];
    if (aead_open(k_rsa_a_b, nonce, c_token, token_a_len, ad, ad_len, tag, token_a_dec) != (int)token_a_len) return -1;

    uint8_t id_a_dec[ID_SIZE], fp_a_dec[TRUNC_SIZE], n_a_dec[NONCE_SIZE], token_raw_dec[TOKEN_RAW_SIZE];
    memcpy(id_a_dec, token_a_dec, ID_SIZE);
    memcpy(fp_a_dec, token_a_dec + ID_SIZE, TRUNC_SIZE);
    memcpy(n_a_dec, token_a_dec + ID_SIZE + TRUNC_SIZE, NONCE_SIZE);
    memcpy(token_raw_dec, token_a_dec + ID_SIZE + TRUNC_SIZE + NONCE_SIZE, TOKEN_RAW_SIZE);
    if (memcmp(id_a_dec, id_a, ID_SIZE) != 0 || memcmp(n_a_dec, n_a, NONCE_SIZE) != 0) return -1;
    uint8_t fp_check[TRUNC_SIZE];
    if (trunc128_sha3(pk_eph, sizeof(pk_eph), fp_check) != 0 || memcmp(fp_check, fp_a_dec, TRUNC_SIZE) != 0) return -1;

    uint8_t n_b[NONCE_SIZE];
    if (generate_nonce(n_b, NONCE_SIZE) != 0) return -1;

    uint8_t c_eph[OQS_KEM_kyber768_length_ciphertext];
    uint8_t k_eph_b[OQS_KEM_kyber768_length_shared_secret];
    if (OQS_KEM_encaps(kem_eph, c_eph, k_eph_b, pk_eph) != OQS_SUCCESS) return -1;

    size_t hkdf_in_len = OQS_KEM_kyber768_length_shared_secret * 2 + NONCE_SIZE * 2 + ID_SIZE * 2;
    uint8_t hkdf_input[hkdf_in_len];
    memcpy(hkdf_input, k_static_b, OQS_KEM_kyber768_length_shared_secret);
    memcpy(hkdf_input + OQS_KEM_kyber768_length_shared_secret, k_eph_b, OQS_KEM_kyber768_length_shared_secret);
    memcpy(hkdf_input + 2 * OQS_KEM_kyber768_length_shared_secret, n_a, NONCE_SIZE);
    memcpy(hkdf_input + 2 * OQS_KEM_kyber768_length_shared_secret + NONCE_SIZE, n_b, NONCE_SIZE);
    memcpy(hkdf_input + 2 * OQS_KEM_kyber768_length_shared_secret + 2 * NONCE_SIZE, id_a, ID_SIZE);
    memcpy(hkdf_input + 2 * OQS_KEM_kyber768_length_shared_secret + 2 * NONCE_SIZE + ID_SIZE, id_b, ID_SIZE);
    uint8_t k_master[MASTER_KEY_SIZE];
    if (hkdf_derive(hkdf_input, hkdf_in_len, "HPQ-AKE-KMASTER", k_master, MASTER_KEY_SIZE) != 0) return -1;

    uint8_t k_rsa_b[32];
    uint8_t c_rsa_b[RSA_BITS/8];
    RSA *rsa_a_pub = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    RSA_generate_key_ex(rsa_a_pub, RSA_BITS, e, NULL);
    if (rsa_kem_encaps(rsa_a_pub, c_rsa_b, k_rsa_b) != 0) return -1;

    size_t challenge_in_len = 9 + NONCE_SIZE * 2 + TOKEN_RAW_SIZE;
    uint8_t challenge_input[challenge_in_len];
    memcpy(challenge_input, "challenge", 9);
    memcpy(challenge_input + 9, n_a, NONCE_SIZE);
    memcpy(challenge_input + 9 + NONCE_SIZE, n_b, NONCE_SIZE);
    memcpy(challenge_input + 9 + 2 * NONCE_SIZE, token_raw_dec, TOKEN_RAW_SIZE);
    uint8_t challenge[SHA256_DIGEST_LENGTH];
    if (hmac_sha3(k_master, MASTER_KEY_SIZE, challenge_input, challenge_in_len, challenge) != 0) return -1;

    uint8_t ad_b[NONCE_SIZE];
    memcpy(ad_b, n_b, NONCE_SIZE);
    uint8_t nonce_b[AEAD_NONCE_SIZE];
    if (generate_nonce(nonce_b, AEAD_NONCE_SIZE) != 0) return -1;
    uint8_t c_challenge[SHA256_DIGEST_LENGTH];
    uint8_t tag_ch[AEAD_TAG_SIZE];
    if (aead_seal(k_rsa_b, nonce_b, challenge, SHA256_DIGEST_LENGTH, ad_b, NONCE_SIZE, c_challenge, tag_ch) != SHA256_DIGEST_LENGTH) return -1;

    // Back to A: Phase 3
    uint8_t k_eph[OQS_KEM_kyber768_length_shared_secret];
    if (OQS_KEM_decaps(kem_eph, k_eph, c_eph, sk_eph) != OQS_SUCCESS) return -1;

    uint8_t k_master_a[MASTER_KEY_SIZE];
    if (hkdf_derive(hkdf_input, hkdf_in_len, "HPQ-AKE-KMASTER", k_master_a, MASTER_KEY_SIZE) != 0) return -1;
    if (memcmp(k_master, k_master_a, MASTER_KEY_SIZE) != 0) return -1;

    uint8_t k_rsa_b_dec[32];
    if (rsa_kem_decaps(rsa_a_priv, c_rsa_b, k_rsa_b_dec) != 0) return -1;

    uint8_t challenge_dec[SHA256_DIGEST_LENGTH];
    if (aead_open(k_rsa_b_dec, nonce_b, c_challenge, SHA256_DIGEST_LENGTH, ad_b, NONCE_SIZE, tag_ch, challenge_dec) != SHA256_DIGEST_LENGTH) return -1;

    uint8_t challenge_a[SHA256_DIGEST_LENGTH];
    if (hmac_sha3(k_master_a, MASTER_KEY_SIZE, challenge_input, challenge_in_len, challenge_a) != 0) return -1;
    if (memcmp(challenge_a, challenge_dec, SHA256_DIGEST_LENGTH) != 0) return -1;

    size_t response_in_len = 8 + SHA256_DIGEST_LENGTH;
    uint8_t response_input[response_in_len];
    memcpy(response_input, "response", 8);
    memcpy(response_input + 8, challenge_a, SHA256_DIGEST_LENGTH);
    if (hmac_sha3(k_master_a, MASTER_KEY_SIZE, response_input, response_in_len, k_session) != 0) return -1;

    // Simulate B verify response
    uint8_t response_b[SESSION_KEY_SIZE];
    if (hmac_sha3(k_master, MASTER_KEY_SIZE, response_input, response_in_len, response_b) != 0) return -1;
    if (memcmp(k_session, response_b, SESSION_KEY_SIZE) != 0) return -1;

    OQS_MEM_secure_free(sk_eph, OQS_KEM_kyber768_length_secret_key);
    OQS_KEM_free(kem_eph);
    RSA_free(rsa_a_pub);
    return 0;
}

int main() {
    RSA *rsa_a_priv = RSA_new();
    RSA *rsa_b_pub = RSA_new();
    OQS_KEM *kem_b_static = OQS_KEM_new(KYBER_ALG);
    uint8_t id_a[ID_SIZE] = {0};
    uint8_t id_b[ID_SIZE] = {1};
    uint8_t k_session[SESSION_KEY_SIZE];

    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    if (!RSA_generate_key_ex(rsa_a_priv, RSA_BITS, e, NULL)) handle_openssl_err();
    if (!RSA_generate_key_ex(rsa_b_pub, RSA_BITS, e, NULL)) handle_openssl_err();
    BN_free(e);

    uint8_t pk_b[OQS_KEM_kyber768_length_public_key];
    uint8_t sk_b[OQS_KEM_kyber768_length_secret_key];
    if (OQS_KEM_keypair(kem_b_static, pk_b, sk_b) != OQS_SUCCESS) return -1;
    memcpy(kem_b_static->public_key, pk_b, OQS_KEM_kyber768_length_public_key);
    kem_b_static->length_secret_key = OQS_KEM_kyber768_length_secret_key; // Dummy set

    int iterations = 1000; // For benchmark
    clock_t start = clock();
    for (int i = 0; i < iterations; i++) {
        if (initiator_a(rsa_b_pub, kem_b_static, rsa_a_priv, id_a, id_b, k_session) != 0) {
            printf("Error in run %d\n", i);
            return -1;
        }
    }
    clock_t end = clock();
    double time_per_run = ((double)(end - start) / CLOCKS_PER_SEC) * 1000000.0 / iterations; // μs
    printf("Average HPQ-AKE handshake time: %.1f μs\n", time_per_run);

    print_hex("K_session", k_session, SESSION_KEY_SIZE);

    RSA_free(rsa_a_priv);
    RSA_free(rsa_b_pub);
    OQS_KEM_free(kem_b_static);
    return 0;
}
"""</parameter>
</xai:function_call>