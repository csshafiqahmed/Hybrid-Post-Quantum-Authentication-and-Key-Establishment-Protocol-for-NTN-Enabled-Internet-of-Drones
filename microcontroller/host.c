#include <openssl/evp.h>
#include <string.h>
#include "aes.h"
#include "drone.h"

int OQS_KEM_ml_kem_768_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *seed);
int OQS_KEM_ml_kem_768_encaps_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *seed);
int OQS_KEM_ml_kem_768_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

static uint8_t tape[128];
static size_t used;

void host_tape(const uint8_t *t) { memcpy(tape, t, 128); used = 0; }
void randombytes_fill(uint8_t *out, size_t n) { memcpy(out, tape + used, n); used += n; }
int kem_keypair(uint8_t *pk, uint8_t *sk, const uint8_t c[64]) { return OQS_KEM_ml_kem_768_keypair_derand(pk, sk, c); }
int kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    uint8_t c[32];
    randombytes_fill(c, 32);
    return OQS_KEM_ml_kem_768_encaps_derand(ct, ss, pk, c);
}
int kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) { return OQS_KEM_ml_kem_768_decaps(ss, ct, sk); }
void x25519(uint8_t out[32], const uint8_t k[32], const uint8_t p[32]) {
    size_t n = 32;
    EVP_PKEY *a = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, 0, k, 32);
    EVP_PKEY *b = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, 0, p, 32);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(a, 0);
    memset(out, 0, 32);
    EVP_PKEY_derive_init(c);
    EVP_PKEY_derive_set_peer(c, b);
    EVP_PKEY_derive(c, out, &n);
    EVP_PKEY_CTX_free(c); EVP_PKEY_free(a); EVP_PKEY_free(b);
}
void aes256_ecb_keyexp(aes256ctx *r, const unsigned char *key) { memcpy(r, key, 32); }
void aes256_ecb(unsigned char *out, const unsigned char *in, size_t blocks, const aes256ctx *r) {
    int n;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_aes_256_ecb(), 0, (const unsigned char *)r, 0);
    EVP_EncryptUpdate(c, out, &n, in, (int)(16 * blocks));
    EVP_CIPHER_CTX_free(c);
}
