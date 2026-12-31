#ifndef PACT_DRONE_H
#define PACT_DRONE_H
#include <stddef.h>
#include <stdint.h>

#define KEM_PK 1184
#define KEM_SK 2400
#define KEM_CT 1088
#define TAG 16
#define MSG1 (KEM_PK + 32 + KEM_CT + 24 + TAG)
#define MSG2 (KEM_CT + 32 + KEM_CT + TAG + 32 + 128 + TAG)
#define MSG3 (32 + TAG)

typedef struct {
    uint8_t kem_sk[KEM_SK], pk_pq[KEM_PK], x_sk[32], pk_cl[32], id[16];
} drone_identity;

typedef struct {
    uint8_t ekem_sk[KEM_SK], ex_sk[32], es[32], t1[32];
} drone_session;

typedef struct {
    uint8_t d2m[32], m2d[32], ticket_seed[32];
} drone_keys;

int drone_boot(drone_identity *d, const uint8_t seed[32]);
int drone_start(const drone_identity *d, drone_session *s, const uint8_t *mc_pq,
                const uint8_t *mc_cl, uint64_t ctr, uint8_t msg1[MSG1]);
int drone_finish(const drone_identity *d, drone_session *s, const uint8_t *mc_pq,
                 const uint8_t *mc_cl, const uint8_t msg2[MSG2],
                 uint8_t msg3[MSG3], drone_keys *k);

void sha3_parts(uint8_t out[32], const uint8_t *const *p, const size_t *n, int count);
void gcm_seal(const uint8_t key[32], const uint8_t *ad, size_t adlen,
              const uint8_t *in, size_t len, uint8_t *out);
int gcm_open(const uint8_t key[32], const uint8_t *ad, size_t adlen,
             const uint8_t *in, size_t len, uint8_t *out);

void randombytes_fill(uint8_t *out, size_t n);
int kem_keypair(uint8_t *pk, uint8_t *sk, const uint8_t coins[64]);
int kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
void x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
#endif
