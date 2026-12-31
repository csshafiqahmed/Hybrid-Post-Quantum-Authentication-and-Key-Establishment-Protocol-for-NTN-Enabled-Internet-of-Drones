#include "drone.h"
#include <string.h>
#include "aes.h"
#include "fips202.h"

#define LBL "PACT/v3"
#define S(x) (const uint8_t *)(x), sizeof(x) - 1
#define RATE 136

static const uint8_t base[32] = {9};

static void be(uint8_t *o, uint64_t v, int n) {
    while (n--) { o[n] = (uint8_t)v; v >>= 8; }
}

static int differ(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    while (n--) d |= a[n] ^ b[n];
    return d;
}

static void wipe(void *p, size_t n) {
    volatile uint8_t *q = p;
    while (n--) *q++ = 0;
}

typedef struct { sha3_256incctx c; uint8_t opad[RATE]; } hmac_ctx;

static void hmac_init(hmac_ctx *h, const uint8_t *key, size_t n) {
    uint8_t ipad[RATE];
    memset(ipad, 0x36, RATE);
    memset(h->opad, 0x5c, RATE);
    for (size_t i = 0; i < n; i++) { ipad[i] ^= key[i]; h->opad[i] ^= key[i]; }
    sha3_256_inc_init(&h->c);
    sha3_256_inc_absorb(&h->c, ipad, RATE);
    wipe(ipad, RATE);
}

static void hmac_add(hmac_ctx *h, const uint8_t *p, size_t n) { sha3_256_inc_absorb(&h->c, p, n); }

static void hmac_end(hmac_ctx *h, uint8_t out[32]) {
    uint8_t inner[32];
    sha3_256_inc_finalize(inner, &h->c);
    sha3_256_inc_init(&h->c);
    sha3_256_inc_absorb(&h->c, h->opad, RATE);
    sha3_256_inc_absorb(&h->c, inner, 32);
    sha3_256_inc_finalize(out, &h->c);
    wipe(h->opad, RATE);
}

static void extract(uint8_t out[32], const uint8_t *salt, size_t sn, const uint8_t ikm[32]) {
    hmac_ctx h;
    hmac_init(&h, salt, sn);
    hmac_add(&h, ikm, 32);
    hmac_end(&h, out);
}

typedef struct { const uint8_t *p; size_t n; } part;

static void expand(uint8_t *out, size_t len, const uint8_t prk[32], const part *info, int count) {
    uint8_t t[32], i = 1;
    for (size_t done = 0; done < len; done += 32, i++) {
        hmac_ctx h;
        hmac_init(&h, prk, 32);
        if (i > 1) hmac_add(&h, t, 32);
        for (int j = 0; j < count; j++) hmac_add(&h, info[j].p, info[j].n);
        hmac_add(&h, &i, 1);
        hmac_end(&h, t);
        memcpy(out + done, t, 32);
    }
    wipe(t, 32);
}

void sha3_parts(uint8_t out[32], const uint8_t *const *p, const size_t *n, int count) {
    sha3_256incctx c;
    uint8_t len[4];
    sha3_256_inc_init(&c);
    for (int i = 0; i < count; i++) {
        be(len, n[i], 4);
        sha3_256_inc_absorb(&c, len, 4);
        sha3_256_inc_absorb(&c, p[i], n[i]);
    }
    sha3_256_inc_finalize(out, &c);
}

static uint32_t word(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void ghash_block(uint32_t y[4], const uint32_t h[4], const uint8_t b[16]) {
    uint32_t v0 = h[0], v1 = h[1], v2 = h[2], v3 = h[3], z0 = 0, z1 = 0, z2 = 0, z3 = 0;
    for (int i = 0; i < 4; i++) {
        uint32_t x = y[i] ^ word(b + 4 * i);
        for (int j = 0; j < 32; j++) {
            uint32_t m = (uint32_t)((int32_t)x >> 31), r = -(v3 & 1) & 0xe1000000;
            x <<= 1;
            z0 ^= v0 & m; z1 ^= v1 & m; z2 ^= v2 & m; z3 ^= v3 & m;
            v3 = v3 >> 1 | v2 << 31; v2 = v2 >> 1 | v1 << 31;
            v1 = v1 >> 1 | v0 << 31; v0 = v0 >> 1 ^ r;
        }
    }
    y[0] = z0; y[1] = z1; y[2] = z2; y[3] = z3;
}

static void ghash(uint32_t y[4], const uint32_t h[4], const uint8_t *p, size_t n) {
    uint8_t b[16];
    for (; n >= 16; n -= 16, p += 16) ghash_block(y, h, p);
    if (n) { memset(b, 0, 16); memcpy(b, p, n); ghash_block(y, h, b); }
}

static void gcm(const uint8_t key[32], const uint8_t *ad, size_t adlen, const uint8_t *in,
                size_t len, uint8_t *out, uint8_t tag[16], int open) {
    aes256ctx a;
    uint8_t b[32] = {0}, k[32];
    uint32_t h[4], y[4] = {0};
    aes256_ecb_keyexp(&a, key);
    aes256_ecb(k, b, 1, &a);
    for (int i = 0; i < 4; i++) h[i] = word(k + 4 * i);
    ghash(y, h, ad, adlen);
    if (open) ghash(y, h, in, len);
    for (size_t i = 0, c = 2; i < len; i += 32, c += 2) {
        be(b + 12, c, 4);
        be(b + 28, c + 1, 4);
        aes256_ecb(k, b, 2, &a);
        for (size_t j = 0; j < 32 && i + j < len; j++) out[i + j] = in[i + j] ^ k[j];
    }
    if (!open) ghash(y, h, out, len);
    be(b, (uint64_t)adlen * 8, 8);
    be(b + 8, (uint64_t)len * 8, 8);
    ghash_block(y, h, b);
    memset(b, 0, 16);
    b[15] = 1;
    aes256_ecb(k, b, 1, &a);
    for (int i = 0; i < 4; i++) be(tag + 4 * i, y[i] ^ word(k + 4 * i), 4);
    wipe(&a, sizeof a);
}

void gcm_seal(const uint8_t key[32], const uint8_t *ad, size_t adlen, const uint8_t *in,
              size_t len, uint8_t *out) {
    gcm(key, ad, adlen, in, len, out, out + len, 0);
}

int gcm_open(const uint8_t key[32], const uint8_t *ad, size_t adlen, const uint8_t *in,
             size_t len, uint8_t *out) {
    uint8_t tag[16];
    gcm(key, ad, adlen, in, len, out, tag, 1);
    if (!differ(tag, in + len, 16)) return 0;
    wipe(out, len);
    return -1;
}

static int shared(uint8_t out[32], const uint8_t sk[32], const uint8_t pk[32]) {
    static const uint8_t zero[32];
    x25519(out, sk, pk);
    return differ(out, zero, 32) ? 0 : -1;
}

static void label(uint8_t out[16], const char *l, size_t n, const uint8_t *pq, const uint8_t *cl) {
    uint8_t h[32];
    const uint8_t *p[] = {(const uint8_t *)l, pq, cl};
    const size_t z[] = {n, KEM_PK, 32};
    sha3_parts(h, p, z, 3);
    memcpy(out, h, 16);
}

int drone_boot(drone_identity *d, const uint8_t seed[32]) {
    uint8_t coins[64];
    const part a = {S(LBL "/id/mlkem")}, b = {S(LBL "/id/x25519")};
    expand(coins, 64, seed, &a, 1);
    int r = kem_keypair(d->pk_pq, d->kem_sk, coins);
    wipe(coins, 64);
    expand(d->x_sk, 32, seed, &b, 1);
    x25519(d->pk_cl, d->x_sk, base);
    label(d->id, LBL "/idlabel", sizeof(LBL "/idlabel") - 1, d->pk_pq, d->pk_cl);
    return r;
}

int drone_start(const drone_identity *d, drone_session *s, const uint8_t *mc_pq,
                const uint8_t *mc_cl, uint64_t ctr, uint8_t msg1[MSG1]) {
    uint8_t rnd[64], ss[32], cl[32], k1[32], id_m[16], pt[24];
    uint8_t *epk = msg1, *ecl = msg1 + KEM_PK, *ct = ecl + 32;
    int r;
    randombytes_fill(rnd, 64);
    r = kem_keypair(epk, s->ekem_sk, rnd);
    randombytes_fill(s->ex_sk, 32);
    x25519(ecl, s->ex_sk, base);
    r |= kem_enc(ct, ss, mc_pq);
    r |= shared(cl, s->ex_sk, mc_cl);
    extract(s->es, S(LBL "/es"), ss);
    extract(s->es, s->es, 32, cl);
    label(id_m, LBL "/mlabel", sizeof(LBL "/mlabel") - 1, mc_pq, mc_cl);
    const uint8_t *p[] = {(const uint8_t *)LBL "/t1", epk, ecl, ct, id_m};
    const size_t z[] = {sizeof(LBL "/t1") - 1, KEM_PK, 32, KEM_CT, 16};
    sha3_parts(s->t1, p, z, 5);
    const part info[] = {{S(LBL "/k1")}, {s->t1, 32}};
    expand(k1, 32, s->es, info, 2);
    memcpy(pt, d->id, 16);
    be(pt + 16, ctr, 8);
    gcm_seal(k1, s->t1, 32, pt, 24, ct + KEM_CT);
    wipe(rnd, 64); wipe(ss, 32); wipe(cl, 32); wipe(k1, 32);
    return r;
}

int drone_finish(const drone_identity *d, drone_session *s, const uint8_t *mc_pq,
                 const uint8_t *mc_cl, const uint8_t msg2[MSG2],
                 uint8_t msg3[MSG3], drone_keys *k) {
    static uint8_t ct3[KEM_CT];
    const uint8_t *ct2 = msg2, *ecl = msg2 + KEM_CT, *w3 = ecl + 32, *p2 = w3 + KEM_CT + TAG;
    uint8_t ss2[32], cl2[32], ss3[32], cl3[32], t[32], t2[32], ms[32], hs[32], kc[32], id_m[16];
    uint8_t pt[160], conf[32];
    hmac_ctx h;
    int r = kem_dec(ss2, ct2, s->ekem_sk);
    r |= shared(cl2, s->ex_sk, ecl);
    extract(t, S(LBL "/wrap"), ss2);
    extract(t, t, 32, cl2);
    const part w = {S("w")};
    expand(t, 32, t, &w, 1);
    if (gcm_open(t, S(LBL "/w3"), w3, KEM_CT, ct3)) return -1;
    r |= kem_dec(ss3, ct3, d->kem_sk);
    r |= shared(cl3, d->x_sk, ecl);
    if (r) return -1;

    const uint8_t *p[] = {s->t1, ct2, ecl, w3};
    const size_t z[] = {32, KEM_CT, 32, KEM_CT + TAG};
    sha3_parts(t2, p, z, 4);
    extract(ms, s->es, 32, ss2);
    extract(ms, ms, 32, cl2);
    extract(ms, ms, 32, ss3);
    extract(ms, ms, 32, cl3);
    label(id_m, LBL "/mlabel", sizeof(LBL "/mlabel") - 1, mc_pq, mc_cl);

    part info[] = {{S(LBL "/sk_m2d")}, {t2, 32}, {d->id, 16}, {d->pk_pq, KEM_PK},
                   {d->pk_cl, 32}, {id_m, 16}, {mc_pq, KEM_PK}, {mc_cl, 32}};
#define DERIVE(out, l) do { info[0] = (part){S(LBL l)}; expand(out, 32, ms, info, 8); } while (0)
    DERIVE(hs, "/hs_m2d");
    DERIVE(kc, "/conf");
    if (gcm_open(hs, t2, 32, p2, 160, pt)) return -1;
    hmac_init(&h, kc, 32); hmac_add(&h, S("M")); hmac_add(&h, t2, 32); hmac_end(&h, conf);
    if (differ(conf, pt, 32)) return -1;
    DERIVE(k->m2d, "/sk_m2d");
    DERIVE(k->d2m, "/sk_d2m");
    DERIVE(hs, "/hs_d2m");
    hmac_init(&h, kc, 32); hmac_add(&h, S("D")); hmac_add(&h, t2, 32); hmac_end(&h, conf);
    gcm_seal(hs, S(LBL "/fin"), conf, 32, msg3);
    info[0] = (part){S(LBL "/tkt")};
    expand(k->ticket_seed, 32, ms, info, 2);
    wipe(ss2, 32); wipe(cl2, 32); wipe(ss3, 32); wipe(cl3, 32); wipe(t, 32); wipe(ms, 32);
    wipe(hs, 32); wipe(kc, 32); wipe(pt, 160); wipe(s, sizeof *s);
    return 0;
}
