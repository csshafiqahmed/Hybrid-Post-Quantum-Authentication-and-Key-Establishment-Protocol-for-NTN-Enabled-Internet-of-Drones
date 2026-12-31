#include <string.h>
#include "aes.h"
#include "api.h"
#include "drone.h"
#include "fips202.h"
#include "randombytes.h"
#include "vectors.h"

#define R(a) (*(volatile uint32_t *)(a))
#define CYCLES R(0xE0001004)
#define RUNS 100
#define PAINT 0xA5A5A5A5u

extern uint32_t _estack, _sdata, _edata, _sidata, _sbss, _ebss;
void curve25519_scalarmult(uint8_t *out, const uint8_t *scalar, const uint8_t *point);

static uint8_t tape[128];
static size_t used;
static drone_identity ident;
static drone_session sess;
static drone_keys keys;
static uint8_t msg1[MSG1], msg3[MSG3], pk[KEM_PK], sk[KEM_SK], ct[KEM_CT], ss[32], ss2[32], buf[KEM_CT + 16];
static uint32_t sample[RUNS];

void randombytes_fill(uint8_t *out, size_t n) { memcpy(out, tape + used, n); used += n; }
int randombytes(uint8_t *out, size_t n) { randombytes_fill(out, n); return 0; }
int kem_keypair(uint8_t *p, uint8_t *s, const uint8_t c[64]) {
    uint8_t keep[64];
    size_t at = used;
    memcpy(keep, tape, 64);
    memcpy(tape, c, 64);
    used = 0;
    int r = crypto_kem_keypair(p, s);
    memcpy(tape, keep, 64);
    used = at;
    return r;
}
int kem_enc(uint8_t *c, uint8_t *s, const uint8_t *p) { return crypto_kem_enc(c, s, p); }
int kem_dec(uint8_t *s, const uint8_t *c, const uint8_t *k) { return crypto_kem_dec(s, c, k); }
void x25519(uint8_t out[32], const uint8_t k[32], const uint8_t p[32]) { curve25519_scalarmult(out, k, p); }

static void put(char c) { R(0x4000211C) = 0; R(0x4000251C) = c; while (!R(0x4000211C)); }
static void text(const char *s) { while (*s) put(*s++); }
static void dec(uint32_t v) { char b[11]; int i = 10; b[10] = 0; do { b[--i] = '0' + v % 10; v /= 10; } while (v); text(b + i); }

static void report(const char *name) {
    for (int i = 1; i < RUNS; i++)
        for (int j = i; j && sample[j - 1] > sample[j]; j--) { uint32_t t = sample[j]; sample[j] = sample[j - 1]; sample[j - 1] = t; }
    text("R "); text(name);
    text(" min="); dec(sample[0]); text(" median="); dec((sample[49] + sample[50]) / 2);
    text(" p90="); dec(sample[90]); text(" max="); dec(sample[RUNS - 1]); text("\r\n");
}

static void fresh(uint32_t i) { shake256(tape, sizeof tape, (const uint8_t *)&i, 4); used = 0; }

static __attribute__((noinline)) void paint(void) {
    uint32_t *top = (uint32_t *)__builtin_frame_address(0) - 32;
    for (uint32_t *p = &_ebss; p < top; p++) *p = PAINT;
}
static uint32_t stack_used(uint32_t base) {
    uint32_t *p = &_ebss;
    while (*p == PAINT) p++;
    return base - (uint32_t)p;
}
#define STACK(name, call) do { uint32_t sp; __asm__ volatile("mov %0, sp" : "=r"(sp)); paint(); call; \
    text("S " name " bytes="); dec(stack_used(sp)); text("\r\n"); } while (0)
#define TIME(name, prep, call) do { for (uint32_t i = 0; i < RUNS; i++) { prep; uint32_t t = CYCLES; call; \
    sample[i] = CYCLES - t; } report(name); } while (0)

static void load(uint32_t i) { memcpy(tape, vec[i].tape, 128); used = 0; }

int main(void) {
    static uint32_t start[RUNS], finish[RUNS];
    for (uint32_t pass = 1;; pass++) {
        uint32_t good = 0;
        text("BEGIN "); dec(pass); text("\r\n");
        for (uint32_t i = 0; i < RUNS; i++) {
            uint32_t v = i % VECTORS, t = CYCLES;
            int r = drone_boot(&ident, vec[v].seed);
            sample[i] = CYCLES - t;
            load(v);
            t = CYCLES;
            r |= drone_start(&ident, &sess, vec[v].mc_pq, vec[v].mc_cl, VEC_CTR, msg1);
            start[i] = CYCLES - t;
            t = CYCLES;
            r |= drone_finish(&ident, &sess, vec[v].mc_pq, vec[v].mc_cl, vec[v].msg2, msg3, &keys);
            finish[i] = CYCLES - t;
            good += !r && !memcmp(msg1, vec[v].want_msg1, MSG1) && !memcmp(msg3, vec[v].want_msg3, MSG3)
                    && !memcmp(&keys, vec[v].want_keys, 96);
        }
        text("V matched="); dec(good); text(" of="); dec(RUNS); text("\r\n");
        report("boot");
        memcpy(sample, start, sizeof sample); report("start");
        memcpy(sample, finish, sizeof sample); report("finish");
        for (int i = 0; i < RUNS; i++) sample[i] = start[i] + finish[i];
        report("handshake");
        TIME("mlkem_keygen", fresh(i), crypto_kem_keypair(pk, sk));
        TIME("mlkem_encaps", fresh(i), crypto_kem_enc(ct, ss, pk));
        TIME("mlkem_decaps", (fresh(i), crypto_kem_enc(ct, ss, pk)), crypto_kem_dec(ss2, ct, sk));
        text("V decaps="); dec(!memcmp(ss, ss2, 32)); text("\r\n");
        TIME("x25519", fresh(i), x25519(ss, tape, vec[0].mc_cl));
        TIME("gcm_1088", fresh(i), gcm_seal(tape, tape, 11, ct, KEM_CT, buf));
        TIME("sha3_256_2400", fresh(i), sha3_256(ss, vec[0].msg2, 2400));
        load(0);
        STACK("boot", drone_boot(&ident, vec[0].seed));
        STACK("start", drone_start(&ident, &sess, vec[0].mc_pq, vec[0].mc_cl, VEC_CTR, msg1));
        STACK("finish", drone_finish(&ident, &sess, vec[0].mc_pq, vec[0].mc_cl, vec[0].msg2, msg3, &keys));
        uint32_t t0 = CYCLES;
        R(0x40008540) = 0; R(0x4000800C) = 1; R(0x40008000) = 1;
        do R(0x40008040) = 1; while (R(0x40008540) < 1000000);
        R(0x40008004) = 1;
        text("F cycles_per_second="); dec(CYCLES - t0); text("\r\nEND\r\n");
    }
}

void fault(void) { text("FAULT\r\n"); for (;;); }
void reset(void) {
    R(0xE000ED88) |= 0xF << 20;
    __asm__ volatile("dsb\nisb");
    for (uint32_t *s = &_sidata, *d = &_sdata; d < &_edata;) *d++ = *s++;
    for (uint32_t *d = &_sbss; d < &_ebss;) *d++ = 0;
    R(0x40000100) = 0; R(0x40000000) = 1; while (!R(0x40000100));
    R(0x4001E540) = 1;
    R(0x50000508) = 1 << 5; R(0x50000518) = 1 << 5;
    R(0x4000250C) = 5; R(0x40002524) = 0x01D7E000; R(0x40002500) = 4; R(0x40002008) = 1;
    R(0x40008504) = 0; R(0x40008508) = 3; R(0x40008510) = 4;
    R(0xE000EDFC) |= 1 << 24; CYCLES = 0; R(0xE0001000) |= 1;
    main();
}
__attribute__((section(".vec"), used)) static void *const table[16] = {&_estack, reset, fault, fault, fault, fault, fault};
