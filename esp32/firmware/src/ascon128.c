/*
 * ascon128.c - Ascon-128 v1.2 (rate 64 bit, a=12, b=6), C portabel gaya referensi.
 * Parameter: key 128 bit, nonce 128 bit, tag 128 bit.
 * BUKAN Ascon-AEAD128 dari NIST SP 800-232 (rate dan IV berbeda).
 *
 * Ditulis independen dari spesifikasi dan DIUJI SILANG terhadap crypto_utils.py
 * (yang lolos vektor NIST count=1). Validasi resmi: kirim berkas KAT NIST ke
 * perangkat dengan pc_tools/kat_serial.py.
 */
#include "aead.h"

#ifdef USE_ASCON

#include <string.h>

#define ASCON_RATE 8
#define ASCON_KEY_LEN 16
#define ASCON_NONCE_LEN 16
#define ASCON_TAG_LEN 16
#define ASCON_IV 0x80400c0600000000ULL /* k=128, rate=64, a=12, b=6 */

static inline uint64_t ror64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

static uint64_t load64(const uint8_t *p) {
    uint64_t x = 0;
    for (int i = 0; i < 8; i++) x = (x << 8) | p[i];
    return x;
}

static void store64(uint8_t *p, uint64_t x) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)x; x >>= 8; }
}

/* n (0..7) byte terakhir + bit padding 0x80 pada posisi byte ke-n, big-endian */
static uint64_t load_padded(const uint8_t *p, size_t n) {
    uint64_t x = 0;
    for (size_t i = 0; i < n; i++) x |= (uint64_t)p[i] << (56 - 8 * i);
    x |= (uint64_t)0x80 << (56 - 8 * n);
    return x;
}

static void ascon_permutation(uint64_t s[5], int rounds) {
    for (int r = 12 - rounds; r < 12; r++) {
        s[2] ^= (uint64_t)(((0xf - r) << 4) | r);              /* konstanta ronde */
        s[0] ^= s[4]; s[4] ^= s[3]; s[2] ^= s[1];              /* substitusi */
        uint64_t t0 = ~s[0] & s[1], t1 = ~s[1] & s[2], t2 = ~s[2] & s[3],
                 t3 = ~s[3] & s[4], t4 = ~s[4] & s[0];
        s[0] ^= t1; s[1] ^= t2; s[2] ^= t3; s[3] ^= t4; s[4] ^= t0;
        s[1] ^= s[0]; s[0] ^= s[4]; s[3] ^= s[2]; s[2] = ~s[2];
        s[0] ^= ror64(s[0], 19) ^ ror64(s[0], 28);             /* linear */
        s[1] ^= ror64(s[1], 61) ^ ror64(s[1], 39);
        s[2] ^= ror64(s[2], 1) ^ ror64(s[2], 6);
        s[3] ^= ror64(s[3], 10) ^ ror64(s[3], 17);
        s[4] ^= ror64(s[4], 7) ^ ror64(s[4], 41);
    }
}

static void ascon_init(uint64_t s[5], const uint8_t *key, const uint8_t *nonce) {
    s[0] = ASCON_IV;
    s[1] = load64(key);
    s[2] = load64(key + 8);
    s[3] = load64(nonce);
    s[4] = load64(nonce + 8);
    ascon_permutation(s, 12);
    s[3] ^= load64(key);
    s[4] ^= load64(key + 8);
}

static void ascon_absorb_ad(uint64_t s[5], const uint8_t *ad, size_t adlen) {
    if (adlen) {
        while (adlen >= ASCON_RATE) {
            s[0] ^= load64(ad);
            ascon_permutation(s, 6);
            ad += ASCON_RATE;
            adlen -= ASCON_RATE;
        }
        s[0] ^= load_padded(ad, adlen);                        /* blok terakhir + padding */
        ascon_permutation(s, 6);
    }
    s[4] ^= 1;                                                 /* pemisah domain */
}

static void ascon_finalize(uint64_t s[5], const uint8_t *key, uint8_t tag[16]) {
    s[1] ^= load64(key);
    s[2] ^= load64(key + 8);
    ascon_permutation(s, 12);
    s[3] ^= load64(key);
    s[4] ^= load64(key + 8);
    store64(tag, s[3]);
    store64(tag + 8, s[4]);
}

static void ascon_encrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad,
                          size_t adlen, const uint8_t *pt, size_t ptlen, uint8_t *out) {
    uint64_t s[5];
    uint8_t tmp[8];
    ascon_init(s, key, nonce);
    ascon_absorb_ad(s, ad, adlen);
    while (ptlen >= ASCON_RATE) {
        s[0] ^= load64(pt);
        store64(out, s[0]);
        ascon_permutation(s, 6);
        pt += ASCON_RATE; out += ASCON_RATE; ptlen -= ASCON_RATE;
    }
    s[0] ^= load_padded(pt, ptlen);
    store64(tmp, s[0]);
    memcpy(out, tmp, ptlen);
    out += ptlen;
    ascon_finalize(s, key, out);
}

static int ascon_decrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad,
                         size_t adlen, const uint8_t *in, size_t inlen, uint8_t *pt) {
    if (inlen < ASCON_TAG_LEN) return -1;
    size_t ctlen = inlen - ASCON_TAG_LEN;
    const uint8_t *tag_in = in + ctlen;
    uint64_t s[5];
    uint8_t ks[8], tag[16];
    ascon_init(s, key, nonce);
    ascon_absorb_ad(s, ad, adlen);
    while (ctlen >= ASCON_RATE) {
        uint64_t c = load64(in);
        store64(pt, s[0] ^ c);
        s[0] = c;
        ascon_permutation(s, 6);
        in += ASCON_RATE; pt += ASCON_RATE; ctlen -= ASCON_RATE;
    }
    store64(ks, s[0]);
    for (size_t i = 0; i < ctlen; i++) pt[i] = in[i] ^ ks[i];
    s[0] ^= load_padded(pt, ctlen);
    ascon_finalize(s, key, tag);
    uint8_t diff = 0;                                          /* pembandingan tag waktu-konstan */
    for (int i = 0; i < ASCON_TAG_LEN; i++) diff |= (uint8_t)(tag[i] ^ tag_in[i]);
    return diff == 0 ? 0 : -1;
}

const aead_algo_t ASCON128 = {
    "ASCON-128", ASCON_KEY_LEN, ASCON_NONCE_LEN, ASCON_TAG_LEN, ascon_encrypt, ascon_decrypt
};

#endif /* USE_ASCON */
