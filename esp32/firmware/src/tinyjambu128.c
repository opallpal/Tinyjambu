/*
 * tinyjambu128.c - TinyJAMBU v2, varian 128-bit key, C portabel gaya referensi.
 * Parameter: key 128 bit, nonce 96 bit, tag 64 bit.
 *
 *   P_LONG  = 1024 langkah : key setup, plaintext/ciphertext, tag tahap 1
 *   P_SHORT =  640 langkah : nonce, associated data, tag tahap 2
 *   frame bits (s36..s38)  : nonce=1, AD=3, plaintext=5, finalisasi=7  -> 0x10/0x30/0x50/0x70 pada s1
 *   blok parsial (1..3 B)  : TANPA padding; byte diserap ke s3, lalu panjang byte di-XOR ke s1
 *
 * Ditulis dari spesifikasi dan DIUJI SILANG terhadap crypto_utils.py. Kesesuaian dengan
 * standar baru terbukti setelah berkas KAT resmi NIST lolos (pc_tools/kat_serial.py).
 */
#include "aead.h"

#ifdef USE_TINYJAMBU

#include <string.h>

#define TJ_KEY_LEN 16
#define TJ_NONCE_LEN 12
#define TJ_TAG_LEN 8
#define TJ_P_LONG 1024
#define TJ_P_SHORT 640
#define TJ_FRAME_NONCE 0x10u
#define TJ_FRAME_AD 0x30u
#define TJ_FRAME_PC 0x50u
#define TJ_FRAME_FINAL 0x70u

static inline uint32_t ld32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void st32(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t)x; p[1] = (uint8_t)(x >> 8); p[2] = (uint8_t)(x >> 16); p[3] = (uint8_t)(x >> 24);
}

/* n (0..3) byte little-endian ke word, byte tinggi = 0 */
static uint32_t ld32_partial(const uint8_t *p, size_t n) {
    uint32_t x = 0;
    for (size_t i = 0; i < n; i++) x |= (uint32_t)p[i] << (8 * i);
    return x;
}

/* feedback = s0 ^ s47 ^ ~(s70 & s85) ^ s91 ^ k[i mod 4]; 32 langkah per iterasi */
static void tj_update(uint32_t s[4], const uint32_t k[4], unsigned steps) {
    uint32_t s0 = s[0], s1 = s[1], s2 = s[2], s3 = s[3];
    for (unsigned i = 0; i < (steps >> 5); i++) {
        uint32_t t1 = (s1 >> 15) | (s2 << 17);   /* s47 */
        uint32_t t2 = (s2 >> 6) | (s3 << 26);    /* s70 */
        uint32_t t3 = (s2 >> 21) | (s3 << 11);   /* s85 */
        uint32_t t4 = (s2 >> 27) | (s3 << 5);    /* s91 */
        uint32_t fb = s0 ^ t1 ^ ~(t2 & t3) ^ t4 ^ k[i & 3];
        s0 = s1; s1 = s2; s2 = s3; s3 = fb;
    }
    s[0] = s0; s[1] = s1; s[2] = s2; s[3] = s3;
}

/* Inti bersama enkripsi/dekripsi. Mengisi out (panjang inlen) dan tag[8]. */
static void tj_run(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                   const uint8_t *in, size_t inlen, uint8_t *out, uint8_t tag[8], int decrypting) {
    uint32_t k[4], s[4] = {0, 0, 0, 0};
    for (int i = 0; i < 4; i++) k[i] = ld32(key + 4 * i);

    tj_update(s, k, TJ_P_LONG);                                /* key setup */

    for (int i = 0; i < 3; i++) {                              /* nonce setup */
        s[1] ^= TJ_FRAME_NONCE;
        tj_update(s, k, TJ_P_SHORT);
        s[3] ^= ld32(nonce + 4 * i);
    }

    size_t full = adlen >> 2;                                  /* associated data */
    for (size_t i = 0; i < full; i++) {
        s[1] ^= TJ_FRAME_AD;
        tj_update(s, k, TJ_P_SHORT);
        s[3] ^= ld32(ad + 4 * i);
    }
    size_t r = adlen & 3;
    if (r) {
        s[1] ^= TJ_FRAME_AD;
        tj_update(s, k, TJ_P_SHORT);
        s[3] ^= ld32_partial(ad + 4 * full, r);
        s[1] ^= (uint32_t)r;
    }

    full = inlen >> 2;                                         /* plaintext <-> ciphertext */
    for (size_t i = 0; i < full; i++) {
        s[1] ^= TJ_FRAME_PC;
        tj_update(s, k, TJ_P_LONG);
        uint32_t w = ld32(in + 4 * i);
        uint32_t o = w ^ s[2];
        s[3] ^= decrypting ? o : w;                            /* yang diserap selalu PLAINTEXT */
        st32(out + 4 * i, o);
    }
    r = inlen & 3;
    if (r) {
        s[1] ^= TJ_FRAME_PC;
        tj_update(s, k, TJ_P_LONG);
        uint8_t ksb[4], ob[4];
        st32(ksb, s[2]);
        for (size_t i = 0; i < r; i++) ob[i] = (uint8_t)(in[4 * full + i] ^ ksb[i]);
        for (size_t i = r; i < 4; i++) ob[i] = 0;
        s[3] ^= decrypting ? ld32_partial(ob, r) : ld32_partial(in + 4 * full, r);
        s[1] ^= (uint32_t)r;
        memcpy(out + 4 * full, ob, r);
    }

    s[1] ^= TJ_FRAME_FINAL;                                    /* finalisasi -> tag 64 bit */
    tj_update(s, k, TJ_P_LONG);
    st32(tag, s[2]);
    s[1] ^= TJ_FRAME_FINAL;
    tj_update(s, k, TJ_P_SHORT);
    st32(tag + 4, s[2]);
}

static void tj_encrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                       const uint8_t *pt, size_t ptlen, uint8_t *out) {
    tj_run(key, nonce, ad, adlen, pt, ptlen, out, out + ptlen, 0);
}

static int tj_decrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                      const uint8_t *in, size_t inlen, uint8_t *pt) {
    if (inlen < TJ_TAG_LEN) return -1;
    size_t ctlen = inlen - TJ_TAG_LEN;
    uint8_t tag[8];
    tj_run(key, nonce, ad, adlen, in, ctlen, pt, tag, 1);
    uint8_t diff = 0;                                          /* pembandingan tag waktu-konstan */
    for (int i = 0; i < TJ_TAG_LEN; i++) diff |= (uint8_t)(tag[i] ^ in[ctlen + i]);
    return diff == 0 ? 0 : -1;
}

const aead_algo_t TINYJAMBU128 = {
    "TinyJAMBU-128", TJ_KEY_LEN, TJ_NONCE_LEN, TJ_TAG_LEN, tj_encrypt, tj_decrypt
};

#endif /* USE_TINYJAMBU */
