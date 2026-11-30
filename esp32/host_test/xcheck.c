/*
 * xcheck.c - alat uji silang di PC (BUKAN bagian firmware).
 * Membaca baris dari stdin:   <ALG> <key_hex> <nonce_hex> <ad_hex|-> <pt_hex|->
 * Mencetak:                   <ct||tag hex> <OK|FAIL>
 * OK  = dekripsi menghasilkan plaintext asli, dan tag yang dirusak 1 bit ditolak.
 * Dipakai oleh crossmatch.py untuk membandingkan keluaran C dengan crypto_utils.py.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "aead.h"

static int unhex(const char *s, uint8_t *out, size_t max) {
    if (s[0] == '-' && s[1] == 0) return 0;
    size_t n = strlen(s);
    if (n % 2 || n / 2 > max) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return (int)(n / 2);
}

int main(void) {
    static char line[1 << 16];
    static uint8_t key[64], nonce[64], ad[4096], pt[4096], ct[4096 + 64], back[4096 + 64];
    static char f[5][1 << 14];
    while (fgets(line, sizeof line, stdin)) {
        if (sscanf(line, "%63s %16383s %16383s %16383s %16383s", f[0], f[1], f[2], f[3], f[4]) != 5) continue;
        const aead_algo_t *a = NULL;
#ifdef USE_ASCON
        if (!strcmp(f[0], "ASCON-AEAD128")) a = &ASCON_AEAD128;
#endif
#ifdef USE_TINYJAMBU
        if (!strcmp(f[0], "TinyJAMBU-128")) a = &TINYJAMBU128;
#endif
        int kl = unhex(f[1], key, 64), nl = unhex(f[2], nonce, 64);
        int al = unhex(f[3], ad, sizeof ad), pl = unhex(f[4], pt, sizeof pt);
        if (!a || kl != a->key_len || nl != a->nonce_len || al < 0 || pl < 0) { puts("ERR ERR"); continue; }
        a->encrypt(key, nonce, ad, (size_t)al, pt, (size_t)pl, ct);
        size_t n = (size_t)pl + a->tag_len;
        int ok = a->decrypt(key, nonce, ad, (size_t)al, ct, n, back) == 0 && memcmp(back, pt, (size_t)pl) == 0;
        uint8_t save = ct[n - 1];
        ct[n - 1] ^= 1;                                  /* rusak 1 bit tag -> harus ditolak */
        if (a->decrypt(key, nonce, ad, (size_t)al, ct, n, back) == 0) ok = 0;
        ct[n - 1] = save;
        for (size_t i = 0; i < n; i++) printf("%02X", ct[i]);
        printf(" %s\n", ok ? "OK" : "FAIL");
    }
    return 0;
}
