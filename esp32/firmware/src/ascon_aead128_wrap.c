/*
 * ascon_aead128_wrap.c - pembungkus tipis Ascon-AEAD128 (NIST SP 800-232) ke antarmuka aead_algo_t.
 *
 * Inti algoritma = kode referensi ascon-c, folder ascon_aead128/ (disalin TANPA perubahan;
 * sumber, commit, dan lisensi ada di ascon_aead128/SUMBER.txt). Berkas ini hanya mengubah
 * urutan argumen; tidak ada logika kriptografi di sini.
 * Parameter: key 128 bit, nonce 128 bit, tag 128 bit, rate 128 bit, a=12, b=8.
 */
#include "aead.h"

#ifdef USE_ASCON

#include "ascon_aead128/api.h"
#include "ascon_aead128/crypto_aead.h"

static void ascon_enc(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                      const uint8_t *pt, size_t ptlen, uint8_t *out) {
    unsigned long long clen;
    crypto_aead_encrypt(out, &clen, pt, ptlen, ad, adlen, NULL, nonce, key);
}

static int ascon_dec(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                     const uint8_t *in, size_t inlen, uint8_t *pt) {
    unsigned long long mlen;
    return crypto_aead_decrypt(pt, &mlen, NULL, in, inlen, ad, adlen, nonce, key) == 0 ? 0 : -1;
}

const aead_algo_t ASCON_AEAD128 = {
    "ASCON-AEAD128", CRYPTO_KEYBYTES, CRYPTO_NPUBBYTES, CRYPTO_ABYTES, ascon_enc, ascon_dec
};

#endif /* USE_ASCON */
