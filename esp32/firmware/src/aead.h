/*
 * aead.h - antarmuka AEAD yang SAMA untuk ASCON-128 dan TinyJAMBU-128.
 *
 * Format buffer:
 *   encrypt : out = ciphertext || tag          (ukuran ptlen + tag_len)
 *   decrypt : in  = ciphertext || tag          (ukuran inlen >= tag_len)
 *             mengembalikan 0 bila tag valid, -1 bila gagal (plaintext tidak boleh dipakai)
 *
 * Implementasi = C portabel gaya referensi (BUKAN optimasi tangan untuk Xtensa).
 * Tanpa alokasi memori dinamis; semua buffer disediakan pemanggil.
 */
#ifndef AEAD_H
#define AEAD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *name;
    uint8_t key_len;
    uint8_t nonce_len;
    uint8_t tag_len;
    void (*encrypt)(const uint8_t *key, const uint8_t *nonce,
                    const uint8_t *ad, size_t adlen,
                    const uint8_t *pt, size_t ptlen, uint8_t *out);
    int (*decrypt)(const uint8_t *key, const uint8_t *nonce,
                   const uint8_t *ad, size_t adlen,
                   const uint8_t *in, size_t inlen, uint8_t *pt);
} aead_algo_t;

#ifdef USE_ASCON
extern const aead_algo_t ASCON_AEAD128;      /* Ascon-AEAD128 (NIST SP 800-232): key 128, nonce 128, tag 128 bit */
#endif
#ifdef USE_TINYJAMBU
extern const aead_algo_t TINYJAMBU128;      /* TinyJAMBU v2:  key 128, nonce 96,  tag 64 bit  */
#endif

#ifdef __cplusplus
}
#endif

#endif /* AEAD_H */
