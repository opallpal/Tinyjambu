"""
attacker.py
============
Pembangkit paket termanipulasi (tampered) untuk menguji verifikasi tag AEAD.
Algoritma-agnostik: bekerja lewat antarmuka cipher.encrypt()/decrypt().

Empat varian (sama dengan kedua repo asal):
  bit_flip_ciphertext : membalik 1 bit pada ciphertext (atau pada tag bila ciphertext kosong)
  random_tag          : mengganti tag dengan byte acak
  wrong_nonce         : membalik 1 bit pada nonce
  wrong_key           : paket dienkripsi dengan kunci lain

Catatan: tingkat deteksi 100% pada uji ini adalah PERILAKU YANG DIHARAPKAN dari AEAD yang
benar; uji ini memvalidasi pipeline verifikasi, BUKAN keamanan kriptografis algoritma.
Peluang tag acak lolos: 2^-64 (TinyJAMBU, tag 64 bit) dan 2^-128 (ASCON, tag 128 bit).
"""

import random
from dataclasses import dataclass

ATTACK_VARIANTS = ["bit_flip_ciphertext", "random_tag", "wrong_nonce", "wrong_key"]


@dataclass
class TamperedPacket:
    variant: str
    nonce: bytes
    ciphertext_and_tag: bytes


def generate_tampered_packet(cipher, key: bytes, nonce: bytes, ciphertext_and_tag: bytes,
                             variant: str, plaintext: bytes, associated_data: bytes,
                             rng: random.Random) -> TamperedPacket:
    tag_len = cipher.tag_len
    if variant == "bit_flip_ciphertext":
        data = bytearray(ciphertext_and_tag)
        idx = 0 if len(data) > tag_len else len(data) - 1   # ciphertext kosong -> balik bit di tag
        data[idx] ^= 0x01
        return TamperedPacket(variant, nonce, bytes(data))

    if variant == "random_tag":
        ct = ciphertext_and_tag[:-tag_len]
        return TamperedPacket(variant, nonce, ct + rng.randbytes(tag_len))

    if variant == "wrong_nonce":
        bad = bytearray(nonce)
        bad[0] ^= 0x01
        return TamperedPacket(variant, bytes(bad), ciphertext_and_tag)

    if variant == "wrong_key":
        other_key = bytearray(key)
        other_key[0] ^= 0x01
        forged = cipher.encrypt(bytes(other_key), nonce, plaintext, associated_data)
        return TamperedPacket(variant, nonce, forged)

    raise ValueError(f"variant tidak dikenal: {variant}")
