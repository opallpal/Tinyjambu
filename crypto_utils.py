"""
crypto_utils.py
================
Dua cipher AEAD lightweight dengan ANTARMUKA YANG SAMA, sehingga seluruh
harness benchmark (device, receiver, attacker, metrics) tidak perlu tahu
algoritma mana yang sedang diuji:

    cipher.encrypt(key, nonce, plaintext, associated_data) -> ciphertext || tag
    cipher.decrypt(key, nonce, ciphertext_and_tag, associated_data) -> plaintext | None

Algoritma
---------
1. ASCON-128   : Ascon-128 v1.2 (finalis/pemenang NIST LWC).
                 key 128 bit, nonce 128 bit, tag 128 bit, rate 64 bit, a=12, b=6.
                 Kode inti diambil dari repo `ascon-tinyjambu_` milik pengguna
                 (sudah lolos test vector NIST count=1), dibungkus ke kelas.
                 CATATAN: ini BUKAN Ascon-AEAD128 dari NIST SP 800-232.

2. TinyJAMBU-128: TinyJAMBU v2 (finalis NIST LWC).
                 key 128 bit, nonce 96 bit, tag 64 bit.
                 Ditulis ulang mengikuti spesifikasi v2 (bukan versi lama di repo
                 `Tinyjambu`): P1024 untuk key setup, plaintext, dan tag tahap 1;
                 P640 untuk nonce, associated data, dan tag tahap 2; blok parsial
                 tanpa padding, panjang byte di-XOR ke s1 setelah data diserap.

STATUS VALIDASI (penting untuk skripsi)
---------------------------------------
- ASCON-128   : lolos test vector NIST count=1 (built-in). Validasi penuh
                memakai berkas KAT resmi (lihat kat_check.py).
- TinyJAMBU-128: TIDAK ADA test vector resmi di dalam kode ini. Kesesuaian
                bit-exact BELUM terbukti sampai `python kat_check.py` dijalankan
                dengan berkas KAT resmi dari paket submisi NIST LWC.

Implementasi ini murni Python untuk keperluan benchmarking/simulasi. Bukan untuk
produksi (tidak constant-time pada level operasi, kecuali pembandingan tag).
"""

import hmac
import os
import struct
from typing import Optional

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF


# ---------------------------------------------------------------------------
# Antarmuka umum
# ---------------------------------------------------------------------------

class AEADCipher:
    """Kelas dasar: semua cipher menyediakan atribut & method yang sama."""

    name = ""
    variant = ""
    key_len = 16
    nonce_len = 0
    tag_len = 0

    def generate_key(self) -> bytes:
        return os.urandom(self.key_len)

    def generate_nonce(self) -> bytes:
        """Nonce acak baru untuk tiap paket (harus unik per kunci)."""
        return os.urandom(self.nonce_len)

    def encrypt(self, key: bytes, nonce: bytes, plaintext: bytes,
                associated_data: bytes = b"") -> bytes:
        raise NotImplementedError

    def decrypt(self, key: bytes, nonce: bytes, ciphertext_and_tag: bytes,
                associated_data: bytes = b"") -> Optional[bytes]:
        raise NotImplementedError

    def _check(self, key: bytes, nonce: bytes):
        if len(key) != self.key_len:
            raise ValueError(f"{self.name}: kunci harus {self.key_len} byte")
        if len(nonce) != self.nonce_len:
            raise ValueError(f"{self.name}: nonce harus {self.nonce_len} byte")

    def describe(self) -> dict:
        return {"name": self.name, "variant": self.variant,
                "key_bits": self.key_len * 8, "nonce_bits": self.nonce_len * 8,
                "tag_bits": self.tag_len * 8}


# ---------------------------------------------------------------------------
# ASCON-128 (v1.2)
# ---------------------------------------------------------------------------

_A_RATE = 8      # byte (64 bit)
_A_ROUNDS_A = 12
_A_ROUNDS_B = 6


def _rotr64(x: int, n: int) -> int:
    return ((x >> n) | (x << (64 - n))) & MASK64


def _ascon_permutation(S, rounds: int):
    for r in range(12 - rounds, 12):
        S[2] ^= (0xF0 - r * 0x10 + r * 0x01)             # konstanta ronde
        S[0] ^= S[4]; S[4] ^= S[3]; S[2] ^= S[1]          # lapisan substitusi
        T = [((S[i] ^ MASK64) & S[(i + 1) % 5]) for i in range(5)]
        for i in range(5):
            S[i] ^= T[(i + 1) % 5]
        S[1] ^= S[0]; S[0] ^= S[4]; S[3] ^= S[2]; S[2] ^= MASK64
        S[0] ^= _rotr64(S[0], 19) ^ _rotr64(S[0], 28)     # lapisan linear
        S[1] ^= _rotr64(S[1], 61) ^ _rotr64(S[1], 39)
        S[2] ^= _rotr64(S[2], 1) ^ _rotr64(S[2], 6)
        S[3] ^= _rotr64(S[3], 10) ^ _rotr64(S[3], 17)
        S[4] ^= _rotr64(S[4], 7) ^ _rotr64(S[4], 41)


class Ascon128(AEADCipher):
    name = "ASCON-128"
    variant = "Ascon-128 v1.2 (rate 64 bit, a=12, b=6) - bukan SP 800-232 Ascon-AEAD128"
    key_len = 16
    nonce_len = 16
    tag_len = 16

    @staticmethod
    def _init(key: bytes, nonce: bytes):
        iv = bytes([len(key) * 8, _A_RATE * 8, _ASCON_A, _ASCON_B]) + bytes(4)
        S = [int.from_bytes(iv, "big"),
             int.from_bytes(key[0:8], "big"), int.from_bytes(key[8:16], "big"),
             int.from_bytes(nonce[0:8], "big"), int.from_bytes(nonce[8:16], "big")]
        _ascon_permutation(S, _ASCON_A)
        S[3] ^= int.from_bytes(key[0:8], "big")
        S[4] ^= int.from_bytes(key[8:16], "big")
        return S

    @staticmethod
    def _absorb_ad(S, ad: bytes):
        if ad:
            padded = ad + b"\x80" + bytes(_A_RATE - (len(ad) % _A_RATE) - 1)
            for i in range(0, len(padded), _A_RATE):
                S[0] ^= int.from_bytes(padded[i:i + _A_RATE], "big")
                _ascon_permutation(S, _ASCON_B)
        S[4] ^= 1

    @staticmethod
    def _finalize(S, key: bytes) -> bytes:
        S[1] ^= int.from_bytes(key[0:8], "big")
        S[2] ^= int.from_bytes(key[8:16], "big")
        _ascon_permutation(S, _ASCON_A)
        S[3] ^= int.from_bytes(key[0:8], "big")
        S[4] ^= int.from_bytes(key[8:16], "big")
        return S[3].to_bytes(8, "big") + S[4].to_bytes(8, "big")

    def encrypt(self, key, nonce, plaintext, associated_data=b""):
        self._check(key, nonce)
        S = self._init(key, nonce)
        self._absorb_ad(S, associated_data)
        n = len(plaintext)
        last_len = n % _A_RATE
        padded = plaintext + b"\x80" + bytes(_A_RATE - last_len - 1)
        n_blocks = len(padded) // _A_RATE
        ct = bytearray()
        for i in range(n_blocks - 1):
            S[0] ^= int.from_bytes(padded[i * _A_RATE:(i + 1) * _A_RATE], "big")
            ct += S[0].to_bytes(8, "big")
            _ascon_permutation(S, _ASCON_B)
        S[0] ^= int.from_bytes(padded[-_A_RATE:], "big")
        ct += S[0].to_bytes(8, "big")[:last_len]
        return bytes(ct) + self._finalize(S, key)

    def decrypt(self, key, nonce, ciphertext_and_tag, associated_data=b""):
        self._check(key, nonce)
        if len(ciphertext_and_tag) < self.tag_len:
            return None
        ct = ciphertext_and_tag[:-self.tag_len]
        tag = ciphertext_and_tag[-self.tag_len:]
        S = self._init(key, nonce)
        self._absorb_ad(S, associated_data)
        pt = bytearray()
        n_full = len(ct) // _A_RATE
        for i in range(n_full):
            c = int.from_bytes(ct[i * _A_RATE:(i + 1) * _A_RATE], "big")
            pt += (S[0] ^ c).to_bytes(8, "big")
            S[0] = c
            _ascon_permutation(S, _ASCON_B)
        rem = ct[n_full * _A_RATE:]
        r = len(rem)
        ks = S[0].to_bytes(8, "big")[:r]
        p_part = bytes(a ^ b for a, b in zip(rem, ks))
        S[0] ^= int.from_bytes(p_part + b"\x80" + bytes(_A_RATE - r - 1), "big")
        pt += p_part
        if hmac.compare_digest(self._finalize(S, key), tag):
            return bytes(pt)
        return None


_ASCON_A = _A_ROUNDS_A
_ASCON_B = _A_ROUNDS_B


# ---------------------------------------------------------------------------
# TinyJAMBU-128 (v2)
# ---------------------------------------------------------------------------

class TinyJambu128(AEADCipher):
    name = "TinyJAMBU-128"
    variant = "TinyJAMBU v2 (P640/P1024; key 128, nonce 96, tag 64 bit)"
    key_len = 16
    nonce_len = 12
    tag_len = 8

    P_SHORT = 640     # nonce, associated data, tag tahap 2
    P_LONG = 1024     # key setup, plaintext/ciphertext, tag tahap 1

    FRAME_NONCE = 0x10   # frame bits 1 pada s36..s38
    FRAME_AD = 0x30      # 3
    FRAME_PC = 0x50      # 5
    FRAME_FINAL = 0x70   # 7

    @staticmethod
    def _update(s0, s1, s2, s3, k, steps):
        """Update NLFSR 128-bit sebanyak `steps` langkah (32 langkah per iterasi).
        feedback = s0 ^ s47 ^ ~(s70 & s85) ^ s91 ^ k[i mod 4]."""
        for i in range(steps >> 5):
            t1 = ((s1 >> 15) | (s2 << 17)) & MASK32     # s47
            t2 = ((s2 >> 6) | (s3 << 26)) & MASK32      # s70
            t3 = ((s2 >> 21) | (s3 << 11)) & MASK32     # s85
            t4 = ((s2 >> 27) | (s3 << 5)) & MASK32      # s91
            fb = s0 ^ t1 ^ (~(t2 & t3) & MASK32) ^ t4 ^ k[i & 3]
            s0, s1, s2, s3 = s1, s2, s3, fb
        return s0, s1, s2, s3

    def _run(self, key: bytes, nonce: bytes, ad: bytes, data: bytes, decrypting: bool):
        """Inti bersama enkripsi & dekripsi. Mengembalikan (output, tag)."""
        upd = self._update
        P_S, P_L = self.P_SHORT, self.P_LONG
        k = struct.unpack("<4I", key)

        # key setup
        s0, s1, s2, s3 = upd(0, 0, 0, 0, k, P_L)

        # nonce setup (3 word x P640)
        for nw in struct.unpack("<3I", nonce):
            s1 ^= self.FRAME_NONCE
            s0, s1, s2, s3 = upd(s0, s1, s2, s3, k, P_S)
            s3 ^= nw

        # associated data
        n_full = len(ad) >> 2
        for w in struct.unpack_from("<%dI" % n_full, ad):
            s1 ^= self.FRAME_AD
            s0, s1, s2, s3 = upd(s0, s1, s2, s3, k, P_S)
            s3 ^= w
        r = len(ad) & 3
        if r:
            s1 ^= self.FRAME_AD
            s0, s1, s2, s3 = upd(s0, s1, s2, s3, k, P_S)
            s3 ^= int.from_bytes(ad[-r:], "little")
            s1 ^= r

        # plaintext <-> ciphertext
        out = bytearray()
        n_full = len(data) >> 2
        for w in struct.unpack_from("<%dI" % n_full, data):
            s1 ^= self.FRAME_PC
            s0, s1, s2, s3 = upd(s0, s1, s2, s3, k, P_L)
            o = w ^ s2
            s3 ^= o if decrypting else w        # yang diserap selalu PLAINTEXT
            out += struct.pack("<I", o)
        r = len(data) & 3
        if r:
            s1 ^= self.FRAME_PC
            s0, s1, s2, s3 = upd(s0, s1, s2, s3, k, P_L)
            part = data[-r:]
            o = bytes(a ^ b for a, b in zip(part, struct.pack("<I", s2)[:r]))
            s3 ^= int.from_bytes(o if decrypting else part, "little")
            s1 ^= r
            out += o

        # finalisasi -> tag 64 bit
        s1 ^= self.FRAME_FINAL
        s0, s1, s2, s3 = upd(s0, s1, s2, s3, k, P_L)
        t0 = s2
        s1 ^= self.FRAME_FINAL
        s0, s1, s2, s3 = upd(s0, s1, s2, s3, k, P_S)
        t1 = s2
        return bytes(out), struct.pack("<II", t0, t1)

    def encrypt(self, key, nonce, plaintext, associated_data=b""):
        self._check(key, nonce)
        ct, tag = self._run(key, nonce, associated_data, plaintext, False)
        return ct + tag

    def decrypt(self, key, nonce, ciphertext_and_tag, associated_data=b""):
        self._check(key, nonce)
        if len(ciphertext_and_tag) < self.tag_len:
            return None
        ct = ciphertext_and_tag[:-self.tag_len]
        tag = ciphertext_and_tag[-self.tag_len:]
        pt, expected = self._run(key, nonce, associated_data, ct, True)
        if hmac.compare_digest(expected, tag):
            return pt
        return None


# ---------------------------------------------------------------------------
# Registry & self-test
# ---------------------------------------------------------------------------

CIPHERS = {c.name: c for c in (Ascon128(), TinyJambu128())}
ALGORITHMS = list(CIPHERS)


def get_cipher(name: str) -> AEADCipher:
    try:
        return CIPHERS[name]
    except KeyError:
        raise ValueError(f"Algoritma tidak dikenal: {name}. Pilihan: {ALGORITHMS}")


# Test vector yang SUDAH DIVERIFIKASI (NIST LWC, Ascon-128 v1.2, Count = 1).
BUILTIN_KAT = {
    "ASCON-128": [{
        "key": "000102030405060708090A0B0C0D0E0F",
        "nonce": "000102030405060708090A0B0C0D0E0F",
        "pt": "", "ad": "",
        "ct": "E355159F292911F794CB1432A0103A8A",
    }],
    # TinyJAMBU-128: sengaja KOSONG. Tidak ada vektor yang boleh ditulis dari ingatan;
    # gunakan berkas KAT resmi lewat kat_check.py.
    "TinyJAMBU-128": [],
}


def self_test(verbose: bool = True) -> dict:
    """Uji internal tiap cipher. Hasil per algoritma:
       kat_builtin : True/False, atau None bila tidak ada vektor built-in
       roundtrip   : round-trip untuk panjang PT 0..70 x panjang AD 0..9
       tamper      : 1 bit diubah di ciphertext/tag/nonce/AD harus ditolak
    Round-trip dan tamper BUKAN bukti kesesuaian dengan spesifikasi."""
    result = {}
    for name, cipher in CIPHERS.items():
        res = {"kat_builtin": None, "roundtrip": True, "tamper": True}
        key = bytes(range(cipher.key_len))
        for vec in BUILTIN_KAT.get(name, []):
            out = cipher.encrypt(bytes.fromhex(vec["key"]), bytes.fromhex(vec["nonce"]),
                                 bytes.fromhex(vec["pt"]), bytes.fromhex(vec["ad"]))
            ok = out.hex().upper() == vec["ct"].upper()
            res["kat_builtin"] = ok if res["kat_builtin"] is None else (res["kat_builtin"] and ok)
        for pt_len in range(0, 71):
            for ad_len in range(0, 10):
                nonce = os.urandom(cipher.nonce_len)
                pt, ad = os.urandom(pt_len), os.urandom(ad_len)
                ct = cipher.encrypt(key, nonce, pt, ad)
                if len(ct) != pt_len + cipher.tag_len or cipher.decrypt(key, nonce, ct, ad) != pt:
                    res["roundtrip"] = False
                bad = bytearray(ct); bad[-1] ^= 1
                bad_n = bytearray(nonce); bad_n[0] ^= 1
                if (cipher.decrypt(key, nonce, bytes(bad), ad) is not None
                        or cipher.decrypt(key, bytes(bad_n), ct, ad) is not None
                        or (ad_len and cipher.decrypt(key, nonce, ct, ad[:-1] + bytes([ad[-1] ^ 1])) is not None)):
                    res["tamper"] = False
        result[name] = res
        if verbose:
            kat = {True: "LOLOS", False: "GAGAL", None: "tidak ada vektor built-in"}[res["kat_builtin"]]
            print(f"  [{name}] KAT built-in: {kat} | round-trip: {'OK' if res['roundtrip'] else 'GAGAL'}"
                  f" | tamper: {'OK' if res['tamper'] else 'GAGAL'}")
    return result


if __name__ == "__main__":
    print("Self-test cipher:")
    r = self_test()
    print("\nCatatan: TinyJAMBU-128 belum tervalidasi terhadap KAT resmi. "
          "Jalankan: python kat_check.py")
    raise SystemExit(0 if all(v["roundtrip"] and v["tamper"] and v["kat_builtin"] is not False
                              for v in r.values()) else 1)
