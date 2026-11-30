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
1. ASCON-AEAD128: NIST SP 800-232 (key 128, nonce 128, tag 128 bit, rate 128 bit, a=12, b=8).
2. TinyJAMBU-128: TinyJAMBU v2 (key 128, nonce 96, tag 64 bit; P1024/P640).

Status validasi: keduanya lolos 1089/1089 vektor KAT (python kat_check.py).
Firmware ESP32 memakai kode C (ascon-c ref dan tinyjambu128.c), bukan kode Python ini;
kode Python dipakai di PC untuk mendekripsi ulang paket dan sebagai pembanding.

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
# ASCON-AEAD128 (NIST SP 800-232)
# ---------------------------------------------------------------------------
# Ditulis mengikuti kode referensi ascon-c (crypto_aead/asconaead128/ref):
# kata 64-bit little-endian, rate 128 bit, pa=12, pb=8, padding 0x01, pemisah domain
# pada bit tertinggi x4. Dipakai di PC untuk mendekripsi ulang paket dari ESP32.

_A_RATE = 16
_A_PA, _A_PB = 12, 8
_A_IV = 0x00001000808C0001


def _rotr64(x: int, n: int) -> int:
    return ((x >> n) | (x << (64 - n))) & MASK64


def _ascon_permutation(S, rounds: int):
    for r in range(12 - rounds, 12):
        S[2] ^= ((0xF - r) << 4) | r                      # konstanta ronde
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


def _le(b: bytes) -> int:
    return int.from_bytes(b, "little")


def _pad_block(b: bytes) -> bytes:
    """Blok terakhir (0..15 byte) + byte padding 0x01, diisi nol sampai 16 byte."""
    return b + b"\x01" + bytes(_A_RATE - len(b) - 1)


class AsconAEAD128(AEADCipher):
    name = "ASCON-AEAD128"
    variant = "Ascon-AEAD128 (NIST SP 800-232; rate 128 bit, a=12, b=8)"
    key_len = 16
    nonce_len = 16
    tag_len = 16

    @staticmethod
    def _init(key: bytes, nonce: bytes):
        K0, K1 = _le(key[:8]), _le(key[8:])
        S = [_A_IV, K0, K1, _le(nonce[:8]), _le(nonce[8:])]
        _ascon_permutation(S, _A_PA)
        S[3] ^= K0; S[4] ^= K1
        return S

    @staticmethod
    def _absorb(S, data: bytes):
        for i in range(0, len(data), _A_RATE):
            S[0] ^= _le(data[i:i + 8]); S[1] ^= _le(data[i + 8:i + 16])
            _ascon_permutation(S, _A_PB)

    def _start(self, key, nonce, ad):
        S = self._init(key, nonce)
        if ad:
            full = len(ad) - len(ad) % _A_RATE
            self._absorb(S, ad[:full] + _pad_block(ad[full:]))
        S[4] ^= 1 << 63
        return S

    @staticmethod
    def _finalize(S, key: bytes) -> bytes:
        K0, K1 = _le(key[:8]), _le(key[8:])
        S[2] ^= K0; S[3] ^= K1
        _ascon_permutation(S, _A_PA)
        S[3] ^= K0; S[4] ^= K1
        return S[3].to_bytes(8, "little") + S[4].to_bytes(8, "little")

    def encrypt(self, key, nonce, plaintext, associated_data=b""):
        self._check(key, nonce)
        S = self._start(key, nonce, associated_data)
        ct = bytearray()
        full = len(plaintext) - len(plaintext) % _A_RATE
        for i in range(0, full, _A_RATE):
            S[0] ^= _le(plaintext[i:i + 8]); S[1] ^= _le(plaintext[i + 8:i + 16])
            ct += S[0].to_bytes(8, "little") + S[1].to_bytes(8, "little")
            _ascon_permutation(S, _A_PB)
        blk = _pad_block(plaintext[full:])
        S[0] ^= _le(blk[:8]); S[1] ^= _le(blk[8:])
        ct += (S[0].to_bytes(8, "little") + S[1].to_bytes(8, "little"))[:len(plaintext) - full]
        return bytes(ct) + self._finalize(S, key)

    def decrypt(self, key, nonce, ciphertext_and_tag, associated_data=b""):
        self._check(key, nonce)
        if len(ciphertext_and_tag) < self.tag_len:
            return None
        ct, tag = ciphertext_and_tag[:-self.tag_len], ciphertext_and_tag[-self.tag_len:]
        S = self._start(key, nonce, associated_data)
        pt = bytearray()
        full = len(ct) - len(ct) % _A_RATE
        for i in range(0, full, _A_RATE):
            c0, c1 = _le(ct[i:i + 8]), _le(ct[i + 8:i + 16])
            pt += (S[0] ^ c0).to_bytes(8, "little") + (S[1] ^ c1).to_bytes(8, "little")
            S[0], S[1] = c0, c1
            _ascon_permutation(S, _A_PB)
        r = len(ct) - full
        ks = S[0].to_bytes(8, "little") + S[1].to_bytes(8, "little")
        last = bytes(a ^ b for a, b in zip(ct[full:], ks[:r]))
        blk = _pad_block(last)
        S[0] ^= _le(blk[:8]); S[1] ^= _le(blk[8:])
        pt += last
        if hmac.compare_digest(self._finalize(S, key), tag):
            return bytes(pt)
        return None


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

CIPHERS = {c.name: c for c in (AsconAEAD128(), TinyJambu128())}
ALGORITHMS = list(CIPHERS)


def get_cipher(name: str) -> AEADCipher:
    try:
        return CIPHERS[name]
    except KeyError:
        raise ValueError(f"Algoritma tidak dikenal: {name}. Pilihan: {ALGORITHMS}")


# Vektor count=1 dari berkas KAT resmi ascon-c (crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt).
# Validasi penuh (1089 vektor) memakai kat_check.py.
BUILTIN_KAT = {
    "ASCON-AEAD128": [{
        "key": "000102030405060708090A0B0C0D0E0F",
        "nonce": "101112131415161718191A1B1C1D1E1F",
        "pt": "", "ad": "",
        "ct": "4F9C278211BEC9316BF68F46EE8B2EC6",
    }],
    "TinyJAMBU-128": [],   # validasi lewat kat_check.py (berkas di folder kat/)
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
    print("\nValidasi penuh (1089 vektor per algoritma): python kat_check.py")
    raise SystemExit(0 if all(v["roundtrip"] and v["tamper"] and v["kat_builtin"] is not False
                              for v in r.values()) else 1)
