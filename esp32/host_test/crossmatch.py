"""Uji silang C (firmware/src) vs Python (crypto_utils.py) di PC.

Menjalankan xcheck (hasil kompilasi C) dan membandingkan ciphertext||tag untuk banyak
panjang AD/plaintext. Ini membuktikan C == Python, BUKAN bahwa keduanya == standar resmi.
Kesesuaian standar hanya dibuktikan oleh berkas KAT resmi NIST (kat_check.py / kat_serial.py).

Pemakaian:  python crossmatch.py ./xcheck
"""
import os
import random
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from crypto_utils import get_cipher  # noqa: E402

ALGS = {"ASCON-AEAD128": (16, 16), "TinyJAMBU-128": (16, 12)}


def main():
    exe = sys.argv[1] if len(sys.argv) > 1 else "./xcheck"
    rng = random.Random(12345)
    cases = []
    for alg, (kl, nl) in ALGS.items():
        for adl in list(range(0, 21)) + [31, 32, 33, 64]:
            for ptl in list(range(0, 21)) + [31, 32, 33, 64, 255, 256, 1024]:
                cases.append((alg, rng.randbytes(kl), rng.randbytes(nl),
                              rng.randbytes(adl), rng.randbytes(ptl)))
    hx = lambda b: b.hex().upper() or "-"
    stdin = "".join(f"{a} {hx(k)} {hx(n)} {hx(ad)} {hx(pt)}\n" for a, k, n, ad, pt in cases)
    out = subprocess.run([exe], input=stdin, capture_output=True, text=True, check=True).stdout.splitlines()
    assert len(out) == len(cases), f"jumlah baris keluaran {len(out)} != {len(cases)}"
    bad = 0
    for (alg, k, n, ad, pt), line in zip(cases, out):
        c_hex, status = line.split()
        py = get_cipher(alg).encrypt(k, n, pt, ad).hex().upper()
        if c_hex != py or status != "OK":
            bad += 1
            if bad <= 5:
                print(f"BEDA {alg} adlen={len(ad)} ptlen={len(pt)} status={status}\n C : {c_hex}\n Py: {py}")
    print(f"{len(cases)} kasus, {bad} berbeda")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
