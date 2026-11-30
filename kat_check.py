"""
kat_check.py
=============
Memverifikasi implementasi terhadap berkas Known-Answer Test (KAT) RESMI format NIST LWC:

    Count = 1
    Key = 000102...
    Nonce = 000102...
    PT =
    AD =
    CT = ...            (CT = ciphertext || tag)

Letakkan berkas KAT resmi di folder `kat/` dengan nama standar paket submisi NIST LWC:
    ASCON-AEAD128  -> kat/LWC_AEAD_KAT_128_128.txt
    TinyJAMBU-128  -> kat/LWC_AEAD_KAT_128_96.txt
(atau tunjuk berkas lain dengan --file dan --algo).

Pemakaian:
    python kat_check.py                       # cek semua algoritma yang berkasnya ada
    python kat_check.py --algo TinyJAMBU-128 --file path/ke/berkas.txt

Kode keluar 0 bila semua vektor cocok; 1 bila ada yang gagal; 2 bila tidak ada berkas.
Jika ada vektor yang gagal, JANGAN lanjut ke benchmark: periksa endianness, jumlah ronde,
penanganan blok parsial, dan urutan byte.
"""

import argparse
import os
import re
import sys

from crypto_utils import CIPHERS, get_cipher

KAT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kat")
# Urutan = prioritas. Nama pertama = nama berkas di paket submisi NIST; nama berikutnya = salinan
# yang sudah ada di folder kat/ (sumbernya dicatat di kat/README.txt).
KAT_FILENAMES = {
    "ASCON-AEAD128": ["LWC_AEAD_KAT_128_128.txt"],
    "TinyJAMBU-128": ["LWC_AEAD_KAT_128_96.txt", "TinyJAMBU-128_v2_rweather-lwc-finalists.txt"],
}

_FIELD = re.compile(r"^\s*(Count|Key|Nonce|PT|AD|CT)\s*=\s*([0-9A-Fa-f]*)\s*$")


def find_kat_file(algo: str):
    """Mengembalikan path berkas KAT standar untuk algoritma, atau None."""
    if not os.path.isdir(KAT_DIR):
        return None
    files = {f.lower(): f for f in os.listdir(KAT_DIR)}
    for fname in KAT_FILENAMES.get(algo, []):
        if fname.lower() in files:
            return os.path.join(KAT_DIR, files[fname.lower()])
    return None


def parse_kat(path: str):
    vectors, cur = [], {}
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = _FIELD.match(line)
            if not m:
                if not line.strip() and cur:
                    vectors.append(cur); cur = {}
                continue
            cur[m.group(1)] = m.group(2)
    if cur:
        vectors.append(cur)
    return [v for v in vectors if {"Key", "Nonce", "PT", "AD", "CT"} <= set(v)]


def verify(algo: str, path: str, stop_after_failures: int = 5) -> dict:
    cipher = get_cipher(algo)
    vectors = parse_kat(path)
    passed, failed, first_fail = 0, 0, []
    for v in vectors:
        key, nonce = bytes.fromhex(v["Key"]), bytes.fromhex(v["Nonce"])
        pt, ad, ct = bytes.fromhex(v["PT"]), bytes.fromhex(v["AD"]), bytes.fromhex(v["CT"])
        ok_enc = cipher.encrypt(key, nonce, pt, ad) == ct
        ok_dec = cipher.decrypt(key, nonce, ct, ad) == pt
        if ok_enc and ok_dec:
            passed += 1
        else:
            failed += 1
            if len(first_fail) < stop_after_failures:
                first_fail.append({"count": v.get("Count"), "enc_ok": ok_enc, "dec_ok": ok_dec,
                                   "pt_len": len(pt), "ad_len": len(ad)})
    return {"algo": algo, "file": path, "vectors": len(vectors), "passed": passed,
            "failed": failed, "first_failures": first_fail}


def main():
    ap = argparse.ArgumentParser(description="Verifikasi KAT resmi NIST LWC")
    ap.add_argument("--algo", choices=list(CIPHERS), help="algoritma (default: semua)")
    ap.add_argument("--file", help="path berkas KAT (default: kat/<nama standar>)")
    args = ap.parse_args()

    algos = [args.algo] if args.algo else list(CIPHERS)
    any_file, any_fail = False, False
    for algo in algos:
        path = args.file if (args.file and args.algo) else find_kat_file(algo)
        if not path or not os.path.isfile(path):
            print(f"[{algo}] berkas KAT tidak ditemukan "
                  f"(letakkan {KAT_FILENAMES[algo]} di folder kat/). BELUM TERVALIDASI.")
            continue
        any_file = True
        r = verify(algo, path)
        status = "LOLOS" if r["vectors"] and r["failed"] == 0 else "GAGAL"
        print(f"[{algo}] {status}: {r['passed']}/{r['vectors']} vektor cocok ({os.path.basename(path)})")
        if r["failed"] or not r["vectors"]:
            any_fail = True
            for f in r["first_failures"]:
                print("    gagal:", f)
    if any_fail:
        sys.exit(1)
    sys.exit(0 if any_file else 2)


if __name__ == "__main__":
    main()
