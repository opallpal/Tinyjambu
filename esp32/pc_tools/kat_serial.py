"""kat_serial.py - menguji implementasi DI ESP32 terhadap berkas KAT resmi NIST LWC lewat Serial.

Berkas KAT (format NIST LWC: Count/Key/Nonce/PT/AD/CT, CT = ciphertext||tag) diletakkan di folder kat/ proyek:
    ASCON-128      -> kat/LWC_AEAD_KAT_128_128.txt
    TinyJAMBU-128  -> kat/LWC_AEAD_KAT_128_96.txt
Berkas harus berasal dari paket submisi resmi NIST LWC (bukan buatan sendiri) agar bukti validasi sah.

Untuk setiap vektor: kirim KAT (enkripsi) -> bandingkan CT; kirim KATD (dekripsi) -> bandingkan PT.
Hasil ditulis ke <out>/kat_serial_report.json dan digabung ke <out>/run_metadata.json (bila ada)
sehingga analyze.py berhenti memberi peringatan "KAT belum divalidasi" HANYA bila semua vektor lolos.

    python kat_serial.py --port COM5 --out ../../results_esp32
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from kat_check import find_kat_file, parse_kat  # noqa: E402
from serial_link import Link, LinkError  # noqa: E402


def hexarg(s: str) -> str:
    return s if s else "-"


def main():
    ap = argparse.ArgumentParser(description="KAT resmi NIST LWC langsung di perangkat")
    ap.add_argument("--port", required=True)
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--out", default=os.path.join(ROOT, "results_esp32"))
    ap.add_argument("--file", action="append", default=[], metavar="ALGO=PATH",
                    help="tunjuk berkas KAT, mis. --file TinyJAMBU-128=/path/LWC_AEAD_KAT_128_96.txt")
    ap.add_argument("--max-vectors", type=int, default=0, help="batasi jumlah vektor per algoritma (0 = semua; resmi = 1089)")
    args = ap.parse_args()
    files = dict(a.split("=", 1) for a in args.file)

    os.makedirs(args.out, exist_ok=True)
    report, any_fail, any_file = {}, False, False
    link = Link(args.port, args.baud)
    try:
        link.wait_ready(5.0)
        link.write_line("")
        link.drain(0.3)
        info = link.command("INFO", lambda l: l.strip() == "#INFO END", 10)
        algos = [l.split("=", 1)[1].split()[0] for l in info if l.startswith("#INFO algorithm=") and "NONE" not in l]
        print("algoritma di firmware:", ", ".join(algos) or "TIDAK ADA")
        for algo in algos:
            path = files.get(algo) or find_kat_file(algo)
            if not path or not os.path.isfile(path):
                print(f"[{algo}] berkas KAT resmi tidak ditemukan (kat/). BELUM TERVALIDASI di perangkat.")
                report[algo] = {"lolos": False, "alasan": "berkas KAT tidak ada"}
                continue
            any_file = True
            vecs = parse_kat(path)
            if args.max_vectors:
                vecs = vecs[: args.max_vectors]
            bad = []
            for v in vecs:
                enc = link.command(f"KAT {algo} {v['Key']} {v['Nonce']} {hexarg(v['AD'])} {hexarg(v['PT'])}",
                                   lambda l: l.startswith("K,") or l.startswith("!"), 10)[-1]
                ok_enc = enc.startswith("K,ENC,") and enc.split(",", 2)[2].upper() == v["CT"].upper()
                dec = link.command(f"KATD {algo} {v['Key']} {v['Nonce']} {hexarg(v['AD'])} {hexarg(v['CT'])}",
                                   lambda l: l.startswith("K,") or l.startswith("!"), 10)[-1]
                ok_dec = dec.startswith("K,DEC,OK,") and dec.split(",", 3)[3].upper() == v["PT"].upper()
                if not (ok_enc and ok_dec):
                    bad.append({"count": v.get("Count"), "enc_ok": ok_enc, "dec_ok": ok_dec,
                                "pt_len": len(v["PT"]) // 2, "ad_len": len(v["AD"]) // 2})
            lolos = bool(vecs) and not bad
            report[algo] = {"lolos": lolos, "vektor": len(vecs), "gagal": len(bad), "berkas": os.path.basename(path),
                            "gagal_pertama": bad[:5], "parsial": bool(args.max_vectors)}
            print(f"[{algo}] {'LOLOS' if lolos else 'GAGAL'}: {len(vecs) - len(bad)}/{len(vecs)} vektor cocok di perangkat")
            for b in bad[:5]:
                print("    gagal:", b)
            any_fail |= not lolos
    except LinkError as e:
        raise SystemExit(f"GALAT KONEKSI: {e}")
    finally:
        link.close()

    print("CATATAN: 'LOLOS' hanya sah sebagai bukti validasi bila berkas KAT berasal dari paket resmi NIST LWC; "
          "skrip ini tidak dapat memeriksa keasliannya.")
    with open(os.path.join(args.out, "kat_serial_report.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    mp = os.path.join(args.out, "run_metadata.json")
    if os.path.isfile(mp):
        meta = json.load(open(mp, encoding="utf-8"))
        for algo, r in report.items():
            full = r.get("lolos") and not r.get("parsial")
            meta.setdefault("validasi", {}).setdefault(algo, {}).update(
                {"kat_official_validated": bool(full), "kat_serial": r})
        with open(mp, "w", encoding="utf-8") as fh:
            json.dump(meta, fh, indent=2, ensure_ascii=False, default=str)
        print("run_metadata.json diperbarui")
    sys.exit(1 if any_fail else (0 if any_file else 2))


if __name__ == "__main__":
    main()
