"""lihat_suhu.py - tampilkan suhu/RH/tekanan BME280 langsung di terminal lewat perintah firmware PIPE.

    python lihat_suhu.py --port COM12 [--n 10] [--interval 500]

Letakkan di folder 'work' (sebelah jalankan_semua.bat). Tutup Serial Monitor dulu.
Jalankan per papan, satu per satu. Setiap papan dites sendiri-sendiri.
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "esp32", "pc_tools"))
from serial_link import Link, LinkError  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True)
    ap.add_argument("--n", type=int, default=10)
    ap.add_argument("--interval", type=int, default=500)
    a = ap.parse_args()
    seen, synth = set(), False

    def show(line):
        nonlocal synth
        if line.startswith("#PIPE_BEGIN"):
            print(line)
        if not line.startswith("R,PIPE,"):
            return
        f = line.split(",")                    # R,PIPE,alg,seq,src,..., temp,hum,pres
        seq, src = f[3], f[4]
        if seq in seen:
            return                             # firmware 'both' mengirim 2 baris per seq; tampilkan sekali
        seen.add(seq)
        synth = synth or src != "BME280"
        print(f"seq {seq:>3} | sumber {src:<6} | suhu {f[-3]} C | RH {f[-2]} % | tekanan {f[-1]} hPa")

    link = Link(a.port, 115200)
    try:
        link.wait_ready(6.0)
        link.write_line("")
        link.drain(0.3)
        link.command(f"PIPE {a.n} {a.interval}", lambda l: l.strip() == "#PIPE_END", 60, on_line=show)
    except LinkError as e:
        raise SystemExit(f"GALAT: {e}")
    finally:
        link.close()
    print("\nHASIL:", "SENSOR TIDAK TERBACA (nilai di atas SINTETIS, bukan suhu asli)" if synth else "sensor BME280 terbaca")


if __name__ == "__main__":
    main()
