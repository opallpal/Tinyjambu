"""cek_bme_dua_papan.py - bandingkan bacaan BME280 yang direkam dua papan yang berbagi satu sensor.

Memakai bme_records.csv (dari BENCH) dan bme_records_chan_uart.csv (dari CHAN) di tiap folder hasil.
Setiap baris = payload 16 B (seq uint32, suhu*100 int32, kelembapan*100 uint32, tekanan Pa uint32).

Yang dilaporkan, semuanya dari berkas itu:
  - jumlah bacaan, rata-rata/min/maks suhu (C), kelembapan (%), tekanan (hPa) per papan dan per berkas
  - bacaan di luar rentang fisik BME280 (suhu -40..85 C, kelembapan 0..100 %, tekanan 300..1100 hPa)
  - lonjakan: bacaan yang menyimpang >5 C dari median suhu berkasnya (ambang heuristik, bukan spesifikasi sensor)
  - selisih rata-rata antar-papan; kedua papan membaca sensor yang sama pada waktu berbeda, jadi selisih
    kecil wajar, dan selisih besar patut dicurigai (tabrakan I2C atau sensor terlepas)

Pemakaian:
    python cek_bme_dua_papan.py results_uart_ascon results_uart_tinyjambu
"""
import csv
import os
import statistics as stt
import struct
import sys

FILES = ("bme_records.csv", "bme_records_chan_uart.csv")


def load(path):
    rows = []
    with open(path, encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            b = bytes.fromhex(r["payload_hex"])
            if len(b) != 16:
                continue
            seq, t100, h100, pa = struct.unpack("<IiII", b)
            rows.append((t100 / 100.0, h100 / 100.0, pa / 100.0, seq))
    return rows


def describe(label, rows):
    t, h, p = ([r[i] for r in rows] for i in range(3))
    # kelembapan tepat 0 % dianggap curiga: itu tanda pengaturan humidity sensor hilang (reset), bukan udara kering
    ok = lambda a, b, c: -40 <= a <= 85 and 0.5 <= b <= 100 and 300 <= c <= 1100
    bad_range = sum(1 for a, b, c, _ in rows if not ok(a, b, c))
    med = stt.median(t)
    spikes = sum(1 for a in t if abs(a - med) > 5)
    print(f"  {label}: n={len(rows)}  suhu {stt.mean(t):.2f} C (min {min(t):.2f}, maks {max(t):.2f})  "
          f"kelembapan {stt.mean(h):.2f} % (min {min(h):.2f}, maks {max(h):.2f})  "
          f"tekanan {stt.mean(p):.2f} hPa (min {min(p):.2f}, maks {max(p):.2f})")
    print(f"      di luar rentang fisik: {bad_range}   lonjakan suhu >5 C dari median: {spikes}")
    for i, (a, b, c, q) in enumerate(rows):
        if not ok(a, b, c) or abs(a - med) > 5:
            print(f"      baris {i} (seq {q}): suhu {a:.2f} C, RH {b:.2f} %, tekanan {c:.2f} hPa")
    return bad_range + spikes, stt.mean(t), stt.mean(h), stt.mean(p)


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    folders = sys.argv[1:]
    means, suspicious = {}, 0
    for fo in folders:
        print(f"{fo}")
        found = False
        for name in FILES:
            path = os.path.join(fo, name)
            if not os.path.isfile(path):
                continue
            found = True
            rows = load(path)
            if not rows:
                print(f"  {name}: kosong")
                continue
            s, mt, mh, mp = describe(name, rows)
            suspicious += s
            means.setdefault(fo, []).append((mt, mh, mp))
        if not found:
            print("  tidak ada bme_records*.csv (BENCH/CHAN belum sampai merekam, atau folder salah)")
    if len(means) == 2:
        a, b = (tuple(stt.mean(x[i] for x in v) for i in range(3)) for v in means.values())
        print(f"\nSelisih rata-rata papan pertama - kedua: suhu {a[0] - b[0]:+.2f} C, "
              f"kelembapan {a[1] - b[1]:+.2f} %, tekanan {a[2] - b[2]:+.2f} hPa")
    print(f"Bacaan mencurigakan total: {suspicious}"
          f"{'  <-- periksa kabel dan jeda mulai papan sebelum data dipakai' if suspicious else ''}")


if __name__ == "__main__":
    main()
