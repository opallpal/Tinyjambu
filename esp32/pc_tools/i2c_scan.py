"""i2c_scan.py - cari sensor I2C di SEMUA pasangan pin aman ESP32-S3 lewat perintah firmware 'I2C SCAN'.

    python esp32/pc_tools/i2c_scan.py --port COM12

Tutup Serial Monitor PlatformIO dulu. Lama pemindaian: sekitar 10-60 detik (belum diukur di perangkat).
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from serial_link import Link, LinkError  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="Cari sensor I2C di semua pasangan pin aman")
    ap.add_argument("--port", required=True)
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--boot-wait", type=float, default=6.0)
    ap.add_argument("--pins", nargs=2, metavar=("SDA", "SCL"), help="pindai satu pasangan saja, mis. --pins 7 6")
    args = ap.parse_args()
    link = Link(args.port, args.baud)
    try:
        if not link.wait_ready(args.boot_wait):
            print("peringatan: banner #READY tidak terlihat; lanjut mengirim perintah")
        link.write_line("")
        link.drain(0.3)
        cmd = f"I2C {args.pins[0]} {args.pins[1]}" if args.pins else "I2C SCAN"
        lines = link.command(cmd, lambda l: l.strip() == "#I2C END", 60, on_line=print)
    except LinkError as e:
        raise SystemExit(f"GALAT: {e}")
    finally:
        link.close()
    ok = any("DITEMUKAN" in l or l.startswith("#I2C found") for l in lines)
    print("\nHASIL:", "ada perangkat I2C terdeteksi (lihat baris DITEMUKAN)" if ok else "TIDAK ada perangkat terdeteksi")


if __name__ == "__main__":
    main()
