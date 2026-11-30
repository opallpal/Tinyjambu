"""esp32_logger.py - menjalankan benchmark di ESP32-S3 lewat Serial dan menyimpan hasil mentah ke CSV.

Alur (semua langkah dicatat; tidak ada angka yang dikarang):
    1. buka port, tunggu #READY, kirim INFO     -> metadata perangkat (chip, clock terukur, flag optimasi, sensor)
    2. SELFTEST                                 -> berhenti bila gagal (kecuali --ignore-selftest)
    3. BENCH [iters]                            -> crypto_only_results.csv   (kripto murni, siklus + mikrodetik)
    4. PIPE [n] [interval]                      -> pipeline_results.csv      (sensor -> payload -> enkripsi -> transmisi)
       Tiap paket terenkripsi yang diterima DIDEKRIPSI ULANG di PC (crypto_utils.py) sebagai uji ujung-ke-ujung.
    5. MEM                                      -> memori_perangkat.txt
    6. run_metadata.json

Lalu:  python analyze.py --results <folder --out>

Contoh:
    python esp32_logger.py --port COM5 --out ../../results_esp32
    python esp32_logger.py --port /dev/ttyUSB0 --iters 1000 --pipe-n 60
    python esp32_logger.py --list-ports
    python esp32_logger.py --port "exec:../host_test/fw_host" --out /tmp/uji      # uji alur di PC (BUKAN data ESP32)
"""
import argparse
import csv
import json
import os
import platform
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from crypto_utils import get_cipher  # noqa: E402
from serial_link import Link, LinkError  # noqa: E402


def parse_info(lines):
    info, algos, raw = {}, {}, []
    for ln in lines:
        if not ln.startswith("#INFO") or ln.strip() == "#INFO END":
            continue
        body = ln[len("#INFO"):].strip()
        raw.append(body)
        if body.startswith("algorithm="):
            toks = body.split()
            name = toks[0].split("=", 1)[1]
            kv = dict(t.split("=", 1) for t in toks[1:] if "=" in t)
            algos[name] = {k: int(v) for k, v in kv.items() if v.isdigit()}
        elif "=" in body:
            k, v = body.split("=", 1)
            info[k.strip()] = v.strip()
    return info, algos, raw


def kv_floats(line):
    out = {}
    for tok in line.replace("(", " ").split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            try:
                out[k] = float(v)
            except ValueError:
                pass
    return out


def main():
    ap = argparse.ArgumentParser(description="Logger benchmark ESP32-S3 (ASCON-128 vs TinyJAMBU-128)")
    ap.add_argument("--port", help="COM5 | /dev/ttyUSB0 | exec:<perintah>")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--out", default=os.path.join(ROOT, "results_esp32"))
    ap.add_argument("--iters", type=int, default=500, help="iterasi BENCH per algoritma per ukuran (maks 1000)")
    ap.add_argument("--pipe-n", type=int, default=30, help="jumlah siklus sensor di PIPE")
    ap.add_argument("--pipe-interval", type=int, default=1000, help="jeda antar siklus PIPE (ms)")
    ap.add_argument("--skip-bench", action="store_true")
    ap.add_argument("--skip-pipe", action="store_true")
    ap.add_argument("--ignore-selftest", action="store_true", help="lanjut walau SELFTEST gagal (TIDAK disarankan)")
    ap.add_argument("--boot-wait", type=float, default=5.0, help="detik menunggu #READY setelah port dibuka")
    ap.add_argument("--note", default="", help="catatan bebas (mis. 'env=both, -O2, suhu ruang 27C') disimpan di metadata")
    ap.add_argument("--list-ports", action="store_true")
    args = ap.parse_args()

    if args.list_ports:
        try:
            from serial.tools import list_ports
        except ImportError:
            raise SystemExit("pyserial belum terpasang. Jalankan: pip install pyserial")
        for p in list_ports.comports():
            print(f"{p.device}\t{p.description}")
        return
    if not args.port:
        raise SystemExit("Isi --port (contoh: --port COM5). Lihat daftar port dengan --list-ports.")

    os.makedirs(args.out, exist_ok=True)
    t_start = time.time()
    link = Link(args.port, args.baud)
    try:
        saw_ready = link.wait_ready(args.boot_wait)
        print(f"[1/5] port terbuka, banner #READY {'terlihat' if saw_ready else 'TIDAK terlihat (lanjut)'}")
        link.write_line("")
        link.drain(0.3)

        info_lines = link.command("INFO", lambda l: l.strip() == "#INFO END", 10)
        info, algos, info_raw = parse_info(info_lines)
        kind = "host_stub" if info.get("platform") == "HOST_STUB" else "esp32"
        print(f"      perangkat: {info.get('chip_model')} rev {info.get('chip_revision')}, "
              f"{info.get('cpu_mhz_nominal')} MHz (terukur {info.get('cpu_mhz_measured')}), sensor: {info.get('sensor')}")
        print(f"      algoritma di firmware: {', '.join(algos) or 'TIDAK ADA'}")
        if kind == "host_stub":
            print("      PERINGATAN: ini firmware di PC (stub). Hasil BUKAN data ESP32.")
        if not algos:
            raise SystemExit("Firmware tidak memuat algoritma. Upload env 'both' (bukan 'baseline').")
        if "NONE" in info.get("sensor", ""):
            print("      PERINGATAN: BME280 tidak terdeteksi; PIPE memakai nilai SINTETIS (kolom sensor_src=SYNTH).")

        # ---- SELFTEST
        st = link.command("SELFTEST", lambda l: l.startswith("#SELFTEST_RESULT"), 10)
        st_ok = st[-1].startswith("#SELFTEST_RESULT PASS")
        print(f"[2/5] SELFTEST: {'LOLOS' if st_ok else 'GAGAL'}")
        for ln in st[:-1]:
            print("      " + ln)
        if not st_ok and not args.ignore_selftest:
            raise SystemExit("SELFTEST gagal: JANGAN lanjut ke benchmark. Periksa build (endianness/optimasi/kode kripto).")

        # ---- BENCH
        crypto_rows, bench_meta, bench_fail = [], {}, None
        if not args.skip_bench:
            n_iters = max(1, min(args.iters, 1000))
            print(f"[3/5] BENCH {n_iters} iterasi x 3 ukuran x {len(algos)} algoritma ... (data dicetak setelah tiap ukuran selesai)")

            def on_bench(ln):
                if ln.startswith("#BENCH timer_overhead"):
                    bench_meta.update(kv_floats(ln))

            lines = link.command(f"BENCH {n_iters}", lambda l: l.startswith("#BENCH_END"), 60, on_bench)
            mhz = bench_meta.get("cpu_mhz_measured") or float(info.get("cpu_mhz_measured", 240))
            for ln in lines:
                if ln.startswith("#BENCH_END"):
                    bench_fail = int(ln.split("failures=")[1])
                if not ln.startswith("R,CRYPTO,"):
                    continue
                _, _, alg, size, it, pos, enc_c, dec_c, ok = ln.split(",")
                size, enc_c, dec_c = int(size), int(enc_c), int(dec_c)
                crypto_rows.append(dict(
                    algorithm=alg, payload_size=size, iteration=int(it), block_pos=int(pos),
                    enc_us=enc_c / mhz, dec_us=dec_c / mhz,
                    ct_bytes=size + algos[alg].get("tag", 0), roundtrip_ok=bool(int(ok)),
                    enc_cycles=enc_c, dec_cycles=dec_c))
            with open(os.path.join(args.out, "crypto_only_results.csv"), "w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=list(crypto_rows[0]) if crypto_rows else ["algorithm"])
                w.writeheader()
                w.writerows(crypto_rows)
            print(f"      {len(crypto_rows)} baris -> crypto_only_results.csv; gagal dekripsi di perangkat: {bench_fail}")
            if bench_fail:
                print("      PERINGATAN: ada dekripsi gagal. Data tidak valid sebelum penyebabnya ditemukan.")

        # ---- PIPE (data ditulis per baris ke CSV; aman bila terputus di tengah jalan)
        pipe_rows, pipe_verify, pipe_interrupted = [], {"ok": 0, "fail": 0}, False
        if not args.skip_pipe:
            n = args.pipe_n
            total = n * len(algos)
            print(f"[4/5] PIPE {n} siklus x {len(algos)} algoritma, interval {args.pipe_interval} ms "
                  f"(perkiraan {n * args.pipe_interval / 1000 / 60:.1f} menit). Hentikan kapan saja dengan Ctrl+C: data yang sudah masuk tetap tersimpan.")
            key = bytes.fromhex(info.get("key_demo", "000102030405060708090A0B0C0D0E0F"))
            ad = info.get("ad", "ESP32S3-01").encode()
            packets = {}
            fields = ["algorithm", "seq", "sensor_src", "t_sensor_us", "t_format_us", "t_enc_us", "t_tx_us",
                      "payload_B", "packet_B", "temp_C", "hum_pct", "pres_hPa", "verify_ok_on_pc"]
            pipe_fh = open(os.path.join(args.out, "pipeline_results.csv"), "w", newline="", encoding="utf-8")
            pipe_w = csv.DictWriter(pipe_fh, fieldnames=fields)
            pipe_w.writeheader()
            pipe_fh.flush()
            t_pipe = time.time()

            def on_pipe(ln):
                if ln.startswith("P,"):
                    _, alg, seq, nonce, ct = ln.split(",")
                    packets[(alg, int(seq))] = (bytes.fromhex(nonce), bytes.fromhex(ct))
                    return
                if not ln.startswith("R,PIPE,"):
                    return
                f = ln.split(",")
                (_, _, alg, seq, src, ts, tf, te, tt, pb, kb, temp, hum, pres) = f
                seq = int(seq)
                ok = False
                if (alg, seq) in packets:
                    nonce, ct = packets.pop((alg, seq))
                    pt = get_cipher(alg).decrypt(key, nonce, ct, ad)
                    if pt is not None:
                        try:
                            d = json.loads(pt.decode())
                            ok = d.get("seq") == seq and d.get("id") == info.get("device_id") \
                                and abs(d["t"] - float(temp)) < 0.006 and abs(d["h"] - float(hum)) < 0.006 \
                                and abs(d["p"] - float(pres)) < 0.006
                        except (ValueError, KeyError):
                            ok = False
                pipe_verify["ok" if ok else "fail"] += 1
                row = dict(algorithm=alg, seq=seq, sensor_src=src, t_sensor_us=float(ts),
                           t_format_us=float(tf), t_enc_us=float(te), t_tx_us=float(tt),
                           payload_B=int(pb), packet_B=int(kb), temp_C=float(temp),
                           hum_pct=float(hum), pres_hPa=float(pres), verify_ok_on_pc=ok)
                pipe_rows.append(row)
                pipe_w.writerow(row)
                pipe_fh.flush()
                done = len(pipe_rows)
                if done % 10 == 0 or done == total:
                    el = time.time() - t_pipe
                    print(f"\r      PIPE {done}/{total} ({100 * done // max(total, 1)}%)  "
                          f"berjalan {el / 60:.1f} mnt  suhu {temp} C  {src}  "
                          f"dekripsi PC: {pipe_verify['ok']} ok / {pipe_verify['fail']} gagal   ", end="", flush=True)

            try:
                link.command(f"PIPE {n} {args.pipe_interval}", lambda l: l.startswith("#PIPE_END"),
                             args.pipe_interval / 1000 + 30, on_pipe)
            except KeyboardInterrupt:
                pipe_interrupted = True
                print("\n      Ctrl+C: meminta firmware berhenti ...")
                link.write_line("")                      # satu byte masuk = firmware menghentikan PIPE
                try:
                    while True:
                        ln = link.read_line(args.pipe_interval / 1000 + 5)
                        if ln is None or ln.startswith("#PIPE_END"):
                            break
                        on_pipe(ln)
                except KeyboardInterrupt:
                    pass
            finally:
                pipe_fh.close()
            print()
            print(f"      {len(pipe_rows)} baris -> pipeline_results.csv"
                  f"{' (DIHENTIKAN MANUAL, data parsial)' if pipe_interrupted else ''}; "
                  f"dekripsi ulang di PC: {pipe_verify['ok']} sesuai, {pipe_verify['fail']} gagal")

        # ---- MEM
        mem = link.command("MEM", lambda l: l.strip() == "#MEM END", 10)
        with open(os.path.join(args.out, "memori_perangkat.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(mem) + "\n")
        print("[5/5] MEM -> memori_perangkat.txt")
    except LinkError as e:
        raise SystemExit(f"GALAT KONEKSI: {e}")
    finally:
        link.close()

    # ---- metadata
    kat_report = os.path.join(args.out, "kat_serial_report.json")
    validasi = {}
    prev = json.load(open(kat_report, encoding="utf-8")) if os.path.isfile(kat_report) else {}
    for name in algos:
        validasi[name] = {"selftest_perangkat_lolos": st_ok,
                          "kat_official_validated": bool(prev.get(name, {}).get("lolos", False)),
                          "kat_serial": prev.get(name, "belum dijalankan (python kat_serial.py)")}
    meta = {
        "program": "esp32_logger.py (ASCON-128 vs TinyJAMBU-128 di ESP32-S3 + BME280)",
        "jenis_data": kind,
        "waktu_mulai": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t_start)),
        "durasi_detik": round(time.time() - t_start, 1),
        "argumen": {**vars(args), "seed": int(info.get("bench_seed", "0").split()[0] or 0)},
        "sistem_pc": {"python": sys.version, "platform": platform.platform()},
        "perangkat": info,
        "perangkat_info_mentah": info_raw,
        "algoritma_di_firmware": algos,
        "cipher_pc_referensi": {n: get_cipher(n).describe() for n in algos},
        "selftest": st,
        "bench": {**bench_meta, "gagal_dekripsi": bench_fail},
        "pipeline_verifikasi_pc": pipe_verify,
        "pipeline_dihentikan_manual": pipe_interrupted,
        "validasi": validasi,
        "catatan_pengguna": args.note,
        "batasan": [
            "Implementasi kripto = C portabel gaya referensi (tidak dioptimasi tangan untuk Xtensa); peringkat kecepatan "
            "bergantung pada implementasi dan flag kompiler, tidak dapat digeneralisasi ke implementasi lain.",
            "Waktu kripto = ESP.getCycleCount() dalam critical section (satu inti); overhead timer dilaporkan di 'bench'. "
            "Nilai mikrodetik = siklus / clock terukur. Efek cache instruksi flash dikurangi dengan pemanasan, tidak dihilangkan.",
            "Tahap sensor dan transmisi (UART, hex 2x ukuran byte) bukan waktu kripto; jangan dicampur.",
            "RAM/Flash diambil dari laporan build PlatformIO per environment dan perintah MEM, bukan dari data CSV ini.",
            "Konsumsi energi tidak diukur.",
            "Hasil TinyJAMBU belum boleh diklaim sesuai standar sebelum KAT resmi NIST lolos (kat_serial.py).",
            "Payload BENCH sintetis deterministik (xorshift32, seed di metadata); payload PIPE berasal dari BME280 "
            "(atau SYNTH bila sensor tidak ada).",
        ] + (["DATA INI DARI FIRMWARE YANG BERJALAN DI PC (stub), BUKAN ESP32."] if kind == "host_stub" else []),
    }
    with open(os.path.join(args.out, "run_metadata.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2, ensure_ascii=False, default=str)
    print(f"\nSelesai dalam {meta['durasi_detik']} s. Berikutnya:\n    python kat_serial.py --port {args.port} --out {args.out}"
          f"\n    python analyze.py --results {args.out}")


if __name__ == "__main__":
    main()
