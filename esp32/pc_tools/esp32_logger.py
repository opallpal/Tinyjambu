"""esp32_logger.py - menjalankan benchmark di ESP32-S3 lewat Serial dan menyimpan hasil mentah ke CSV.

Alur (semua langkah dicatat; tidak ada angka yang dikarang):
    1. buka port, tunggu #READY, kirim INFO     -> metadata perangkat (chip, clock terukur, flag optimasi, sensor, C0)
    2. SELFTEST                                 -> berhenti bila gagal (kecuali --ignore-selftest)
    3. BENCH [trials] [ops]                     -> crypto_only_results.csv   (kripto murni, siklus MENTAH per operasi)
                                                   bme_records.csv           (100 payload BME280 yang dipakai BENCH)
    4. PIPE [n] [interval]                      -> pipeline_results.csv      (sensor -> payload -> enkripsi -> transmisi)
       Tiap paket terenkripsi yang diterima DIDEKRIPSI ULANG di PC (crypto_utils.py) sebagai uji ujung-ke-ujung.
    5. CHAN [trials] [ops]                      -> channel_results_<uart|mqtt>.csv (enkripsi murni + RTT kirim->ACK per paket),
                                                   channel_verifikasi_<kanal>.csv (dekripsi ulang SETIAP paket di PC)
    6. MEM                                      -> memori_perangkat.txt (hanya kanal UART)
    7. run_metadata.json  (kanal MQTT: run_metadata_mqtt.json)

Dua kanal, dua kali jalan (papan memilih kanal sendiri saat boot):
    UART : papan tersambung kabel USB ke laptop           --port COM5
           -> SELFTEST, BENCH (kripto murni), PIPE, CHAN, MEM
    MQTT : papan ditenagai charger, WiFi ke broker laptop --port mqtt:127.0.0.1:18830:S3-N01
           -> SELFTEST, CHAN  (BENCH/PIPE/MEM hanya di UART: WiFi harus mati saat pengukuran kripto murni)

Lalu:  python analisis_proposal.py --results <folder --out>

Contoh:
    python esp32_logger.py --port COM5 --out ../../results_esp32
    python esp32_logger.py --port /dev/ttyUSB0 --trials 31 --ops 1000 --pipe-n 60
    python esp32_logger.py --port mqtt:127.0.0.1:18830:S3-N01 --out ../../results_proposal   # papan di charger, broker di laptop
    python esp32_logger.py --list-ports
    python esp32_logger.py --port "exec:../host_test/fw_host" --out /tmp/uji      # uji alur di PC (BUKAN data ESP32)
"""
import argparse
import csv
import json
import os
import platform
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from crypto_utils import get_cipher  # noqa: E402
from serial_link import Link, LinkError  # noqa: E402
from chan_runner import run_chan  # noqa: E402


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
    ap = argparse.ArgumentParser(description="Logger benchmark ESP32-S3 (ASCON-AEAD128 vs TinyJAMBU-128)")
    ap.add_argument("--port", help="COM5 | /dev/ttyUSB0 | mqtt:<host>:<port>[:<device>] | exec:<perintah>")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--out", default=os.path.join(ROOT, "results_esp32"))
    ap.add_argument("--trials", type=int, default=31, help="jumlah percobaan BENCH (proposal: 31)")
    ap.add_argument("--ops", type=int, default=1000, help="operasi per percobaan per kombinasi (proposal: 1000, maks 1000)")
    ap.add_argument("--pipe-n", type=int, default=30, help="jumlah siklus sensor di PIPE")
    ap.add_argument("--pipe-interval", type=int, default=1000, help="jeda antar siklus PIPE (ms)")
    ap.add_argument("--skip-bench", action="store_true")
    ap.add_argument("--skip-pipe", action="store_true")
    ap.add_argument("--skip-chan", action="store_true", help="lewati CHAN (uji kanal: kripto + kirim + ACK)")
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
        mode = link.handshake(args.boot_wait)
        channel = mode or "UART"
        print(f"[1/5] tersambung; kanal firmware: {mode or 'tidak menjawab HELLO (dianggap UART)'}")
        if args.port.startswith("mqtt:") and mode != "MQTT":
            raise SystemExit("--port MQTT dipilih, tetapi papan tidak menjawab sebagai mode MQTT. Cek: papan sudah menyala "
                             "dan tersambung ke WiFi/broker yang sama (lihat INFO), topik/device cocok, tidak ada kabel serial.")
        if channel == "MQTT":
            args.skip_bench = args.skip_pipe = True
            print("      Mode MQTT: BENCH/PIPE/MEM dilewati (kripto murni hanya di mode UART; WiFi harus mati).")
        trials, ops = max(1, args.trials), max(1, min(args.ops, 1000))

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

        # ---- BENCH (ditulis ke CSV baris demi baris; nilai = siklus MENTAH, C0 dikurangkan saat analisis)
        bench_meta, bench_fail, n_rows, bad_rows = {}, None, 0, 0
        if not args.skip_bench:
            n_blocks = trials * 3 * len(algos)
            print(f"[3/5] BENCH {trials} percobaan x {ops} operasi x 3 payload x {len(algos)} algoritma "
                  f"({n_blocks} blok). Perkiraan 7-10 menit di 115200 baud.")
            fields = ["trial", "block_pos", "algorithm", "payload_type", "payload_size", "op",
                      "enc_cycles", "dec_cycles", "dec_ok"]
            bench_fh = open(os.path.join(args.out, "crypto_only_results.csv"), "w", newline="", encoding="utf-8")
            bench_w = csv.writer(bench_fh)
            bench_w.writerow(fields)
            bme_fh = open(os.path.join(args.out, "bme_records.csv"), "w", newline="", encoding="utf-8")
            bme_w = csv.writer(bme_fh)
            bme_w.writerow(["index", "payload_hex", "seq", "temp_C", "hum_pct", "pres_Pa"])
            cur, blocks_done, t_bench = {}, [0], time.time()

            def on_bench(ln):
                nonlocal n_rows, bad_rows
                if ln.startswith("R,") and cur:
                    _, op, ec, dc, ok = ln.split(",")
                    bench_w.writerow([cur["trial"], cur["pos"], cur["alg"], cur["ptype"], cur["size"],
                                      int(op), int(ec), int(dc), int(ok)])
                    n_rows += 1
                    bad_rows += 0 if int(ok) else 1
                elif ln.startswith("B,"):
                    _, t, pos, alg, ptype, size, wf = ln.split(",")
                    cur.update(trial=int(t), pos=int(pos), alg=alg, ptype=ptype, size=int(size))
                    blocks_done[0] += 1
                    if blocks_done[0] % 8 == 0 or blocks_done[0] == n_blocks:
                        el = time.time() - t_bench
                        print(f"\r      blok {blocks_done[0]}/{n_blocks}  percobaan {t}/{trials}  {el / 60:.1f} mnt   ",
                              end="", flush=True)
                elif ln.startswith("#BMEREC"):
                    _, idx, hx = ln.split()
                    b = bytes.fromhex(hx)
                    seq, t100, h100, pa = struct.unpack("<IiII", b)
                    bme_w.writerow([int(idx), hx, seq, t100 / 100, h100 / 100, pa])
                elif ln.startswith("#BENCH_BEGIN") or ln.startswith("#BENCH c0"):
                    for tok in ln.split()[1:]:
                        if "=" in tok:
                            k, v = tok.split("=", 1)
                            bench_meta[k] = v

            try:
                lines = link.command(f"BENCH {trials} {ops}", lambda l: l.startswith("#BENCH_END"), 60, on_bench)
            finally:
                bench_fh.close()
                bme_fh.close()
            print()
            bench_fail = int(lines[-1].split("failures=")[1])
            print(f"      {n_rows} baris -> crypto_only_results.csv; gagal dekripsi di perangkat: {bench_fail}")
            if bench_fail or bad_rows:
                print("      PERINGATAN: ada dekripsi gagal. Data tidak valid sebelum penyebabnya ditemukan.")

        # ---- PIPE (data ditulis per baris ke CSV; aman bila terputus di tengah jalan)
        pipe_rows, pipe_verify, pipe_interrupted = [], {"ok": 0, "fail": 0}, False
        if not args.skip_pipe:
            n = args.pipe_n
            total = n * len(algos)
            print(f"[4/5] PIPE {n} siklus x {len(algos)} algoritma, interval {args.pipe_interval} ms "
                  f"(perkiraan {n * args.pipe_interval / 1000 / 60:.1f} menit). Hentikan kapan saja dengan Ctrl+C: data yang sudah masuk tetap tersimpan.")
            key = bytes.fromhex(info.get("key_demo", "000102030405060708090A0B0C0D0E0F"))
            ad = bytes.fromhex(info["ad_hex"])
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
                    if pt is not None and len(pt) == 16:
                        p_seq, t100, h100, pa = struct.unpack("<IiII", pt)
                        ok = (p_seq == seq and abs(t100 / 100 - float(temp)) < 0.0051
                              and abs(h100 / 100 - float(hum)) < 0.0051 and abs(pa / 100 - float(pres)) < 0.0051)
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

        # ---- CHAN (uji kanal): enkripsi diukur murni, lalu kirim + tunggu ACK; RTT dari jam ESP32
        chan_summary = None
        if not args.skip_chan:
            n_pk = trials * 3 * len(algos) * ops
            print(f"[4b/5] CHAN kanal {channel}: {trials} percobaan x {ops} operasi x 3 payload x {len(algos)} algoritma "
                  f"= {n_pk} paket (tiap paket menunggu ACK; bisa 1-3 jam). Hasil tersimpan bertahap.")
            key = bytes.fromhex(info.get("key_demo", "000102030405060708090A0B0C0D0E0F"))
            chan_summary = run_chan(link, args.out, channel, trials, ops, key, bytes.fromhex(info["ad_hex"]), len(algos))

        # ---- MEM
        if channel != "MQTT":
            mem = link.command("MEM", lambda l: l.strip() == "#MEM END", 30)
            with open(os.path.join(args.out, "memori_perangkat.txt"), "w", encoding="utf-8") as fh:
                fh.write("\n".join(mem) + "\n")
            with open(os.path.join(args.out, "memori_per_algoritma.csv"), "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["algorithm", "payload_size", "stack_used_B", "heap_internal_before_B",
                            "heap_internal_after_B", "heap_internal_min_B", "ok"])
                for ln in mem:
                    if ln.startswith("M,"):
                        w.writerow(ln.split(",")[1:])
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
        "program": "esp32_logger.py (ASCON-AEAD128 vs TinyJAMBU-128 di ESP32-S3 + BME280)",
        "jenis_data": kind,
        "kanal": channel,
        "uji_kanal": chan_summary,
        "waktu_mulai": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t_start)),
        "durasi_detik": round(time.time() - t_start, 1),
        "argumen": vars(args),
        "sistem_pc": {"python": sys.version, "platform": platform.platform()},
        "perangkat": info,
        "perangkat_info_mentah": info_raw,
        "algoritma_di_firmware": algos,
        "cipher_pc_referensi": {n: get_cipher(n).describe() for n in algos},
        "selftest": st,
        "bench": {**bench_meta, "gagal_dekripsi": bench_fail, "baris": n_rows},
        "pipeline_verifikasi_pc": pipe_verify,
        "pipeline_dihentikan_manual": pipe_interrupted,
        "validasi": validasi,
        "catatan_pengguna": args.note,
        "batasan": [
            "Kode kripto: ASCON-AEAD128 = referensi ascon-c (asconaead128/ref, tanpa perubahan); TinyJAMBU-128 v2 = C "
            "portabel gaya referensi (tinyjambu128.c), lolos 1089 vektor KAT. Tidak dioptimasi untuk Xtensa; hasil berlaku "
            "untuk implementasi dan flag kompiler ini saja.",
            "Waktu kripto = ESP.getCycleCount() dalam critical section per operasi (interupsi inti dimatikan selama satu "
            "operasi). Nilai CSV = siklus MENTAH; t = (dC - C0) / f dengan C0 = median pengukuran kosong (bench.c0_median_cycles).",
            "Tahap sensor dan transmisi (UART, hex 2x ukuran byte) bukan waktu kripto; jangan dicampur.",
            "Flash/RAM statis diambil dari laporan build PlatformIO per environment; stack/heap dari perintah MEM.",
            "Konsumsi energi tidak diukur.",
            "CHAN: RTT = dari mulai kirim sampai ACK terbaca, jam esp_timer ESP32; tidak termasuk enkripsi dan konversi hex. "
            "RTT mencakup transmisi, jeda broker (MQTT), dan waktu laptop membaca baris lalu membalas ACK (pengamatan: "
            "ACK dibalas sebelum dekripsi). Ukuran paket berbeda antar algoritma (nonce/tag), jadi selisih RTT sebagian "
            "berasal dari jumlah byte, bukan dari algoritma.",
            "CHAN MQTT: QoS 1 pada publish ESP32 dan laptop; klien arduino-mqtt tidak melakukan retransmisi aplikasi: paket tanpa ACK "
            "dalam batas waktu dicatat status 1 (timeout). Kondisi WiFi (jarak, kanal, beban jaringan) tidak dikendalikan.",
            "Pengukuran kripto murni (BENCH) dilakukan dengan WiFi mati (mode UART). Pada CHAN-MQTT waktu enkripsi tetap diukur "
            "dalam critical section, tetapi radio WiFi aktif; jangan dicampur dengan data BENCH.",
            "Payload BENCH dan CHAN: data BME280 asli; 16/64/256 B = 1/4/16 rekaman 16 B berurutan dari 100 rekaman "
            "yang diambil sebelum pengujian (bme_records*.csv; SYNTH bila sensor tidak ada).",
        ] + (["DATA INI DARI FIRMWARE YANG BERJALAN DI PC (stub), BUKAN ESP32."] if kind == "host_stub" else []),
    }
    meta_name = "run_metadata.json" if channel != "MQTT" else "run_metadata_mqtt.json"
    with open(os.path.join(args.out, meta_name), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2, ensure_ascii=False, default=str)
    print(f"\nSelesai dalam {meta['durasi_detik']} s. Berikutnya:\n    python kat_serial.py --port {args.port} --out {args.out}"
          f"\n    python analisis_proposal.py --results {args.out}")


if __name__ == "__main__":
    main()
