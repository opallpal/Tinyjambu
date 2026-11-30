"""
run_benchmark.py
==================
Orkestrator benchmark GABUNGAN: ASCON-128 vs TinyJAMBU-128 pada harness yang sama.

Fase (sama dengan kedua repo asal):
    1 Inisialisasi   2 Pemanasan (hasil dibuang)   3 Performa (S0-S3)   4 Keamanan (S4)   5 Analisis

Skenario:
    S0  Kripto murni (BARU): enkripsi/dekripsi tanpa kanal -> waktu kripto bersih
    S1  Baseline: payload 256 B, 1 perangkat, UART & MQTT
    S2  Variasi payload: 64 / 256 / 1024 B
    S3  Variasi konkurensi: 1 / 10 / 50 perangkat (thread dalam satu proses)
    S4  Normal vs tampered (4 varian serangan)

Kewajaran perbandingan:
    * Kanal, parameter latensi, ukuran payload, jumlah pengulangan: IDENTIK untuk kedua algoritma.
    * Plaintext tiap pengulangan: IDENTIK (dibangkitkan deterministik dari --seed).
    * Urutan blok algoritma pada tiap konfigurasi diacak (seed tetap) dan dicatat (kolom block_pos).

Pemakaian:
    python run_benchmark.py                    # penuh: 31 pengulangan
    python run_benchmark.py --quick            # uji cepat (5 pengulangan)
    python run_benchmark.py --scenario S0      # hanya kripto murni
    python run_benchmark.py --algorithms ASCON-AEAD128
"""

import argparse
import csv
import gc
import json
import os
import platform
import random
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict

import crypto_utils
import kat_check
from attacker import ATTACK_VARIANTS
from device_sim import IoTDevice, payload_for
from metrics import BlockRecord, PacketRecord, ResourceMonitor, psutil
from mqtt_channel import InMemoryBroker, MQTTChannel
from receiver_server import ReceiverServer, init_db
from uart_channel import UARTChannel

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PAYLOAD_SIZES_S2 = [64, 256, 1024]
CONCURRENCY_S3 = [1, 10, 50]
BASELINE_PAYLOAD = 256
CHANNELS = ["UART", "MQTT"]

# Parameter model kanal (SAMA untuk semua algoritma). Ini asumsi model, bukan hasil pengukuran.
UART_PARAMS = dict(baudrate=115200, base_latency_ms=2.0, jitter_ms=0.5)
MQTT_PARAMS = dict(network_latency_ms=8.0, jitter_ms=5.0)
BROKER_PARAMS = dict(broker_latency_ms=4.0, jitter_ms=3.0)


class CsvSink:
    def __init__(self, path, fieldnames):
        self.path = path
        self._lock = threading.Lock()
        self._fh = open(path, "w", newline="", encoding="utf-8")
        self._w = csv.DictWriter(self._fh, fieldnames=fieldnames)
        self._w.writeheader()

    def write(self, row: dict):
        with self._lock:
            self._w.writerow(row)

    def close(self):
        self._fh.flush()
        self._fh.close()


# ---------------------------------------------------------------------------
# Fase 1 - Inisialisasi & validasi
# ---------------------------------------------------------------------------

def validate_ciphers(algos, require_kat: bool) -> dict:
    print("[FASE 1] Validasi implementasi kripto...")
    st = crypto_utils.self_test(verbose=True)
    status = {}
    for name in algos:
        s = dict(st[name])
        if not (s["roundtrip"] and s["tamper"]) or s["kat_builtin"] is False:
            sys.exit(f"[BERHENTI] Self-test {name} GAGAL. Jangan benchmark sebelum diperbaiki.")
        path = kat_check.find_kat_file(name)
        s["kat_file"] = os.path.basename(path) if path else None
        s["kat_official_validated"] = None
        if path:
            r = kat_check.verify(name, path)
            ok = r["vectors"] > 0 and r["failed"] == 0
            s["kat_official_validated"] = ok
            s["kat_vectors"] = r["vectors"]
            print(f"  [{name}] KAT resmi {os.path.basename(path)}: "
                  f"{r['passed']}/{r['vectors']} cocok -> {'LOLOS' if ok else 'GAGAL'}")
            if not ok:
                sys.exit(f"[BERHENTI] KAT resmi {name} GAGAL ({r['failed']} vektor berbeda). "
                         f"Perbaiki implementasi dulu; jalankan `python kat_check.py` untuk detail.")
        status[name] = s
    unvalidated = [n for n, s in status.items() if not s["kat_official_validated"]]
    if unvalidated:
        msg = (f"KAT RESMI BELUM DIVALIDASI untuk: {', '.join(unvalidated)}. Hasil benchmark "
               f"belum boleh diklaim sebagai implementasi standar. Letakkan berkas KAT di folder kat/.")
        if require_kat:
            sys.exit("[BERHENTI] " + msg)
        print("  " + "!" * 70 + f"\n  PERINGATAN: {msg}\n  " + "!" * 70)
    return status


# ---------------------------------------------------------------------------
# Inti benchmark
# ---------------------------------------------------------------------------

class Bench:
    def __init__(self, args, status):
        self.args = args
        self.seed = args.seed
        self.algos = list(args.algorithms)
        self.ciphers = {n: crypto_utils.get_cipher(n) for n in self.algos}
        self.keys = {n: c.generate_key() for n, c in self.ciphers.items()}
        self.order_rng = random.Random(f"{self.seed}|order")
        self.status = status
        os.makedirs(args.out, exist_ok=True)
        self.db = init_db(args.db)
        self.broker = InMemoryBroker(seed=self.seed, **BROKER_PARAMS)
        self.monitor = ResourceMonitor()
        self.monitor.start()
        self.packets = CsvSink(os.path.join(args.out, "benchmark_results.csv"),
                               list(PacketRecord.__dataclass_fields__))
        self.blocks = CsvSink(os.path.join(args.out, "block_results.csv"),
                              list(BlockRecord.__dataclass_fields__))
        self.crypto_rows = CsvSink(os.path.join(args.out, "crypto_only_results.csv"),
                                   ["algorithm", "payload_size", "iteration", "block_pos",
                                    "enc_us", "dec_us", "ct_bytes", "roundtrip_ok"])
        self.timeouts = 0

    def order(self):
        names = self.algos[:]
        self.order_rng.shuffle(names)
        return names

    def make_channel(self, channel_type, name):
        if channel_type == "UART":
            return UARTChannel(name, seed=self.seed, **UART_PARAMS)
        return MQTTChannel(name, broker=self.broker, seed=self.seed, **MQTT_PARAMS)

    # -- satu blok = satu algoritma x satu konfigurasi ----------------------
    def run_block(self, name, block_pos, scenario, channel_type, payload_size, n_devices, reps,
                  condition="normal", variant=None, record=True):
        cipher, key = self.ciphers[name], self.keys[name]
        attack_rng = random.Random(f"{self.seed}|attack|{scenario}|{channel_type}|{variant}")
        devices, receivers = [], []
        for d in range(n_devices):
            dev_id = f"{scenario.lower()}-{channel_type[0]}{d:02d}"
            chan = self.make_channel(channel_type, f"{dev_id}/{name}")
            rcv = ReceiverServer(cipher, key, chan, channel_type, self.db)
            rcv.start()
            receivers.append(rcv)
            devices.append(IoTDevice(dev_id, cipher, key, chan, channel_type, attack_rng))

        def job(d):
            out = []
            for r in range(reps):
                pt = payload_for(self.seed, payload_size, d, r)
                out.append(devices[d].send_packet(pt, scenario, payload_size, n_devices, d, r,
                                                  block_pos, condition, variant))
            return out

        gc.collect()
        t0, c0 = time.perf_counter(), time.process_time()
        if n_devices == 1:
            recs = job(0)
        else:
            with ThreadPoolExecutor(max_workers=n_devices) as ex:
                recs = [r for f in [ex.submit(job, d) for d in range(n_devices)] for r in f.result()]
        t1, c1 = time.perf_counter(), time.process_time()

        for rcv in receivers:
            rcv.stop()
        for dev in devices:
            dev.channel.close()

        self.timeouts += sum(1 for r in recs if r.reply_status == "TIMEOUT")
        if not record:
            return recs
        wall = t1 - t0
        rss_mean, rss_peak = self.monitor.window(t0, t1)
        self.blocks.write(asdict(BlockRecord(
            algorithm=name, scenario=scenario, channel=channel_type, condition=condition,
            attack_variant=variant or "", payload_size=payload_size, n_devices=n_devices,
            n_packets=len(recs), block_pos=block_pos, wall_s=wall,
            cpu_percent_proc=(c1 - c0) / wall * 100 if wall > 0 else 0.0,
            rss_mean_mb=rss_mean, rss_peak_mb=rss_peak)))
        for r in recs:
            self.packets.write(asdict(r))
        mean = lambda xs: sum(xs) / len(xs)
        print(f"      {name:<14} (urutan {block_pos}) n={len(recs):<5} "
              f"enc={mean([r.enc_ms for r in recs]):7.3f} ms  dec={mean([r.dec_ms for r in recs]):7.3f} ms  "
              f"rtt={mean([r.rtt_ms for r in recs]):7.2f} ms  diterima={sum(r.accepted for r in recs)}/{len(recs)}")
        return recs

    def run_config(self, scenario, channel_type, payload_size, n_devices, reps,
                   condition="normal", variant=None):
        for pos, name in enumerate(self.order(), 1):
            self.run_block(name, pos, scenario, channel_type, payload_size, n_devices, reps,
                           condition, variant)

    # -- Fase 2 -------------------------------------------------------------
    def warmup(self):
        n = self.args.warmup
        print(f"[FASE 2] Pemanasan: {n} paket per algoritma per kanal (dibuang)...")
        for name in self.algos:
            for ch in CHANNELS:
                self.run_block(name, 0, "warmup", ch, BASELINE_PAYLOAD, 1, n, record=False)
            c, key = self.ciphers[name], self.keys[name]
            for i in range(max(10, n * 4)):          # pemanasan kripto murni
                pt = payload_for(self.seed, BASELINE_PAYLOAD, 0, i)
                nonce = c.generate_nonce()
                c.decrypt(key, nonce, c.encrypt(key, nonce, pt, b"warmup"), b"warmup")
        print("[FASE 2] Selesai.")

    # -- Fase 3 -------------------------------------------------------------
    def scenario_S0(self):
        iters = self.args.crypto_iters
        print(f"[S0] Kripto murni (tanpa kanal): {iters} iterasi per algoritma per ukuran payload...")
        for size in PAYLOAD_SIZES_S2:
            print(f"    payload {size} B")
            for pos, name in enumerate(self.order(), 1):
                c, key = self.ciphers[name], self.keys[name]
                payloads = [payload_for(self.seed, size, 0, i) for i in range(iters)]
                nonces = [c.generate_nonce() for _ in range(iters)]
                rows = []
                gc.collect()
                gc.disable()                     # hindari jeda GC di dalam pengukuran
                try:
                    for i in range(iters):
                        t = time.perf_counter_ns()
                        ct = c.encrypt(key, nonces[i], payloads[i], b"s0-device")
                        t_enc = time.perf_counter_ns() - t
                        t = time.perf_counter_ns()
                        pt = c.decrypt(key, nonces[i], ct, b"s0-device")
                        t_dec = time.perf_counter_ns() - t
                        rows.append((i, t_enc / 1e3, t_dec / 1e3, len(ct), pt == payloads[i]))
                finally:
                    gc.enable()
                for i, e, d, n, ok in rows:
                    self.crypto_rows.write(dict(algorithm=name, payload_size=size, iteration=i,
                                                block_pos=pos, enc_us=e, dec_us=d, ct_bytes=n,
                                                roundtrip_ok=ok))
                es = sorted(r[1] for r in rows)
                print(f"      {name:<14} (urutan {pos}) enc median={es[len(es)//2]:9.1f} us  "
                      f"dec median={sorted(r[2] for r in rows)[len(rows)//2]:9.1f} us")

    def scenario_S1(self):
        reps = self.args.repetitions
        print(f"[S1] Baseline: payload {BASELINE_PAYLOAD} B, 1 perangkat, {reps} pengulangan...")
        for ch in CHANNELS:
            print(f"    {ch}")
            self.run_config("S1", ch, BASELINE_PAYLOAD, 1, reps)

    def scenario_S2(self):
        reps = self.args.repetitions
        print(f"[S2] Variasi payload {PAYLOAD_SIZES_S2} B ({reps} pengulangan)...")
        for ch in CHANNELS:
            for size in PAYLOAD_SIZES_S2:
                print(f"    {ch} payload={size} B")
                self.run_config("S2", ch, size, 1, reps)

    def scenario_S3(self):
        reps = self.args.repetitions
        print(f"[S3] Variasi konkurensi {self.args.concurrency} perangkat "
              f"(tiap perangkat {reps} paket)...")
        for ch in CHANNELS:
            for n in self.args.concurrency:
                print(f"    {ch} perangkat={n}")
                self.run_config("S3", ch, BASELINE_PAYLOAD, n, reps)

    # -- Fase 4 -------------------------------------------------------------
    def scenario_S4(self):
        reps = self.args.repetitions
        print(f"[S4] Normal vs tampered {ATTACK_VARIANTS} ({reps} pengulangan per kondisi)...")
        for ch in CHANNELS:
            print(f"    {ch} normal")
            self.run_config("S4", ch, BASELINE_PAYLOAD, 1, reps)
            for v in ATTACK_VARIANTS:
                print(f"    {ch} tampered/{v}")
                self.run_config("S4", ch, BASELINE_PAYLOAD, 1, reps, condition="tampered", variant=v)

    def close(self):
        self.monitor.stop()
        for s in (self.packets, self.blocks, self.crypto_rows):
            s.close()
        self.db.commit()
        self.db.close()


def write_metadata(args, status, ciphers, elapsed=None):
    meta = {
        "program": "benchmark-lwc (ASCON-128 vs TinyJAMBU-128, simulasi Python)",
        "waktu_mulai": time.strftime("%Y-%m-%d %H:%M:%S"),
        "durasi_detik": elapsed,
        "argumen": vars(args),
        "sistem": {
            "python": sys.version, "implementasi": platform.python_implementation(),
            "platform": platform.platform(), "prosesor": platform.processor(),
            "jumlah_cpu": os.cpu_count(),
            "psutil": getattr(psutil, "__version__", None),
            "perf_counter": str(time.get_clock_info("perf_counter")),
        },
        "cipher": {n: ciphers[n].describe() for n in ciphers},
        "validasi": status,
        "model_kanal": {"UART": UART_PARAMS, "MQTT": MQTT_PARAMS, "broker": BROKER_PARAMS,
                        "catatan": "Latensi kanal adalah MODEL (time.sleep), bukan pengukuran perangkat/jaringan nyata."},
        "batasan": [
            "Simulasi Python pada PC, bukan firmware pada ESP32-S3 / mikrokontroler.",
            "Pengirim dan penerima berjalan sebagai thread dalam satu proses (ada pengaruh GIL).",
            "CPU% dan RSS adalah milik seluruh proses Python, bukan per perangkat.",
            "Payload sensor sintetis.",
            "Hasil TinyJAMBU belum boleh diklaim standar bila KAT resmi belum lolos.",
        ],
    }
    with open(os.path.join(args.out, "run_metadata.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2, ensure_ascii=False, default=str)


def parse_args():
    ap = argparse.ArgumentParser(description="Benchmark gabungan ASCON-128 vs TinyJAMBU-128")
    ap.add_argument("--scenario", default="ALL", choices=["ALL", "S0", "S1", "S2", "S3", "S4"])
    ap.add_argument("--algorithms", nargs="+", default=crypto_utils.ALGORITHMS,
                    choices=crypto_utils.ALGORITHMS)
    ap.add_argument("--repetitions", type=int, default=31, help="pengulangan per konfigurasi (default 31)")
    ap.add_argument("--warmup", type=int, default=5, help="paket pemanasan per algoritma per kanal")
    ap.add_argument("--crypto-iters", type=int, default=300, help="iterasi S0 per algoritma per ukuran")
    ap.add_argument("--seed", type=int, default=2026, help="seed payload/jitter/urutan blok")
    ap.add_argument("--out", default=os.path.join(BASE_DIR, "results"))
    ap.add_argument("--db", default=os.path.join(BASE_DIR, "data", "log.sqlite"))
    ap.add_argument("--require-kat", action="store_true",
                    help="berhenti bila KAT resmi tidak ada/gagal (disarankan untuk data skripsi)")
    ap.add_argument("--quick", action="store_true", help="uji cepat: 5 pengulangan, S3 hanya 1 & 10")
    args = ap.parse_args()
    args.concurrency = CONCURRENCY_S3
    if args.quick:
        args.repetitions, args.warmup, args.crypto_iters = 5, 2, 50
        args.concurrency = [1, 10]
    return args


def main():
    args = parse_args()
    t_start = time.time()
    status = validate_ciphers(args.algorithms, args.require_kat)
    bench = Bench(args, status)
    write_metadata(args, status, bench.ciphers)
    print(f"[FASE 1] Selesai. Algoritma: {args.algorithms} | seed={args.seed} | "
          f"psutil={'ada' if psutil else 'TIDAK ADA (RSS tidak tercatat)'}")
    try:
        bench.warmup()
        print("[FASE 3] Pengujian performa...")
        run = lambda s: args.scenario in ("ALL", s)
        if run("S0"): bench.scenario_S0()
        if run("S1"): bench.scenario_S1()
        if run("S2"): bench.scenario_S2()
        if run("S3"): bench.scenario_S3()
        if run("S4"):
            print("[FASE 4] Pengujian keamanan...")
            bench.scenario_S4()
    finally:
        bench.close()
    elapsed = time.time() - t_start
    write_metadata(args, status, bench.ciphers, elapsed)
    print(f"\n[SELESAI] {elapsed:.1f} detik. Hasil mentah di: {args.out}")
    if bench.timeouts:
        print(f"[PERINGATAN] {bench.timeouts} paket TIMEOUT (tidak ada balasan 5 detik) - periksa beban mesin.")
    print("[FASE 5] Jalankan: python analyze.py")


if __name__ == "__main__":
    main()
