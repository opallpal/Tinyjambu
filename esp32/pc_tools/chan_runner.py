"""chan_runner.py - sisi laptop untuk perintah CHAN (uji kanal UART atau MQTT).

Peran laptop:
  1. Membalas ACK "A,<seq>" SEGERA setelah baris paket "D,..." diterima (tidak menunggu dekripsi),
     sehingga waktu dekripsi Python tidak masuk ke RTT yang diukur ESP32.
  2. Menyimpan baris "C,..." (siklus enkripsi mentah, RTT us, status) ke channel_results_<kanal>.csv.
  3. Memverifikasi SETIAP paket: didekripsi di thread terpisah dengan crypto_utils.py (referensi Python) dan dibandingkan
     dengan plaintext yang seharusnya (rangkaian rekaman BME280 yang direkam firmware). Hasilnya di
     channel_verifikasi_<kanal>.csv.
"""
import csv
import os
import queue
import threading
import time

from crypto_utils import get_cipher


def _bme_payload(bme, size, op):
    """Plaintext CHAN = size/16 rekaman BME280 berurutan mulai indeks op (mod 100); sama dengan fill_bme_payload di firmware."""
    parts = [bme.get((op + k) % 100) for k in range(size // 16)]
    return None if any(p is None for p in parts) else b"".join(parts)


def run_chan(link, out_dir, channel, trials, ops, key, ad, n_algs, idle_timeout=60.0):
    """Jalankan CHAN lewat `link` dan kembalikan ringkasan (dict). `channel` = 'UART' | 'MQTT'."""
    tag = channel.lower()
    res_path = os.path.join(out_dir, f"channel_results_{tag}.csv")
    ver_path = os.path.join(out_dir, f"channel_verifikasi_{tag}.csv")
    bme_path = os.path.join(out_dir, f"bme_records_chan_{tag}.csv")
    n_blocks = trials * 3 * n_algs

    res_fh = open(res_path, "w", newline="", encoding="utf-8")
    res_w = csv.writer(res_fh)
    res_w.writerow(["trial", "block_pos", "algorithm", "payload_type", "payload_size", "op", "enc_cycles", "rtt_us",
                    "status"])
    bme = {}                          # indeks -> 16 B payload BME280 yang direkam firmware untuk CHAN ini
    meta = {}
    cur = {}                          # blok yang sedang dikirim firmware (dari baris B)
    pending = []                      # paket blok berjalan: (alg, ptype, size, op, nonce+ct hex)
    rows_in_block = [0]
    incomplete, status_count = [], {0: 0, 1: 0, 2: 0}
    blocks_done = [0]
    t0 = time.time()

    # ---- verifikasi di thread terpisah
    vq: "queue.Queue" = queue.Queue()
    vstat = {}                        # (alg, ptype) -> [diperiksa, gagal]
    vfail_examples = []

    def worker():
        while True:
            item = vq.get()
            if item is None:
                return
            trial, alg, ptype, size, pkts = item
            ciph = get_cipher(alg)
            st = vstat.setdefault((alg, ptype), [0, 0])
            for op, hx in pkts:
                raw = bytes.fromhex(hx)
                nonce, ct = raw[:ciph.nonce_len], raw[ciph.nonce_len:]
                expect = _bme_payload(bme, size, op)
                pt = ciph.decrypt(key, nonce, ct, ad)
                st[0] += 1
                if pt is None or expect is None or pt != expect:
                    st[1] += 1
                    if len(vfail_examples) < 10:
                        vfail_examples.append({"trial": trial, "algorithm": alg, "payload_type": ptype, "op": op})

    wt = threading.Thread(target=worker, daemon=True)
    wt.start()

    def close_block():
        if cur and rows_in_block[0] != ops:
            incomplete.append({k: cur[k] for k in ("trial", "pos", "alg", "ptype")} | {"baris": rows_in_block[0]})

    def on_line(ln):
        if ln.startswith("D,"):
            # ACK sekecepat mungkin: hanya ambil nomor urut, tanpa parsing lain.
            seq_end = ln.index(",", 2)
            link.write_line("A," + ln[2:seq_end])
            f = ln.split(",", 7)
            if int(f[6]) >= 0:        # op < 0 = pemanasan, tidak diverifikasi
                pending.append((int(f[6]), f[7]))
            return
        if ln.startswith("C,") and cur:
            _, op, ec, rtt, st = ln.split(",")
            res_w.writerow([cur["trial"], cur["pos"], cur["alg"], cur["ptype"], cur["size"], int(op), int(ec),
                            int(rtt), int(st)])
            status_count[int(st)] = status_count.get(int(st), 0) + 1
            rows_in_block[0] += 1
        elif ln.startswith("B,"):
            close_block()
            _, t, pos, alg, ptype, size, to = ln.split(",")
            cur.update(trial=int(t), pos=int(pos), alg=alg, ptype=ptype, size=int(size), timeouts=int(to))
            rows_in_block[0] = 0
            vq.put((int(t), alg, ptype, int(size), list(pending)))
            pending.clear()
            blocks_done[0] += 1
            if blocks_done[0] % 8 == 0 or blocks_done[0] == n_blocks:
                el = time.time() - t0
                print(f"\r      [{channel}] blok {blocks_done[0]}/{n_blocks}  percobaan {t}/{trials}  {el / 60:.1f} mnt  "
                      f"timeout {status_count[1]}  putus {status_count[2]}   ", end="", flush=True)
        elif ln.startswith("#BMEREC"):
            _, idx, hx = ln.split()
            bme[int(idx)] = bytes.fromhex(hx)
        elif ln.startswith("#CHAN_BEGIN") or ln.startswith("#CHAN c0"):
            for tok in ln.split()[1:]:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    meta[k] = v

    try:
        lines = link.command(f"CHAN {trials} {ops}", lambda l: l.startswith("#CHAN_END"), idle_timeout, on_line)
    finally:
        res_fh.close()
    close_block()
    print()
    vq.put(None)
    wt.join()

    end = lines[-1]
    fw_failures = int(end.split("failures=")[1].split()[0])
    tx_drop = int(end.split("tx_drop=")[1].split()[0]) if "tx_drop=" in end else 0

    with open(ver_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["algorithm", "payload_type", "diperiksa_di_pc", "gagal_dekripsi_atau_beda_plaintext"])
        for (alg, ptype), (n, bad) in sorted(vstat.items()):
            w.writerow([alg, ptype, n, bad])
    with open(bme_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["index", "payload_hex"])
        for i in sorted(bme):
            w.writerow([i, bme[i].hex().upper()])

    checked = sum(v[0] for v in vstat.values())
    pc_bad = sum(v[1] for v in vstat.values())
    summary = {
        "channel": channel, "meta": meta, "baris_hasil": sum(status_count.values()), "status": {
            "ok": status_count[0], "timeout": status_count[1], "tautan_putus": status_count[2]},
        "firmware_failures": fw_failures, "mqtt_tx_drop": tx_drop,
        "blok_tidak_lengkap": incomplete, "pc_diperiksa": checked, "pc_gagal": pc_bad,
        "contoh_gagal_pc": vfail_examples, "berkas": [os.path.basename(p) for p in (res_path, ver_path, bme_path)],
    }
    print(f"      {summary['baris_hasil']} baris -> {os.path.basename(res_path)}; ok {status_count[0]}, "
          f"timeout {status_count[1]}, tautan putus {status_count[2]}")
    print(f"      verifikasi di PC: {checked - pc_bad}/{checked} paket terdekripsi dan plaintext sesuai"
          f"{'' if not pc_bad else '  <-- ADA YANG GAGAL, lihat ' + os.path.basename(ver_path)}")
    if incomplete or tx_drop:
        print(f"      PERINGATAN: {len(incomplete)} blok tidak lengkap, mqtt_tx_drop={tx_drop}. Data blok itu tidak valid.")
    return summary
