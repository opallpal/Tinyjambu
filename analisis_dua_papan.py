"""analisis_dua_papan.py - analisis benchmark ASCON (papan A) vs TinyJAMBU (papan B) dari DUA folder hasil terpisah.

    python analisis_dua_papan.py --ascon results_uart_ascon --tinyjambu results_uart_tinyjambu

Masukan di tiap folder (dari esp32_logger.py): crypto_only_results.csv, run_metadata.json, bme_records*.csv,
dan (opsional) channel_results_uart.csv, memori_per_algoritma.csv.
Keluaran: analisis_dua_papan/*.csv, *.png, ringkasan.md  (di folder tempat perintah dijalankan, atau --out).

Perbedaan penting dari analisis_proposal.py: karena kedua algoritma berjalan di DUA papan berbeda dan bersamaan,
percobaan ke-k di papan A TIDAK berpasangan dengan percobaan ke-k di papan B. Maka uji bedanya INDEPENDEN:
  Shapiro-Wilk pada median 31 percobaan tiap algoritma; keduanya normal -> uji-t Welch, selain itu Mann-Whitney U (dua sisi).
  Koreksi Holm per keluarga uji (alpha 0,05): keluarga waktu kripto (3 payload x enkripsi/dekripsi) dan keluarga RTT.
  Besar selisih = median selisih median-percobaan (TinyJAMBU - ASCON) dengan selang 95% bootstrap (10.000 ulangan, benih 2026).
Rumus waktu: t = (dC - C0) / f dengan C0 dan f MILIK PAPAN MASING-MASING (terukur di run_metadata.json tiap folder).
Nilai ekstrem (> 3 x median blok) hanya ditandai dan dihitung, tidak dibuang.
Keterbatasan desain: perbedaan algoritma TERCAMPUR dengan perbedaan papan (chip, kristal, jalur daya). Lihat ringkasan.md.
"""
import argparse
import csv
import json
import os
import struct

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from scipy import stats  # noqa: E402

A, B = "ASCON-AEAD128", "TinyJAMBU-128"
PARAM = {A: {"nonce": 16, "tag": 16}, B: {"nonce": 12, "tag": 8}}
SIZES = {"BME16": 16, "BME64": 64, "BME256": 256}
OPS = {"enc": "enkripsi", "dec": "dekripsi"}
COLOR = {A: "#257de0", B: "#f47230"}
MARK = {A: "o", B: "s"}
ALPHA, SEED = 0.05, 2026


def md(df, nd=3):
    if not len(df):
        return "(tidak ada data)"
    d = df.copy()
    for c in d.columns:
        if pd.api.types.is_float_dtype(d[c]):
            d[c] = d[c].map(lambda v: f"{v:.{nd}f}" if np.isfinite(v) else "-")
    head = "| " + " | ".join(map(str, d.columns)) + " |"
    sep = "|" + "|".join("---" for _ in d.columns) + "|"
    return "\n".join([head, sep] + ["| " + " | ".join(map(str, r)) + " |" for r in d.itertuples(index=False)])


def holm(p):
    p = np.asarray(p, float)
    order = np.argsort(p)
    adj, run = np.empty_like(p), 0.0
    for rank, i in enumerate(order):
        run = max(run, (len(p) - rank) * p[i])
        adj[i] = min(1.0, run)
    return adj


def boot_diff_median(a, b, n_boot=10000):
    """Selang 95% bootstrap untuk median(b) - median(a), sampel independen."""
    rng = np.random.default_rng(SEED)
    ia = rng.integers(0, len(a), size=(n_boot, len(a)))
    ib = rng.integers(0, len(b), size=(n_boot, len(b)))
    d = np.median(b[ib], axis=1) - np.median(a[ia], axis=1)
    return np.percentile(d, 2.5), np.percentile(d, 97.5)


def indep_stats(a, b):
    """a = median per percobaan ASCON, b = TinyJAMBU (independen)."""
    sa = stats.shapiro(a).pvalue if np.ptp(a) > 0 else 0.0
    sb = stats.shapiro(b).pvalue if np.ptp(b) > 0 else 0.0
    if sa >= ALPHA and sb >= ALPHA:
        uji, p = "t Welch", stats.ttest_ind(b, a, equal_var=False).pvalue
    else:
        uji, p = "Mann-Whitney U", stats.mannwhitneyu(b, a, alternative="two-sided").pvalue
    lo, hi = boot_diff_median(a, b)
    R = b.mean() / a.mean()
    return dict(R=R, perubahan_pct=(R - 1) * 100, median_selisih=np.median(b) - np.median(a),
                ci95_bawah=lo, ci95_atas=hi, shapiro_p_ASCON=sa, shapiro_p_TinyJAMBU=sb, uji=uji, p=p)


def load_board(folder, expect_alg):
    meta = json.load(open(os.path.join(folder, "run_metadata.json"), encoding="utf-8"))
    bench, info = meta.get("bench", {}), meta.get("perangkat", {})
    c0 = float(bench.get("c0_median_cycles", info.get("c0_median_cycles", 0)))
    mhz = float(bench.get("cpu_mhz_measured", info.get("cpu_mhz_measured", 240)))
    df = pd.read_csv(os.path.join(folder, "crypto_only_results.csv"))
    algs = set(df["algorithm"].unique())
    if algs != {expect_alg}:
        raise SystemExit(f"{folder}: berisi algoritma {sorted(algs)}, seharusnya hanya {expect_alg}. Cek urutan argumen.")
    if not df["dec_ok"].all():
        raise SystemExit(f"{folder}: {(~df['dec_ok'].astype(bool)).sum()} operasi dekripsi gagal. Data TIDAK valid.")
    rows = []
    for op in OPS:
        x = df[["trial", "algorithm", "payload_type", "payload_size"]].copy()
        x["operasi"], x["cycles"] = op, df[f"{op}_cycles"] - c0
        x["t_us"] = x["cycles"] / mhz
        rows.append(x)
    d = pd.concat(rows, ignore_index=True)
    med = d.groupby(["trial", "payload_type", "operasi"])["cycles"].transform("median")
    d["ekstrem"] = d["cycles"] > 3 * med
    return d, meta, c0, mhz


def load_channel(folder, expect_alg):
    f = os.path.join(folder, "channel_results_uart.csv")
    if not os.path.isfile(f):
        return None
    meta = json.load(open(os.path.join(folder, "run_metadata.json"), encoding="utf-8"))
    cm = (meta.get("uji_kanal") or {}).get("meta", {})
    c0, mhz = float(cm.get("c0_median_cycles", 0)), float(cm.get("cpu_mhz_measured", 240))
    df = pd.read_csv(f)
    if set(df["algorithm"].unique()) != {expect_alg}:
        raise SystemExit(f"{folder}: channel_results_uart.csv bukan hanya {expect_alg}.")
    df["enc_us"] = (df["enc_cycles"] - c0) / mhz
    return df


def bme_validity(folder):
    """Hitung bacaan BME280 di luar rentang fisik pada bme_records*.csv (RH < 0,5 % dianggap rusak)."""
    out = []
    for name in ("bme_records.csv", "bme_records_chan_uart.csv"):
        p = os.path.join(folder, name)
        if not os.path.isfile(p):
            continue
        n = bad = 0
        for r in csv.DictReader(open(p, encoding="utf-8")):
            b = bytes.fromhex(r["payload_hex"])
            if len(b) != 16:
                continue
            _s, t, h, pa = struct.unpack("<IiII", b)
            n += 1
            bad += not (-4000 <= t <= 8500 and 50 <= h <= 10000 and 30000 <= pa <= 110000)
        out.append((name, n, bad))
    return out


def per_trial(d):
    return (d.groupby(["trial", "algorithm", "payload_type", "payload_size", "operasi"])["t_us"].median()
             .rename("median_us").reset_index())


def descriptive(d):
    rows = []
    for (alg, pt, op), g in d.groupby(["algorithm", "payload_type", "operasi"], sort=False):
        n, t, c = int(g["payload_size"].iloc[0]), g["t_us"], g["cycles"]
        rows.append(dict(algoritma=alg, payload=pt, ukuran_B=n, operasi=OPS[op], N=len(t), median_us=t.median(),
                         rata2_us=t.mean(), sd_us=t.std(ddof=1), min_us=t.min(), maks_us=t.max(),
                         siklus_per_byte=c.median() / n, throughput_bps=8 * n / (t.median() / 1e6),
                         ekstrem_n=int(g["ekstrem"].sum())))
    return pd.DataFrame(rows)


def bench_tests(pt):
    rows = []
    for ptype in SIZES:
        for op in OPS:
            g = pt[(pt.payload_type == ptype) & (pt.operasi == op)]
            a = g[g.algorithm == A]["median_us"].to_numpy()
            b = g[g.algorithm == B]["median_us"].to_numpy()
            if len(a) < 3 or len(b) < 3:
                continue
            rows.append(dict(payload=ptype, operasi=OPS[op], n_ASCON=len(a), n_TinyJAMBU=len(b),
                             rata2_median_ASCON_us=a.mean(), rata2_median_TinyJAMBU_us=b.mean(), **indep_stats(a, b)))
    r = pd.DataFrame(rows)
    if len(r):
        r["p_holm"] = holm(r["p"])
        r["signifikan_holm_0_05"] = r["p_holm"] < ALPHA
    return r


def regression(pt):
    rows = []
    for (alg, op), g in pt.groupby(["algorithm", "operasi"]):
        x, y = g["payload_size"].to_numpy(float), g["median_us"].to_numpy(float)
        r = stats.linregress(x, y)
        tc = stats.t.ppf(0.975, len(x) - 2)
        rows.append(dict(algoritma=alg, operasi=op, n_titik=len(x), a_us=r.intercept, a_ci95=tc * r.intercept_stderr,
                         b_us_per_byte=r.slope, b_ci95=tc * r.stderr, R2=r.rvalue ** 2))
    return pd.DataFrame(rows)


def overhead():
    return pd.DataFrame([dict(algoritma=a, ukuran_plaintext_B=n, nonce_B=p["nonce"], tag_B=p["tag"],
                              paket_B=n + p["nonce"] + p["tag"], overhead_pct=(p["nonce"] + p["tag"]) / n * 100)
                         for a, p in PARAM.items() for n in SIZES.values()])


def style(ax):
    ax.grid(axis="y", color="#e6e6e6", linewidth=0.8)
    ax.spines[["top", "right"]].set_visible(False)
    ax.set_ylim(bottom=0)


def fig_time(desc, out, tag):
    fig, axes = plt.subplots(1, 2, figsize=(10, 4), sharey=True)
    for ax, op in zip(axes, OPS.values()):
        for alg in (A, B):
            g = desc[(desc.algoritma == alg) & (desc.operasi == op)].sort_values("ukuran_B")
            ax.plot(g.ukuran_B, g.median_us, color=COLOR[alg], marker=MARK[alg], markersize=8, linewidth=2, label=alg)
        ax.set_title(f"Waktu {op} (median)", fontsize=11)
        ax.set_xlabel("Ukuran payload (byte)")
        ax.set_xticks(list(SIZES.values()))
        style(ax)
    axes[0].set_ylabel("Waktu per operasi (µs)")
    axes[0].legend(frameon=False)
    fig.suptitle("ASCON-AEAD128 (papan A) vs TinyJAMBU-128 (papan B), payload BME280" + tag, fontsize=12)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig_waktu_vs_payload.png"), dpi=200)
    plt.close(fig)


def fig_trials(pt, out, tag):
    fig, axes = plt.subplots(1, 3, figsize=(12, 3.6))
    enc = pt[pt.operasi == "enc"]
    for ax, ptype in zip(axes, SIZES):
        for alg in (A, B):
            g = enc[(enc.payload_type == ptype) & (enc.algorithm == alg)].sort_values("trial")
            ax.plot(g.trial, g.median_us, color=COLOR[alg], marker=MARK[alg], markersize=4, linewidth=1.5, label=alg)
        ax.set_title(ptype, fontsize=10)
        ax.set_xlabel("Percobaan ke-")
        style(ax)
    axes[0].set_ylabel("Median waktu enkripsi (µs)")
    axes[0].legend(frameon=False, fontsize=8)
    fig.suptitle("Kestabilan antar-percobaan (median enkripsi tiap percobaan)" + tag, fontsize=11)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig_median_per_percobaan.png"), dpi=200)
    plt.close(fig)


def channel_part(ca, cb, out, tag):
    frames = [c for c in (ca, cb) if c is not None]
    if len(frames) < 2:
        return None, None, None
    allc = pd.concat(frames, ignore_index=True)
    ok = allc[allc["status"] == 0]
    rows = []
    for (alg, ptype, size), g in allc.groupby(["algorithm", "payload_type", "payload_size"], sort=False):
        r = ok[(ok.algorithm == alg) & (ok.payload_type == ptype)]["rtt_us"]
        par = PARAM[alg]
        rows.append(dict(algoritma=alg, payload=ptype, ukuran_B=size, N=len(g), timeout=int((g.status == 1).sum()),
                         tautan_putus=int((g.status == 2).sum()), paket_B=par["nonce"] + size + par["tag"],
                         rtt_median_us=r.median(), rtt_rata2_us=r.mean(), rtt_sd_us=r.std(ddof=1), rtt_maks_us=r.max()))
    desc = pd.DataFrame(rows)
    pt = (ok.groupby(["algorithm", "payload_type", "payload_size", "trial"])["rtt_us"].median()
            .rename("rtt_median_us").reset_index())
    trows = []
    for ptype in SIZES:
        g = pt[pt.payload_type == ptype]
        a = g[g.algorithm == A]["rtt_median_us"].to_numpy()
        b = g[g.algorithm == B]["rtt_median_us"].to_numpy()
        if len(a) >= 3 and len(b) >= 3:
            trows.append(dict(kanal="UART", payload=ptype, n_ASCON=len(a), n_TinyJAMBU=len(b),
                              rata2_median_ASCON_us=a.mean(), rata2_median_TinyJAMBU_us=b.mean(), **indep_stats(a, b)))
    tests = pd.DataFrame(trows)
    if len(tests):
        tests["p_holm"] = holm(tests["p"])
        tests["signifikan_holm_0_05"] = tests["p_holm"] < ALPHA
    fig, ax = plt.subplots(figsize=(5.2, 3.8))
    for alg in (A, B):
        m = pt[pt.algorithm == alg].groupby("payload_size")["rtt_median_us"].agg(["mean", "std"]).reset_index()
        ax.errorbar(m["payload_size"], m["mean"] / 1000, yerr=m["std"] / 1000, color=COLOR[alg], marker=MARK[alg],
                    capsize=3, label=alg)
    ax.set_xscale("log", base=2)
    ax.set_xticks(list(SIZES.values()))
    ax.set_xticklabels([str(v) for v in SIZES.values()])
    ax.set_xlabel("Ukuran payload (byte)")
    ax.set_ylabel("RTT kirim-ACK (ms)")
    ax.set_title("Kanal UART" + tag, fontsize=9)
    ax.grid(alpha=0.3)
    ax.legend()
    fig.suptitle("RTT (rata-rata median per percobaan ± SD antar-percobaan)", fontsize=9)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig_kanal_rtt_vs_payload.png"), dpi=200)
    plt.close(fig)
    return desc, pt, tests


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ascon", required=True, help="folder hasil papan A (ASCON)")
    ap.add_argument("--tinyjambu", required=True, help="folder hasil papan B (TinyJAMBU)")
    ap.add_argument("--out", default="analisis_dua_papan")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    da, ma, c0a, fa = load_board(a.ascon, A)
    db, mb, c0b, fb = load_board(a.tinyjambu, B)
    d = pd.concat([da, db], ignore_index=True)
    stub = any(m.get("jenis_data") != "esp32" for m in (ma, mb))
    tag = "  [DATA STUB PC, BUKAN ESP32]" if stub else ""

    desc, pt, tests, reg, ovh = descriptive(d), per_trial(d), None, None, overhead()
    tests, reg = bench_tests(pt), regression(pt)
    for name, df in (("tabel_deskriptif", desc), ("tabel_median_per_percobaan", pt), ("tabel_uji_independen", tests),
                     ("tabel_regresi_biaya", reg), ("tabel_overhead", ovh)):
        df.to_csv(os.path.join(a.out, name + ".csv"), index=False)
    fig_time(desc, a.out, tag)
    fig_trials(pt, a.out, tag)

    cdesc, cpt, ctests = channel_part(load_channel(a.ascon, A), load_channel(a.tinyjambu, B), a.out, tag)
    if cdesc is not None:
        cdesc.to_csv(os.path.join(a.out, "tabel_kanal_deskriptif.csv"), index=False)
        cpt.to_csv(os.path.join(a.out, "tabel_kanal_median_per_percobaan.csv"), index=False)
        ctests.to_csv(os.path.join(a.out, "tabel_kanal_uji_independen.csv"), index=False)

    val = [f"- {lab} {nm}: {n} bacaan, {bad} di luar rentang fisik" for lab, fo in (("Papan A", a.ascon), ("Papan B", a.tinyjambu))
           for nm, n, bad in bme_validity(fo)]
    n_tr = {A: da["trial"].nunique(), B: db["trial"].nunique()}
    n_op = int(d.groupby(["trial", "algorithm", "payload_type", "operasi"]).size().max())
    lines = [
        "# Ringkasan analisis dua papan: ASCON (papan A) vs TinyJAMBU (papan B)", "",
        *(["**PERINGATAN: data dari firmware di PC (stub), BUKAN ESP32. Jangan dipakai di skripsi.**", ""] if stub else []),
        f"- Percobaan: ASCON {n_tr[A]}, TinyJAMBU {n_tr[B]}, masing-masing {n_op} operasi per kombinasi",
        f"- Papan A: f = {fa:.2f} MHz terukur, C0 = {c0a:.0f} siklus | Papan B: f = {fb:.2f} MHz terukur, C0 = {c0b:.0f} siklus",
        f"- Nilai ekstrem (> 3 x median blok), ditandai tidak dibuang: ASCON {int(da['ekstrem'].sum())}, TinyJAMBU {int(db['ekstrem'].sum())}",
        "", "## Validitas payload BME280 (rekaman yang dipakai sebagai plaintext)", "", *val, "",
        "## Statistik deskriptif per kombinasi (semua operasi)", "", md(desc), "",
        "## Uji beda independen waktu kripto (median tiap percobaan, Holm per keluarga)", "", md(tests, 4), "",
        "## Model biaya t(L) = a + b·L (payload BME280 16/64/256 B)", "", md(reg, 5), "",
        "## Overhead ukuran", "", md(ovh, 2), "",
    ]
    if cdesc is not None:
        lines += ["## Uji kanal UART (CHAN): RTT kirim-ACK", "", md(cdesc, 2), "",
                  "### Uji beda independen RTT (Holm)", "", md(ctests, 4), ""]
    lines += [
        "## Batasan interpretasi", "",
        "- Algoritma dan papan berbeda sekaligus: selisih waktu memuat pengaruh algoritma DAN pengaruh unit papan (chip, kristal, "
        "jalur daya). Untuk memisahkan keduanya, jalankan uji pembanding antar-papan (algoritma sama di kedua papan) atau uji silang "
        "(tukar algoritma antar papan).",
        "- R > 1 berarti TinyJAMBU-128 lebih lama dari ASCON-AEAD128. Kecepatan dan overhead bukan ukuran keamanan.",
        "- Selisih RTT sebagian berasal dari ukuran paket (nonce dan tag berbeda), bukan hanya algoritma.",
        "- Tiap papan memakai sensor BME280 sendiri: format dan ukuran payload sama, tetapi nilainya tidak identik antar-papan. "
        "Sensor ikut berbeda bersama papan.",
    ]
    with open(os.path.join(a.out, "ringkasan.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"Selesai -> {a.out}")
    if len(tests):
        print(tests[["payload", "operasi", "R", "perubahan_pct", "uji", "p_holm"]].round(4).to_string(index=False))


if __name__ == "__main__":
    main()
