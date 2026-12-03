"""analisis_proposal.py - analisis data BENCH ESP32-S3 persis mengikuti BAB II proposal (subbab 2.3.8).

    python analisis_proposal.py --results results_esp32

Masukan (dari esp32/pc_tools/esp32_logger.py):
    crypto_only_results.csv   siklus MENTAH per operasi (trial, algoritma, payload, op, enc_cycles, dec_cycles)
    run_metadata.json         C0 (median pengukuran kosong) dan frekuensi CPU terukur
    pipeline_results.csv      (opsional) waktu tiap tahap PIPE
    channel_results_uart.csv  (opsional) uji kanal CHAN: siklus enkripsi mentah + RTT kirim->ACK per paket
    channel_results_mqtt.csv  (opsional) idem, kanal MQTT; metadatanya run_metadata_mqtt.json
    memori_per_algoritma.csv  (opsional) stack/heap per algoritma
Keluaran: <results>/analisis/*.csv, *.png, ringkasan.md

Rumus (nomor sesuai proposal):
    (1) s = sqrt( sum (x_i - x̄)^2 / (N - 1) )                       simpangan baku sampel
    (2) t = (ΔC - C0) / f                                            waktu satu operasi (µs), f = MHz terukur
    (3) Throughput = 8 n / t                                         bit/s, t dalam detik
    (4) Siklus per byte = (ΔC - C0) / n
    (5) R = t̄_TinyJAMBU / t̄_ASCON                                   t̄ = rata-rata median 31 percobaan
    (6) Perubahan (%) = (R - 1) x 100
    (7) Overhead (%) = (|nonce| + |tag|) / n x 100
    Model biaya: t(L) = a + b L, regresi linear pada median tiap percobaan (payload sintetis 16/64/256 B).
Uji beda: median tiap percobaan dipasangkan menurut nomor percobaan (31 pasang per kombinasi). Selisih
(TinyJAMBU - ASCON) diuji normalitasnya dengan Shapiro-Wilk; normal -> uji-t berpasangan, tidak -> Wilcoxon
signed-rank. Nilai p dikoreksi Holm untuk 8 uji (4 payload x enkripsi/dekripsi), α = 0,05. Besar selisih
dilaporkan sebagai median selisih (µs) dengan selang kepercayaan 95% bootstrap (10.000 sampel ulang).
Nilai ekstrem: operasi > 3 x median bloknya ditandai, TIDAK dibuang, jumlahnya dilaporkan.
"""
import argparse
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from scipy import stats  # noqa: E402

A, B = "ASCON-AEAD128", "TinyJAMBU-128"
PARAM = {A: {"nonce": 16, "tag": 16}, B: {"nonce": 12, "tag": 8}}
PTYPES = ["SYN16", "SYN64", "SYN256", "BME16"]
COLOR = {A: "#257de0", B: "#f47230"}          # slot kategori 1-2 palet acuan (lolos uji CVD)
MARK = {A: "o", B: "s"}
OPS = {"enc": "enkripsi", "dec": "dekripsi"}
ALPHA = 0.05
SEED = 2026


def holm(p):
    p = np.asarray(p, float)
    order = np.argsort(p)
    adj = np.empty_like(p)
    run = 0.0
    for rank, i in enumerate(order):
        run = max(run, (len(p) - rank) * p[i])
        adj[i] = min(1.0, run)
    return adj


def boot_ci_median(d, n_boot=10000, seed=SEED):
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(d), size=(n_boot, len(d)))
    meds = np.median(d[idx], axis=1)
    return np.percentile(meds, 2.5), np.percentile(meds, 97.5)


def load(results):
    meta = json.load(open(os.path.join(results, "run_metadata.json"), encoding="utf-8"))
    bench = meta.get("bench", {})
    info = meta.get("perangkat", {})
    c0 = float(bench.get("c0_median_cycles", info.get("c0_median_cycles", 0)))
    mhz = float(bench.get("cpu_mhz_measured", info.get("cpu_mhz_measured", 240)))
    df = pd.read_csv(os.path.join(results, "crypto_only_results.csv"))
    if not df["dec_ok"].all():
        raise SystemExit(f"{(~df['dec_ok'].astype(bool)).sum()} operasi dekripsi gagal: data TIDAK valid, cari penyebabnya dulu.")
    long = []
    for op in OPS:
        x = df[["trial", "block_pos", "algorithm", "payload_type", "payload_size", "op"]].copy()
        x["operasi"] = op
        x["cycles"] = df[f"{op}_cycles"] - c0                       # ΔC - C0
        x["t_us"] = x["cycles"] / mhz                               # rumus (2)
        long.append(x)
    d = pd.concat(long, ignore_index=True)
    blk_med = d.groupby(["trial", "algorithm", "payload_type", "operasi"])["cycles"].transform("median")
    d["ekstrem"] = d["cycles"] > 3 * blk_med
    return d, meta, c0, mhz


def descriptive(d):
    rows = []
    for (alg, pt, op), g in d.groupby(["algorithm", "payload_type", "operasi"], sort=False):
        n = int(g["payload_size"].iloc[0])
        t, c = g["t_us"], g["cycles"]
        med = t.median()
        rows.append(dict(algoritma=alg, payload=pt, ukuran_B=n, operasi=OPS[op], N=len(t),
                         median_us=med, rata2_us=t.mean(), sd_us=t.std(ddof=1),               # rumus (1)
                         min_us=t.min(), maks_us=t.max(), median_siklus=c.median(),
                         siklus_per_byte=c.median() / n,                                     # rumus (4)
                         throughput_bps=8 * n / (med / 1e6),                                 # rumus (3)
                         ekstrem_n=int(g["ekstrem"].sum())))
    return pd.DataFrame(rows)


def per_trial(d):
    return (d.groupby(["trial", "algorithm", "payload_type", "payload_size", "operasi"])["t_us"]
             .median().rename("median_us").reset_index())


def pair_stats(a, b):
    """Uji berpasangan ASCON (a) vs TinyJAMBU (b) pada median tiap percobaan: Shapiro-Wilk atas selisih, lalu uji-t
    berpasangan (normal) atau Wilcoxon signed-rank; R, perubahan %, median selisih + CI95 bootstrap."""
    diff = b - a
    sw_p = stats.shapiro(diff).pvalue if np.ptp(diff) > 0 else 0.0
    if sw_p >= ALPHA:
        uji, p = "t berpasangan", stats.ttest_rel(b, a).pvalue
    else:
        uji, p = "Wilcoxon signed-rank", stats.wilcoxon(b, a).pvalue
    lo, hi = boot_ci_median(diff)
    R = b.mean() / a.mean()                                                              # rumus (5)
    return dict(R=R, perubahan_pct=(R - 1) * 100,                                        # rumus (6)
                median_selisih_us=np.median(diff), ci95_bawah_us=lo, ci95_atas_us=hi,
                shapiro_p=sw_p, uji=uji, p=p)


def paired_tests(pt):
    rows = []
    for ptype in PTYPES:
        for op in OPS:
            g = pt[(pt.payload_type == ptype) & (pt.operasi == op)].pivot(index="trial", columns="algorithm",
                                                                          values="median_us").dropna()
            if A not in g or B not in g or len(g) < 3:
                continue
            a, b = g[A].to_numpy(), g[B].to_numpy()
            st = pair_stats(a, b)
            rows.append(dict(payload=ptype, operasi=OPS[op], n_pasang=len(g),
                             t_rata2_median_ASCON_us=a.mean(), t_rata2_median_TinyJAMBU_us=b.mean(), **st))
    res = pd.DataFrame(rows)
    if len(res):
        res["p_holm"] = holm(res["p"])
        res["signifikan_holm_0_05"] = res["p_holm"] < ALPHA
    return res


def regression(pt):
    rows = []
    syn = pt[pt.payload_type.str.startswith("SYN")]
    for (alg, op), g in syn.groupby(["algorithm", "operasi"]):
        x, y = g["payload_size"].to_numpy(float), g["median_us"].to_numpy(float)
        r = stats.linregress(x, y)
        tc = stats.t.ppf(0.975, len(x) - 2)
        rows.append(dict(algoritma=alg, operasi=OPS[op], n_titik=len(x),
                         a_us=r.intercept, a_ci95=tc * r.intercept_stderr,
                         b_us_per_byte=r.slope, b_ci95=tc * r.stderr, R2=r.rvalue ** 2))
    return pd.DataFrame(rows)


def overhead():
    rows = []
    for alg, p in PARAM.items():
        for n in (16, 64, 256):
            rows.append(dict(algoritma=alg, ukuran_plaintext_B=n, nonce_B=p["nonce"], tag_B=p["tag"],
                             paket_B=n + p["nonce"] + p["tag"],
                             overhead_pct=(p["nonce"] + p["tag"]) / n * 100))                # rumus (7)
    return pd.DataFrame(rows)


def fig_time_vs_payload(desc, out, tag=""):
    syn = desc[desc.payload.str.startswith("SYN")]
    fig, axes = plt.subplots(1, 2, figsize=(10, 4), sharey=True)
    for ax, op in zip(axes, OPS.values()):
        for alg in (A, B):
            g = syn[(syn.algoritma == alg) & (syn.operasi == op)].sort_values("ukuran_B")
            ax.plot(g.ukuran_B, g.median_us, color=COLOR[alg], marker=MARK[alg], markersize=8, linewidth=2, label=alg)
            last = g.iloc[-1]
            ax.annotate(f"{last.median_us:.1f} µs", (last.ukuran_B, last.median_us), textcoords="offset points",
                        xytext=(-6, 8), ha="right", fontsize=9, color="#333333")
        ax.set_title(f"Waktu {op} (median)", fontsize=11)
        ax.set_xlabel("Ukuran payload (byte)")
        ax.set_xticks([16, 64, 256])
        ax.set_ylim(bottom=0)
        ax.grid(axis="y", color="#e6e6e6", linewidth=0.8)
        ax.spines[["top", "right"]].set_visible(False)
    axes[0].set_ylabel("Waktu per operasi (µs)")
    axes[0].legend(frameon=False)
    fig.suptitle("ASCON-AEAD128 vs TinyJAMBU-128 pada ESP32-S3, payload sintetis" + tag, fontsize=12)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig_waktu_vs_payload.png"), dpi=200)
    plt.close(fig)


def fig_per_trial(pt, out, tag=""):
    fig, axes = plt.subplots(1, 4, figsize=(14, 3.6))
    enc = pt[pt.operasi == "enc"]
    for ax, ptype in zip(axes, PTYPES):
        for alg in (A, B):
            g = enc[(enc.payload_type == ptype) & (enc.algorithm == alg)].sort_values("trial")
            ax.plot(g.trial, g.median_us, color=COLOR[alg], marker=MARK[alg], markersize=4, linewidth=1.5, label=alg)
        ax.set_title(ptype, fontsize=10)
        ax.set_xlabel("Percobaan ke-")
        ax.set_ylim(bottom=0)
        ax.grid(axis="y", color="#e6e6e6", linewidth=0.8)
        ax.spines[["top", "right"]].set_visible(False)
    axes[0].set_ylabel("Median waktu enkripsi (µs)")
    axes[0].legend(frameon=False, fontsize=8)
    fig.suptitle("Kestabilan antar-percobaan: median waktu enkripsi tiap percobaan" + tag, fontsize=11)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig_median_per_percobaan.png"), dpi=200)
    plt.close(fig)


def analisis_bench(results, out):
    args = argparse.Namespace(results=results)
    d, meta, c0, mhz = load(args.results)
    desc = descriptive(d)
    pt = per_trial(d)
    tests = paired_tests(pt)
    reg = regression(pt)
    ovh = overhead()
    desc.to_csv(os.path.join(out, "tabel_deskriptif.csv"), index=False)
    pt.to_csv(os.path.join(out, "tabel_median_per_percobaan.csv"), index=False)
    tests.to_csv(os.path.join(out, "tabel_uji_berpasangan.csv"), index=False)
    reg.to_csv(os.path.join(out, "tabel_regresi_biaya.csv"), index=False)
    ovh.to_csv(os.path.join(out, "tabel_overhead.csv"), index=False)
    tag = "" if meta.get("jenis_data") == "esp32" else "  [DATA STUB PC, BUKAN ESP32]"
    fig_time_vs_payload(desc, out, tag)
    fig_per_trial(pt, out, tag)

    extra = []
    pipe = os.path.join(args.results, "pipeline_results.csv")
    if os.path.isfile(pipe):
        p = pd.read_csv(pipe)
        ps = p.groupby("algorithm")[["t_sensor_us", "t_format_us", "t_enc_us", "t_tx_us"]].median()
        ps["n"] = p.groupby("algorithm").size()
        ps["dekripsi_ulang_pc_ok"] = p.groupby("algorithm")["verify_ok_on_pc"].sum()
        ps.to_csv(os.path.join(out, "tabel_pipeline_median.csv"))
        extra.append("## Pipeline (median per tahap, µs)\n\n" + ps.round(2).to_markdown())
    mem = os.path.join(args.results, "memori_per_algoritma.csv")
    if os.path.isfile(mem):
        extra.append("## Memori runtime (perintah MEM)\n\n" + pd.read_csv(mem).to_markdown(index=False))

    kind = meta.get("jenis_data", "?")
    n_trials = d["trial"].nunique()
    n_ops = int(d.groupby(["trial", "algorithm", "payload_type", "operasi"]).size().max())
    lines = [
        "# Ringkasan analisis benchmark (BAB II proposal)",
        "",
        f"- Jenis data: **{kind}**" + ("  \n  **PERINGATAN: data dari firmware di PC (stub), BUKAN ESP32.**" if kind != "esp32" else ""),
        f"- Perangkat: {meta.get('perangkat', {}).get('chip_model')} | f = {mhz:.2f} MHz terukur | C0 = {c0:.0f} siklus (median)",
        f"- Percobaan: {n_trials} x {n_ops} operasi per kombinasi | sumber payload BME: {meta.get('bench', {}).get('bme_src')}",
        f"- Nilai ekstrem (> 3 x median blok): {int(d['ekstrem'].sum())} dari {len(d)} pengukuran (ditandai, tidak dibuang)",
        "",
        "## Statistik deskriptif per kombinasi (semua operasi)",
        "",
        desc.round(3).to_markdown(index=False),
        "",
        "## Uji beda berpasangan (median tiap percobaan, koreksi Holm)",
        "",
        tests.round(4).to_markdown(index=False) if len(tests) else "(butuh >= 3 percobaan dan kedua algoritma)",
        "",
        "## Model biaya t(L) = a + b·L (payload sintetis)",
        "",
        reg.round(5).to_markdown(index=False),
        "",
        "## Overhead ukuran, rumus (7)",
        "",
        ovh.round(2).to_markdown(index=False),
        "",
        *extra,
        "",
        "Catatan: R > 1 berarti TinyJAMBU-128 lebih lama dari ASCON-AEAD128 pada kombinasi itu. Kecepatan dan "
        "overhead bukan ukuran keamanan; algoritma yang lebih cepat atau lebih hemat memori tidak otomatis lebih aman.",
    ]
    with open(os.path.join(out, "ringkasan.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"Selesai -> {out}")
    print(tests[["payload", "operasi", "R", "perubahan_pct", "uji", "p_holm"]].round(4).to_string(index=False)
          if len(tests) else "")


# ------------------------------------------------------------------ uji kanal (CHAN)
CH_META = {"uart": "run_metadata.json", "mqtt": "run_metadata_mqtt.json"}


def load_channel(results, tag):
    f = os.path.join(results, f"channel_results_{tag}.csv")
    if not os.path.isfile(f):
        return None
    meta = json.load(open(os.path.join(results, CH_META[tag]), encoding="utf-8"))
    cm = (meta.get("uji_kanal") or {}).get("meta", {})
    c0, mhz = float(cm.get("c0_median_cycles", 0)), float(cm.get("cpu_mhz_measured", 240))
    df = pd.read_csv(f)
    df["enc_us"] = (df["enc_cycles"] - c0) / mhz                 # rumus (2): enkripsi murni
    df["kanal"] = tag.upper()
    return df, meta, c0, mhz


def channel_analysis(results, out):
    parts, frames, metas = [], [], {}
    for tag in CH_META:
        got = load_channel(results, tag)
        if got:
            frames.append(got[0])
            metas[tag] = got[1]
    if not frames:
        return
    allc = pd.concat(frames, ignore_index=True)
    ok = allc[allc["status"] == 0]
    gk = ["kanal", "algorithm", "payload_type", "payload_size"]
    rows = []
    for key, g in allc.groupby(gk, sort=False):
        o = ok[(ok.kanal == key[0]) & (ok.algorithm == key[1]) & (ok.payload_type == key[2])]
        r = o["rtt_us"]
        par = PARAM[key[1]]
        rows.append(dict(kanal=key[0], algoritma=key[1], payload=key[2], ukuran_B=key[3], N=len(g),
                         timeout=int((g.status == 1).sum()), tautan_putus=int((g.status == 2).sum()),
                         paket_B=par["nonce"] + key[3] + par["tag"], paket_hex_char=2 * (par["nonce"] + key[3] + par["tag"]),
                         rtt_median_us=r.median(), rtt_rata2_us=r.mean(), rtt_sd_us=r.std(ddof=1), rtt_min_us=r.min(),
                         rtt_maks_us=r.max(), enc_median_us=o["enc_us"].median()))
    desc = pd.DataFrame(rows)
    desc.to_csv(os.path.join(out, "tabel_kanal_deskriptif.csv"), index=False)
    pt = (ok.groupby(gk + ["trial"]).agg(rtt_median_us=("rtt_us", "median"), enc_median_us=("enc_us", "median"))
            .reset_index())
    pt.to_csv(os.path.join(out, "tabel_kanal_median_per_percobaan.csv"), index=False)

    trows = []
    for (kn, ptype), g in pt.groupby(["kanal", "payload_type"]):
        w = g.pivot(index="trial", columns="algorithm", values="rtt_median_us").dropna()
        if A in w and B in w and len(w) >= 3:
            a, b = w[A].to_numpy(), w[B].to_numpy()
            trows.append(dict(kanal=kn, payload=ptype, n_pasang=len(w), rtt_rata2_median_ASCON_us=a.mean(),
                              rtt_rata2_median_TinyJAMBU_us=b.mean(), **pair_stats(a, b)))
    tests = pd.DataFrame(trows)
    if len(tests):
        tests["p_holm"] = holm(tests["p"])
        tests["signifikan_holm_0_05"] = tests["p_holm"] < ALPHA
    tests.to_csv(os.path.join(out, "tabel_kanal_uji_berpasangan.csv"), index=False)

    stub = any(m.get("jenis_data") != "esp32" for m in metas.values())
    tag = "  [DATA STUB PC, BUKAN ESP32]" if stub else ""
    kanals = sorted(allc.kanal.unique())
    fig, axs = plt.subplots(1, len(kanals), figsize=(5.2 * len(kanals), 3.8), squeeze=False)
    for ax, kn in zip(axs[0], kanals):
        for alg in (A, B):
            g = pt[(pt.kanal == kn) & (pt.algorithm == alg) & pt.payload_type.str.startswith("SYN")]
            m = g.groupby("payload_size")["rtt_median_us"].agg(["mean", "std"]).reset_index()
            ax.errorbar(m["payload_size"], m["mean"] / 1000, yerr=m["std"] / 1000, color=COLOR[alg], marker=MARK[alg],
                        capsize=3, label=alg)
        ax.set_xscale("log", base=2)
        ax.set_xticks([16, 64, 256])
        ax.set_xticklabels(["16", "64", "256"])
        ax.set_xlabel("Ukuran payload (byte)")
        ax.set_ylabel("RTT kirim-ACK (ms)")
        ax.set_title(f"Kanal {kn}{tag}", fontsize=9)
        ax.grid(alpha=0.3)
        ax.legend()
    fig.suptitle("RTT (rata-rata median per percobaan ± SD antar-percobaan), payload sintetis", fontsize=9)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig_kanal_rtt_vs_payload.png"), dpi=200)
    plt.close(fig)

    ver = []
    for tag_, m in metas.items():
        v = os.path.join(results, f"channel_verifikasi_{tag_}.csv")
        if os.path.isfile(v):
            x = pd.read_csv(v)
            ver.append(f"- {tag_.upper()}: {int(x.iloc[:, 2].sum() - x.iloc[:, 3].sum())}/{int(x.iloc[:, 2].sum())} paket "
                       f"terdekripsi dan plaintext sesuai di PC")
        uk = m.get("uji_kanal") or {}
        if uk.get("blok_tidak_lengkap") or uk.get("mqtt_tx_drop"):
            ver.append(f"- **PERINGATAN {tag_.upper()}**: {len(uk.get('blok_tidak_lengkap', []))} blok tidak lengkap, "
                       f"mqtt_tx_drop={uk.get('mqtt_tx_drop')}")
    md = [
        "# Ringkasan uji kanal (CHAN): enkripsi + kirim + ACK",
        "",
        "RTT = dari mulai kirim sampai ACK dari laptop terbaca, diukur jam ESP32; tidak termasuk enkripsi dan konversi hex. "
        "Selisih RTT antar-algoritma sebagian berasal dari ukuran paket (kolom paket_B), bukan hanya algoritma. "
        "Statistik RTT memakai paket berstatus ok; timeout dan tautan putus dihitung terpisah.",
        "",
        *(["**PERINGATAN: data dari firmware di PC (stub), BUKAN ESP32.**", ""] if stub else []),
        "## Verifikasi dekripsi di PC", "", *ver, "",
        "## Statistik per kombinasi", "", desc.round(2).to_markdown(index=False), "",
        "## Uji beda berpasangan RTT (median tiap percobaan, koreksi Holm)", "",
        tests.round(4).to_markdown(index=False) if len(tests) else "(butuh >= 3 percobaan dan kedua algoritma)", "",
        "Catatan: bandingkan UART dan MQTT secara deskriptif (kondisi WiFi tidak dikendalikan). Waktu enkripsi pada "
        "kanal MQTT diukur dengan radio WiFi aktif; jangan dicampur dengan data BENCH (WiFi mati).",
    ]
    with open(os.path.join(out, "ringkasan_kanal.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")
    print(f"Uji kanal -> {os.path.join(out, 'ringkasan_kanal.md')}")
    if len(tests):
        print(tests[["kanal", "payload", "R", "perubahan_pct", "uji", "p_holm"]].round(4).to_string(index=False))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results", required=True)
    args = ap.parse_args()
    out = os.path.join(args.results, "analisis")
    os.makedirs(out, exist_ok=True)
    bench = os.path.isfile(os.path.join(args.results, "crypto_only_results.csv"))
    chan = any(os.path.isfile(os.path.join(args.results, f"channel_results_{t}.csv")) for t in CH_META)
    if not bench and not chan:
        raise SystemExit("Tidak ada crypto_only_results.csv maupun channel_results_*.csv di folder itu.")
    if bench:
        analisis_bench(args.results, out)
    if chan:
        channel_analysis(args.results, out)


if __name__ == "__main__":
    main()
