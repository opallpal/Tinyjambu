"""
analyze.py
===========
Fase 5 - Analisis. Membaca CSV mentah di results/ lalu menulis:
    summary_crypto_only.csv               statistik S0 (waktu kripto murni)
    summary_comparison_crypto.csv         ASCON vs TinyJAMBU pada S0 (selisih % + uji Mann-Whitney)
    summary_baseline.csv                  S1
    summary_performance_by_payload.csv    S2
    summary_performance_by_concurrency.csv S3
    summary_comparison_performance.csv    perbandingan antar-algoritma untuk S1-S3
    summary_resources.csv                 CPU%/RSS per blok
    summary_security.csv                  S4: detection rate & false rejection rate + CI Wilson 95%
    figures/*.png, report.html

Rumus
-----
mean = sum(x)/n ; SD = sqrt(sum((x-mean)^2)/(n-1)) ; CI95 = mean +/- t(0.975, n-1) * SD/sqrt(n)
selisih % (B vs A) = (mean_B - mean_A) / mean_A * 100        A = ASCON-AEAD128 (acuan), B = TinyJAMBU-128
rasio B/A          = mean_B / mean_A      (>1: B lebih lama / lebih besar dari A)
Uji Mann-Whitney U (dua sisi) dipakai karena waktu eksekusi biasanya miring (non-normal).
Interval Wilson 95% untuk proporsi k/n: pusat=(p+z^2/2n)/(1+z^2/n), setengah lebar = z*sqrt(p(1-p)/n+z^2/4n^2)/(1+z^2/n)

Catatan: observasi pada S3 (banyak perangkat dalam satu proses) tidak independen penuh;
perlakukan CI S3 sebagai indikatif.
"""

import argparse
import html
import json
import math
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy import stats

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REF, ALT = "ASCON-AEAD128", "TinyJAMBU-128"       # acuan dan pembanding

# Warna kategorikal (slot 1 & 2 palet referensi, lolos validasi CVD/kontras)
COLORS = {REF: "#2a78d6", ALT: "#eb6834"}
MARKERS = {REF: "o", ALT: "s"}
INK, INK2, GRID, SURFACE = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"

plt.rcParams.update({
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
    "text.color": INK, "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
    "axes.edgecolor": GRID, "axes.titlesize": 11, "axes.titleweight": "bold",
    "axes.labelsize": 10, "font.size": 10, "legend.frameon": False,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
})


# ---------------------------------------------------------------------------
# Statistik
# ---------------------------------------------------------------------------

def describe(values) -> dict:
    s = pd.Series(values).dropna().astype(float)
    n = len(s)
    if n == 0:
        return dict(n=0, mean=np.nan, sd=np.nan, median=np.nan, min=np.nan, max=np.nan,
                    ci95_low=np.nan, ci95_high=np.nan)
    mean = s.mean()
    sd = s.std(ddof=1) if n > 1 else 0.0
    half = stats.t.ppf(0.975, n - 1) * sd / math.sqrt(n) if n > 1 else 0.0
    return dict(n=n, mean=mean, sd=sd, median=s.median(), min=s.min(), max=s.max(),
                ci95_low=mean - half, ci95_high=mean + half)


def summarize(df, group_cols, value_cols) -> pd.DataFrame:
    rows = []
    for key, g in df.groupby(group_cols, sort=True):
        key = key if isinstance(key, tuple) else (key,)
        row = dict(zip(group_cols, key))
        for col in value_cols:
            for stat, val in describe(g[col]).items():
                if stat == "n" and "n" in row:
                    continue
                row[f"{col}_{stat}" if stat != "n" else "n"] = val
        rows.append(row)
    return pd.DataFrame(rows)


def wilson(k, n, z=1.96):
    if n == 0:
        return (np.nan, np.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def compare(a, b):
    """A=REF, B=ALT. Mengembalikan mean_A, mean_B, rasio, selisih %, p Mann-Whitney."""
    a, b = pd.Series(a).dropna(), pd.Series(b).dropna()
    if len(a) < 2 or len(b) < 2:
        return dict(mean_A=np.nan, mean_B=np.nan, ratio_B_over_A=np.nan, pct_diff_B_vs_A=np.nan, p_mwu=np.nan)
    ma, mb = a.mean(), b.mean()
    p = stats.mannwhitneyu(a, b, alternative="two-sided").pvalue
    return dict(mean_A=ma, mean_B=mb, ratio_B_over_A=mb / ma if ma else np.nan,
                pct_diff_B_vs_A=(mb - ma) / ma * 100 if ma else np.nan, p_mwu=p)


# ---------------------------------------------------------------------------
# Label platform (dibaca dari run_metadata.json -> "jenis_data")
#   simulasi_python : run_benchmark.py (PC, Python)            [default bila kunci tidak ada]
#   esp32           : esp32/pc_tools/esp32_logger.py dari papan ESP32-S3 sungguhan
#   host_stub       : firmware dijalankan di PC lewat stub -> UJI ALUR SAJA, BUKAN DATA ESP32
# ---------------------------------------------------------------------------

def platform_labels(meta):
    kind = meta.get("jenis_data", "simulasi_python")
    if kind == "esp32":
        return kind, "firmware C pada ESP32-S3", "Firmware C pada ESP32-S3 (perangkat keras)"
    if kind == "host_stub":
        return kind, "UJI ALUR DI PC (stub), BUKAN DATA ESP32", "UJI ALUR DI PC dengan stub - BUKAN data ESP32"
    return "simulasi_python", "implementasi Python di PC", "Simulasi Python pada PC"


# ---------------------------------------------------------------------------
# Pemuatan data
# ---------------------------------------------------------------------------

def load_pipeline(results_dir):
    p = os.path.join(results_dir, "pipeline_results.csv")
    return pd.read_csv(p) if os.path.isfile(p) and os.path.getsize(p) > 0 else pd.DataFrame()


def load(results_dir):
    def rd(name):
        p = os.path.join(results_dir, name)
        return pd.read_csv(p) if os.path.isfile(p) and os.path.getsize(p) > 0 else pd.DataFrame()
    pk, bl, cr = rd("benchmark_results.csv"), rd("block_results.csv"), rd("crypto_only_results.csv")
    meta_p = os.path.join(results_dir, "run_metadata.json")
    meta = json.load(open(meta_p, encoding="utf-8")) if os.path.isfile(meta_p) else {}
    return pk, bl, cr, meta


# ---------------------------------------------------------------------------
# Ringkasan tabel
# ---------------------------------------------------------------------------

def build_tables(pk, bl, cr, out, pl=None):
    T = {}
    if len(cr):
        cr = cr.copy()
        cr["enc_MBps"] = cr["payload_size"] / cr["enc_us"]       # byte/us = MB/s
        cr["dec_MBps"] = cr["payload_size"] / cr["dec_us"]
        vcols = ["enc_us", "dec_us", "enc_MBps", "dec_MBps"]
        if "enc_cycles" in cr.columns:                      # data ESP32: siklus CPU per byte
            cr["enc_cpb"] = cr["enc_cycles"] / cr["payload_size"]
            cr["dec_cpb"] = cr["dec_cycles"] / cr["payload_size"]
            vcols += ["enc_cpb", "dec_cpb"]
        T["crypto_only"] = summarize(cr, ["algorithm", "payload_size"], vcols)
        rows = []
        for size, g in cr.groupby("payload_size"):
            a, b = g[g.algorithm == REF], g[g.algorithm == ALT]
            if len(a) and len(b):
                for metric in ("enc_us", "dec_us"):
                    rows.append(dict(payload_size=size, metric=metric, **compare(a[metric], b[metric])))
        T["comparison_crypto"] = pd.DataFrame(rows)

    if pl is not None and len(pl):
        stage = ["t_sensor_us", "t_format_us", "t_enc_us", "t_tx_us", "payload_B", "packet_B"]
        T["pipeline"] = summarize(pl, ["algorithm", "sensor_src"], stage)
        rows = []
        a, b = pl[pl.algorithm == REF], pl[pl.algorithm == ALT]
        if len(a) > 1 and len(b) > 1:
            for metric in stage:
                rows.append(dict(metric=metric, **compare(a[metric], b[metric])))
        T["comparison_pipeline"] = pd.DataFrame(rows)

    if len(pk):
        normal = pk[pk.condition == "normal"]
        vals = ["enc_ms", "dec_ms", "rtt_ms", "e2e_ms", "throughput_Bps", "goodput_Bps",
                "packet_bytes", "overhead_bytes"]
        s1 = normal[normal.scenario == "S1"]
        s2 = normal[normal.scenario == "S2"]
        s3 = normal[normal.scenario == "S3"]
        if len(s1): T["baseline"] = summarize(s1, ["algorithm", "channel"], vals)
        if len(s2): T["by_payload"] = summarize(s2, ["algorithm", "channel", "payload_size"], vals)
        if len(s3): T["by_concurrency"] = summarize(s3, ["algorithm", "channel", "n_devices"], vals)

        rows = []
        for scen, df_s, keys in (("S1", s1, ["channel", "payload_size", "n_devices"]),
                                 ("S2", s2, ["channel", "payload_size", "n_devices"]),
                                 ("S3", s3, ["channel", "payload_size", "n_devices"])):
            if not len(df_s):
                continue
            for key, g in df_s.groupby(keys):
                a, b = g[g.algorithm == REF], g[g.algorithm == ALT]
                if not (len(a) and len(b)):
                    continue
                for metric in ("enc_ms", "dec_ms", "rtt_ms", "e2e_ms"):
                    rows.append(dict(scenario=scen, **dict(zip(keys, key)), metric=metric,
                                     **compare(a[metric], b[metric])))
        T["comparison_performance"] = pd.DataFrame(rows)

        # keamanan
        sec = pk[pk.scenario == "S4"]
        rows = []
        for (algo, ch), g in sec.groupby(["algorithm", "channel"]):
            nrm = g[g.condition == "normal"]
            if len(nrm):
                k, n = int((nrm.reply_status == "ACK").sum()), len(nrm)
                lo, hi = wilson(n - k, n)
                rows.append(dict(algorithm=algo, channel=ch, kind="normal", attack_variant="",
                                 n=n, accepted=k, rejected=int((nrm.reply_status == "NACK").sum()),
                                 timeouts=int((nrm.reply_status == "TIMEOUT").sum()),
                                 rate=(n - k) / n, rate_name="false_rejection_rate",
                                 wilson_low=lo, wilson_high=hi))
            tam = g[g.condition == "tampered"]
            for v, gv in tam.groupby("attack_variant"):
                n, k = len(gv), int((gv.reply_status == "NACK").sum())
                lo, hi = wilson(k, n)
                rows.append(dict(algorithm=algo, channel=ch, kind="tampered", attack_variant=v,
                                 n=n, accepted=int((gv.reply_status == "ACK").sum()), rejected=k,
                                 timeouts=int((gv.reply_status == "TIMEOUT").sum()),
                                 rate=k / n, rate_name="detection_rate", wilson_low=lo, wilson_high=hi))
        if rows:
            T["security"] = pd.DataFrame(rows)

    if len(bl):
        b = bl[bl.condition == "normal"]
        T["resources"] = b.groupby(["algorithm", "scenario", "channel", "payload_size", "n_devices"],
                                   as_index=False).agg(
            n_blocks=("n_packets", "size"), n_packets=("n_packets", "sum"),
            cpu_percent_proc=("cpu_percent_proc", "mean"), rss_mean_mb=("rss_mean_mb", "mean"),
            rss_peak_mb=("rss_peak_mb", "max"), wall_s=("wall_s", "sum"))
    return T


FILENAMES = {
    "crypto_only": "summary_crypto_only.csv",
    "comparison_crypto": "summary_comparison_crypto.csv",
    "baseline": "summary_baseline.csv",
    "by_payload": "summary_performance_by_payload.csv",
    "by_concurrency": "summary_performance_by_concurrency.csv",
    "comparison_performance": "summary_comparison_performance.csv",
    "resources": "summary_resources.csv",
    "security": "summary_security.csv",
    "pipeline": "summary_pipeline.csv",
    "comparison_pipeline": "summary_comparison_pipeline.csv",
}


# ---------------------------------------------------------------------------
# Grafik
# ---------------------------------------------------------------------------

def _line_panel(ax, tbl, x_col, y_prefix, algos, x_vals):
    pos = {v: i for i, v in enumerate(x_vals)}
    ends = {}
    for algo in algos:
        g = tbl[tbl.algorithm == algo].sort_values(x_col)
        if not len(g):
            continue
        x = [pos[v] for v in g[x_col]]
        y = g[f"{y_prefix}_mean"].values
        err = np.clip(np.vstack([y - g[f"{y_prefix}_ci95_low"].values,
                                 g[f"{y_prefix}_ci95_high"].values - y]), 0, None)   # hindari -1e-16
        ax.errorbar(x, y, yerr=err, color=COLORS[algo], marker=MARKERS[algo], markersize=7,
                    linewidth=2, capsize=3, label=algo, markeredgecolor=SURFACE, markeredgewidth=1.5)
        ends[algo] = (x[-1], y[-1])
    # label nilai akhir; geser vertikal bila dua nilai berdekatan agar tidak bertumpuk
    close = len(ends) == 2 and abs(list(ends.values())[0][1] - list(ends.values())[1][1]) < \
        0.1 * max(v[1] for v in ends.values())
    ranked = sorted(ends, key=lambda a: ends[a][1], reverse=True)
    for rank, algo in enumerate(ranked):
        xe, ye = ends[algo]
        label = f"{ye:,.0f}" if ye >= 100 else f"{ye:.3g}"
        dy = (7 if rank == 0 else -7) if close else 0
        ax.annotate(label, (xe, ye), textcoords="offset points", xytext=(8, dy),
                    va="center", fontsize=9, color=INK2)
    ax.set_xticks(range(len(x_vals)))
    ax.set_xticklabels([str(v) for v in x_vals])
    ax.set_xlim(-0.3, len(x_vals) - 1 + 0.55)
    ax.set_ylim(bottom=0)


def make_figures(T, fig_dir, short_label="implementasi Python di PC"):
    os.makedirs(fig_dir, exist_ok=True)
    made = []

    def save(fig, name):
        fig.savefig(os.path.join(fig_dir, name), dpi=200, bbox_inches="tight")
        plt.close(fig)
        made.append(name)

    if "crypto_only" in T:
        t = T["crypto_only"]
        algos = [a for a in (REF, ALT) if a in set(t.algorithm)]
        sizes = sorted(t.payload_size.unique())
        n = int(t.n.max())
        fig, axes = plt.subplots(1, 2, figsize=(9, 3.8), sharey=True)
        for ax, (pref, title) in zip(axes, (("enc_us", "Enkripsi"), ("dec_us", "Dekripsi"))):
            _line_panel(ax, t, "payload_size", pref, algos, sizes)
            ax.set_title(title); ax.set_xlabel("Ukuran payload (byte)")
        axes[0].set_ylabel("Waktu per operasi (µs)")
        axes[0].legend(loc="upper left")
        top = max(float(t[f"{p}_ci95_high"].max()) for p in ("enc_us", "dec_us"))   # sumbu sama utk kedua panel
        axes[0].set_ylim(0, top * 1.08)
        fig.suptitle(f"Waktu kripto murni, {short_label} (rata-rata ± CI95%, n={n} per titik)",
                     fontsize=11, fontweight="bold", y=1.02)
        save(fig, "fig_crypto_time_vs_payload.png")

    if "pipeline" in T:
        t = T["pipeline"]
        algos = [a for a in (REF, ALT) if a in set(t.algorithm)]
        stages = [("t_sensor_us", "Sensor\n(baca BME280)"), ("t_format_us", "Format\npayload"),
                  ("t_enc_us", "Enkripsi"), ("t_tx_us", "Transmisi\n(UART)")]
        fig, ax = plt.subplots(figsize=(8.2, 4.0))
        w = 0.36
        for i, algo in enumerate(algos):
            g = t[t.algorithm == algo]
            vals = [float(g[f"{k}_mean"].mean()) for k, _ in stages]
            xs = [j + (i - (len(algos) - 1) / 2) * w for j in range(len(stages))]
            ax.bar(xs, vals, width=w - 0.03, color=COLORS[algo], label=algo, edgecolor=SURFACE)
            for x, v in zip(xs, vals):
                ax.annotate(f"{v:,.1f}", (x, v), textcoords="offset points", xytext=(0, 3),
                            ha="center", fontsize=8.5, color=INK2)
        ax.set_yscale("log")
        ax.set_xticks(range(len(stages)))
        ax.set_xticklabels([lab for _, lab in stages])
        ax.set_ylabel("Waktu per tahap (µs, skala log)")
        ax.legend(loc="upper right")
        n = int(t.n.max())
        fig.suptitle(f"Waktu per tahap pipeline, {short_label} (rata-rata, n={n} paket per algoritma; sumbu Y log)",
                     fontsize=10.5, fontweight="bold", y=1.0)
        save(fig, "fig_pipeline_stages.png")

    for key, x_col, xlabel, fname, ttl in (
            ("by_payload", "payload_size", "Ukuran payload (byte)", "fig_rtt_vs_payload.png",
             "RTT vs ukuran payload (kanal = MODEL simulasi, bukan pengukuran jaringan)"),
            ("by_concurrency", "n_devices", "Jumlah perangkat paralel", "fig_rtt_vs_concurrency.png",
             "RTT vs konkurensi (thread dalam satu proses; kanal = MODEL simulasi)")):
        if key not in T:
            continue
        t = T[key]
        algos = [a for a in (REF, ALT) if a in set(t.algorithm)]
        chans = [c for c in ("UART", "MQTT") if c in set(t.channel)]
        xs = sorted(t[x_col].unique())
        fig, axes = plt.subplots(1, len(chans), figsize=(4.6 * len(chans), 3.8), sharey=True, squeeze=False)
        for ax, ch in zip(axes[0], chans):
            _line_panel(ax, t[t.channel == ch], x_col, "rtt_ms", algos, xs)
            ax.set_title(ch); ax.set_xlabel(xlabel)
        axes[0][0].set_ylabel("RTT (ms)")
        axes[0][0].legend(loc="upper left")
        n_lo, n_hi = int(t.n.min()), int(t.n.max())
        n_txt = f"{n_lo}" if n_lo == n_hi else f"{n_lo}-{n_hi}"
        fig.suptitle(ttl + f"\nrata-rata ± CI95%, n={n_txt} per titik", fontsize=10.5, fontweight="bold", y=1.08)
        save(fig, fname)

    if "by_payload" in T:
        t = T["by_payload"]
        t = t[t.channel == t.channel.iloc[0]]
        sizes = sorted(t.payload_size.unique())
        algos = [a for a in (REF, ALT) if a in set(t.algorithm)]
        fig, ax = plt.subplots(figsize=(6.2, 3.8))
        w = 0.36
        for i, algo in enumerate(algos):
            g = t[t.algorithm == algo].sort_values("payload_size")
            x = np.arange(len(sizes)) + (i - (len(algos) - 1) / 2) * w
            bars = ax.bar(x, g["overhead_bytes_mean"], width=w - 0.03, color=COLORS[algo], label=algo,
                          edgecolor=SURFACE, linewidth=2)
            for b_, v in zip(bars, g["overhead_bytes_mean"]):
                ax.annotate(f"{v:.0f}", (b_.get_x() + b_.get_width() / 2, v), ha="center", va="bottom",
                            xytext=(0, 3), textcoords="offset points", fontsize=9, color=INK2)
        ax.set_xticks(range(len(sizes))); ax.set_xticklabels([str(s) for s in sizes])
        ax.set_xlabel("Ukuran payload (byte)"); ax.set_ylabel("Overhead paket (byte)")
        ax.set_ylim(0, ax.get_ylim()[1] * 1.12)
        ax.set_title("Overhead per paket = header 16 B + nonce + tag", loc="left")
        ax.legend(loc="upper left")
        save(fig, "fig_overhead_bytes.png")

    if "resources" in T:
        t = T["resources"]
        t = t[t.scenario == "S3"]
        if len(t):
            algos = [a for a in (REF, ALT) if a in set(t.algorithm)]
            chans = [c for c in ("UART", "MQTT") if c in set(t.channel)]
            xs = sorted(t.n_devices.unique())
            fig, axes = plt.subplots(2, len(chans), figsize=(4.6 * len(chans), 6), sharex=True, squeeze=False)
            for j, ch in enumerate(chans):
                for i, (col, yl) in enumerate((("cpu_percent_proc", "CPU proses (% satu core)"),
                                               ("rss_mean_mb", "RSS rata-rata (MB)"))):
                    ax = axes[i][j]
                    for algo in algos:
                        g = t[(t.channel == ch) & (t.algorithm == algo)].sort_values("n_devices")
                        ax.plot([xs.index(v) for v in g.n_devices], g[col], color=COLORS[algo],
                                marker=MARKERS[algo], markersize=7, linewidth=2, label=algo,
                                markeredgecolor=SURFACE, markeredgewidth=1.5)
                    ax.set_xticks(range(len(xs))); ax.set_xticklabels([str(v) for v in xs])
                    ax.set_ylim(bottom=0)
                    if j == 0: ax.set_ylabel(yl)
                    if i == 0: ax.set_title(ch)
                    if i == 1: ax.set_xlabel("Jumlah perangkat paralel")
            axes[0][0].legend(loc="upper left")
            fig.suptitle("CPU dan RAM seluruh proses Python (1 pengukuran per titik, tanpa CI)",
                         fontsize=10.5, fontweight="bold", y=0.99)
            save(fig, "fig_cpu_ram_vs_concurrency.png")

    if "security" in T:
        t = T["security"]
        tam = t[t.kind == "tampered"]
        if len(tam):
            algos = [a for a in (REF, ALT) if a in set(tam.algorithm)]
            chans = [c for c in ("UART", "MQTT") if c in set(tam.channel)]
            variants = sorted(tam.attack_variant.unique())
            fig, axes = plt.subplots(1, len(chans), figsize=(5.2 * len(chans), 4), sharey=True, squeeze=False)
            w = 0.36
            for ax, ch in zip(axes[0], chans):
                for i, algo in enumerate(algos):
                    g = tam[(tam.channel == ch) & (tam.algorithm == algo)].set_index("attack_variant").reindex(variants)
                    x = np.arange(len(variants)) + (i - (len(algos) - 1) / 2) * w
                    y = g["rate"].values * 100
                    lo = np.clip((g["rate"] - g["wilson_low"]).values * 100, 0, None)
                    hi = np.clip((g["wilson_high"] - g["rate"]).values * 100, 0, None)
                    ax.bar(x, y, width=w - 0.03, color=COLORS[algo], label=algo, edgecolor=SURFACE, linewidth=2)
                    ax.errorbar(x, y, yerr=np.vstack([lo, hi]), fmt="none", ecolor=INK2, capsize=3, linewidth=1.2)
                    for xi, yi in zip(x, y):
                        ax.annotate(f"{yi:.0f}%", (xi, 4), ha="center", va="bottom", rotation=90,
                                    fontsize=9, color="white", fontweight="bold")
                ax.set_xticks(range(len(variants)))
                ax.set_xticklabels([v.replace("_", "\n") for v in variants], fontsize=9)
                ax.set_ylim(0, 105); ax.set_title(ch)
            axes[0][0].set_ylabel("Detection rate (%)")
            handles, labels = axes[0][0].get_legend_handles_labels()
            fig.legend(handles, labels, loc="lower center", ncol=len(algos), bbox_to_anchor=(0.5, -0.17))
            n_min = int(tam.n.min())
            fig.suptitle(f"Deteksi paket termanipulasi (n={n_min} per batang; garis = interval Wilson 95%)",
                         fontsize=10.5, fontweight="bold", y=1.02)
            save(fig, "fig_security_detection.png")
    return made


# ---------------------------------------------------------------------------
# Laporan HTML statis
# ---------------------------------------------------------------------------

CSS = """
:root{--bg:#fcfcfb;--ink:#0b0b0b;--ink2:#52514e;--line:#e4e3df;--warn-bg:#fff4d6;--warn-ink:#5c4300;--card:#ffffff}
@media (prefers-color-scheme:dark){:root{--bg:#1a1a19;--ink:#f0efec;--ink2:#c3c2b7;--line:#3a3a37;--warn-bg:#3a2f10;--warn-ink:#f3d98a;--card:#222220}}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,Segoe UI,sans-serif}
main{max-width:1080px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:1.6rem;margin:0 0 4px} h2{font-size:1.2rem;margin:32px 0 8px} h3{font-size:1rem;margin:20px 0 6px}
p.sub{color:var(--ink2);margin:0 0 16px}
.warn{background:var(--warn-bg);color:var(--warn-ink);border-radius:8px;padding:12px 16px;margin:12px 0}
.warn ul{margin:6px 0 0 18px;padding:0}
figure{margin:12px 0;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px}
figure img{max-width:100%;height:auto;display:block;margin:0 auto}
figcaption{color:var(--ink2);font-size:.85rem;margin-top:6px}
.tw{overflow-x:auto;border:1px solid var(--line);border-radius:8px;background:var(--card)}
table{border-collapse:collapse;width:100%;font-size:.82rem}
th,td{padding:5px 9px;border-bottom:1px solid var(--line);text-align:right;white-space:nowrap}
th{color:var(--ink2);font-weight:600;position:sticky;top:0;background:var(--card)}
td:first-child,th:first-child{text-align:left}
code{background:var(--line);padding:1px 5px;border-radius:4px}
"""

SHOW_COLS = {
    "crypto_only": ["algorithm", "payload_size", "n", "enc_us_mean", "enc_us_sd", "enc_us_median", "enc_us_ci95_low",
                    "enc_us_ci95_high", "dec_us_mean", "dec_us_sd", "dec_us_median", "enc_MBps_mean", "dec_MBps_mean",
                    "enc_cpb_mean", "dec_cpb_mean"],
    "comparison_crypto": None,
    "baseline": ["algorithm", "channel", "n", "enc_ms_mean", "dec_ms_mean", "rtt_ms_mean", "rtt_ms_sd",
                 "e2e_ms_mean", "packet_bytes_mean", "overhead_bytes_mean"],
    "by_payload": ["algorithm", "channel", "payload_size", "n", "enc_ms_mean", "dec_ms_mean", "rtt_ms_mean",
                   "rtt_ms_sd", "rtt_ms_ci95_low", "rtt_ms_ci95_high", "e2e_ms_mean", "overhead_bytes_mean"],
    "by_concurrency": ["algorithm", "channel", "n_devices", "n", "enc_ms_mean", "dec_ms_mean", "rtt_ms_mean",
                       "rtt_ms_sd", "rtt_ms_ci95_low", "rtt_ms_ci95_high", "e2e_ms_mean"],
    "comparison_performance": None,
    "resources": None,
    "security": None,
    "pipeline": ["algorithm", "sensor_src", "n", "t_sensor_us_mean", "t_sensor_us_sd", "t_format_us_mean",
                 "t_enc_us_mean", "t_enc_us_sd", "t_tx_us_mean", "t_tx_us_sd", "payload_B_mean", "packet_B_mean"],
    "comparison_pipeline": None,
}
TITLES = {
    "crypto_only": "S0 - Waktu kripto murni (µs per operasi)",
    "comparison_crypto": "S0 - Perbandingan ASCON-AEAD128 (A) vs TinyJAMBU-128 (B)",
    "baseline": "S1 - Baseline (payload 256 B, 1 perangkat)",
    "by_payload": "S2 - Variasi ukuran payload",
    "by_concurrency": "S3 - Variasi konkurensi",
    "comparison_performance": "S1-S3 - Perbandingan antar-algoritma (A=ASCON-AEAD128, B=TinyJAMBU-128)",
    "resources": "CPU dan RAM per blok",
    "security": "S4 - Deteksi manipulasi (detection rate) dan false rejection rate",
    "pipeline": "Pipeline sensor -> payload -> enkripsi -> transmisi (µs per tahap)",
    "comparison_pipeline": "Pipeline - ASCON-AEAD128 (A) vs TinyJAMBU-128 (B), uji Mann-Whitney TIDAK berpasangan",
}


def df_html(df):
    return df.to_html(index=False, border=0, float_format=lambda v: f"{v:.4g}", na_rep="-")


def build_report(T, figs, meta, out_path):
    kind, _short, sub_label = platform_labels(meta)
    warns = []
    if kind == "host_stub":
        warns.append("<b>DATA INI BUKAN DARI ESP32.</b> Firmware dijalankan di PC memakai stub (uji alur). "
                     "Waktu dan sensor tidak bermakna sebagai hasil penelitian.")
    val = meta.get("validasi", {})
    for algo, s in val.items():
        if not s.get("kat_official_validated"):
            warns.append(f"<b>{html.escape(algo)}</b>: KAT resmi NIST belum divalidasi. Hasil belum boleh diklaim "
                         f"sebagai implementasi standar (letakkan berkas KAT di folder <code>kat/</code> lalu "
                         f"jalankan <code>python kat_check.py</code>).")
    for b in meta.get("batasan", []):
        warns.append(html.escape(b))
    parts = [f"<!doctype html><html lang='id'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
             f"<title>Laporan Benchmark ASCON-AEAD128 vs TinyJAMBU-128</title><style>{CSS}</style><main>",
             "<h1>Benchmark ASCON-AEAD128 vs TinyJAMBU-128</h1>",
             f"<p class='sub'>{html.escape(sub_label)} · dihasilkan {html.escape(str(meta.get('waktu_mulai', '-')))} · "
             f"seed {meta.get('argumen', {}).get('seed', '-')}</p>",
             "<div class='warn'><b>Baca sebelum memakai angka di skripsi</b><ul>" +
             "".join(f"<li>{w}</li>" for w in warns) + "</ul></div>"]

    captions = {
        "fig_crypto_time_vs_payload.png": "Waktu kripto murni (S0). Ini satu-satunya grafik yang mengukur komputasi algoritma tanpa pengaruh kanal.",
        "fig_rtt_vs_payload.png": "RTT S2. Sebagian besar nilai adalah parameter model kanal (time.sleep), bukan kinerja kripto.",
        "fig_rtt_vs_concurrency.png": "RTT S3. Konkurensi berupa thread dalam satu proses Python (dipengaruhi GIL).",
        "fig_overhead_bytes.png": "Overhead paket: bukan ukuran keamanan; tag ASCON 16 B vs TinyJAMBU 8 B ikut menentukan.",
        "fig_cpu_ram_vs_concurrency.png": "CPU dan RSS milik seluruh proses (pengirim + penerima + monitor), satu nilai per blok.",
        "fig_pipeline_stages.png": "Tahap sensor jauh lebih lama daripada enkripsi; jangan mencampur waktu sensor/transmisi dengan waktu kripto murni.",
        "fig_security_detection.png": "Deteksi 100% adalah perilaku AEAD yang diharapkan; ini memvalidasi pipeline, bukan keamanan algoritma.",
    }
    for key in ("crypto_only", "comparison_crypto", "pipeline", "comparison_pipeline"):
        if key in T:
            cols = [c for c in (SHOW_COLS[key] or []) if c in T[key].columns]
            parts.append(f"<h2>{TITLES[key]}</h2><div class='tw'>{df_html(T[key][cols] if cols else T[key])}</div>")
    parts.append("<h2>Grafik</h2>")
    for f in figs:
        parts.append(f"<figure><img src='figures/{f}' alt='{html.escape(f)}'><figcaption>{html.escape(captions.get(f, ''))}</figcaption></figure>")
    for key in ("baseline", "by_payload", "by_concurrency", "comparison_performance", "resources", "security"):
        if key in T:
            cols = [c for c in (SHOW_COLS.get(key) or []) if c in T[key].columns]
            parts.append(f"<h2>{TITLES[key]}</h2><div class='tw'>{df_html(T[key][cols] if cols else T[key])}</div>")
    parts.append("<h2>Cara membaca</h2><ul>"
                 "<li>selisih % (B vs A) = (rata-rata B − rata-rata A) / rata-rata A × 100; A = ASCON-AEAD128, B = TinyJAMBU-128.</li>"
                 "<li>p_mwu = p-value uji Mann-Whitney U dua sisi; p &lt; 0,05 berarti distribusi berbeda secara statistik, bukan berarti selisihnya penting secara praktis.</li>"
                 "<li>Kecepatan dan keamanan adalah dua dimensi terpisah: algoritma yang lebih cepat di Python PC tidak otomatis lebih aman, dan tidak otomatis lebih cepat di ESP32.</li>"
                 "</ul></main></html>")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(parts))


def main():
    ap = argparse.ArgumentParser(description="Analisis hasil benchmark gabungan")
    ap.add_argument("--results", default=os.path.join(BASE_DIR, "results"))
    args = ap.parse_args()
    pk, bl, cr, meta = load(args.results)
    pl = load_pipeline(args.results)
    if not (len(pk) or len(cr) or len(pl)):
        raise SystemExit("Tidak ada data di folder results/. Jalankan run_benchmark.py (PC) atau esp32_logger.py (ESP32) dulu.")
    T = build_tables(pk, bl, cr, args.results, pl)
    for key, df in T.items():
        if len(df):
            df.to_csv(os.path.join(args.results, FILENAMES[key]), index=False)
            print(f"  tulis {FILENAMES[key]} ({len(df)} baris)")
    figs = make_figures(T, os.path.join(args.results, "figures"), platform_labels(meta)[1])
    for f in figs:
        print(f"  tulis figures/{f}")
    build_report(T, figs, meta, os.path.join(args.results, "report.html"))
    print(f"  tulis report.html\nSelesai. Buka: {os.path.join(args.results, 'report.html')}")


if __name__ == "__main__":
    main()
