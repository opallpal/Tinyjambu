import os
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from scipy import stats

OUT = "analisis_mqtt_2sensor"
os.makedirs(OUT, exist_ok=True)
A = pd.read_csv("results_mqtt_ascon_2sensor/channel_results_mqtt.csv")
B = pd.read_csv("results_mqtt_tinyjambu_2sensor/channel_results_mqtt.csv")
A["alg"], B["alg"] = "ASCON", "TinyJAMBU"
d = pd.concat([A, B], ignore_index=True)
ok = d[d.status == 0]   # baris timeout (status 1, rtt 0) tidak ikut statistik RTT

def holm(p):
    p = np.asarray(p, float); o = np.argsort(p); m = len(p); adj = np.empty(m); run = 0.0
    for i, k in enumerate(o):
        run = max(run, (m - i) * p[k]); adj[k] = min(1.0, run)
    return adj

# 1. deskriptif per paket (semua operasi, satuan ms)
rows = []
for (alg, ps), g in d.groupby(["alg", "payload_size"]):
    r = ok[(ok.alg == alg) & (ok.payload_size == ps)].rtt_us / 1000
    rows.append(dict(algoritma=alg, payload_B=ps, N=len(g), timeout=int((g.status == 1).sum()),
                     median_ms=r.median(), rata2_ms=r.mean(), p95_ms=r.quantile(.95), p99_ms=r.quantile(.99),
                     maks_ms=r.max(), n_lebih_100ms=int((r > 100).sum()), persen_lebih_100ms=100 * (r > 100).mean()))
desc = pd.DataFrame(rows)

# 2. median RTT tiap percobaan (satuan analisis: 1 percobaan = 1 nilai)
pt = ok.groupby(["alg", "payload_size", "trial"]).rtt_us.median().div(1000).rename("med_ms").reset_index()
pt["terganggu"] = pt.med_ms > 1.5 * pt.groupby(["alg", "payload_size"]).med_ms.transform("median")

rng = np.random.default_rng(12345)

def uji(t):
    rows = []
    for ps in sorted(t.payload_size.unique()):
        a = t[(t.alg == "ASCON") & (t.payload_size == ps)].set_index("trial").med_ms
        b = t[(t.alg == "TinyJAMBU") & (t.payload_size == ps)].set_index("trial").med_ms
        if len(a) < 3 or len(b) < 3:
            continue
        a, b = a.to_numpy(), b.to_numpy()
        p = stats.mannwhitneyu(b, a, alternative="two-sided").pvalue
        bs = [np.median(rng.choice(b, len(b))) - np.median(rng.choice(a, len(a))) for _ in range(10000)]
        lo, hi = np.percentile(bs, [2.5, 97.5])
        rows.append(dict(payload_B=ps, n_ASCON=len(a), n_TinyJAMBU=len(b), median_ASCON_ms=np.median(a),
                         median_TinyJAMBU_ms=np.median(b), selisih_ms=np.median(b) - np.median(a),
                         CI95_bawah=lo, CI95_atas=hi, selisih_persen=100 * (np.median(b) / np.median(a) - 1), p=p))
    r = pd.DataFrame(rows)
    r["p_holm"] = holm(r.p)
    return r

uji_semua = uji(pt)
bad = set(pt[pt.terganggu].trial)          # post hoc: percobaan terganggu pada papan mana pun
uji_sens = uji(pt[~pt.trial.isin(bad)])

desc.to_csv(f"{OUT}/tabel_mqtt_deskriptif.csv", index=False)
pt.to_csv(f"{OUT}/tabel_mqtt_median_per_percobaan.csv", index=False)
uji_semua.to_csv(f"{OUT}/tabel_mqtt_uji_independen.csv", index=False)
uji_sens.to_csv(f"{OUT}/tabel_mqtt_uji_sensitivitas.csv", index=False)

# 3. gambar
fig, ax = plt.subplots(1, 3, figsize=(15, 4.2))
sizes = sorted(pt.payload_size.unique())
for j, alg in enumerate(("ASCON", "TinyJAMBU")):
    data = [pt[(pt.alg == alg) & (pt.payload_size == s)].med_ms for s in sizes]
    bp = ax[0].boxplot(data, positions=np.arange(len(sizes)) * 3 + j, widths=0.8, patch_artist=True)
    for b_ in bp["boxes"]:
        b_.set_facecolor("#9ecae1" if j == 0 else "#fdae6b")
ax[0].set_xticks(np.arange(len(sizes)) * 3 + 0.5)
ax[0].set_xticklabels([str(s) for s in sizes])
ax[0].set_xlabel("Ukuran payload (byte)")
ax[0].set_ylabel("Median RTT per percobaan (ms)")
ax[0].set_title("Sebaran 31 percobaan (biru = ASCON, oranye = TinyJAMBU)", fontsize=9)
ax[0].set_yscale("log")
for k, alg in enumerate(("ASCON", "TinyJAMBU")):
    for s in sizes:
        g = pt[(pt.alg == alg) & (pt.payload_size == s)].sort_values("trial")
        ax[k + 1].plot(g.trial, g.med_ms, marker="o", ms=3, label=f"{s} B")
    ax[k + 1].set_yscale("log")
    ax[k + 1].set_xlabel("Nomor percobaan (urutan waktu)")
    ax[k + 1].set_ylabel("Median RTT (ms)")
    ax[k + 1].set_title(f"{alg}: median RTT tiap percobaan", fontsize=9)
    ax[k + 1].legend(title="payload")
for a_ in ax:
    a_.grid(alpha=0.3)
fig.suptitle("Kanal MQTT QoS 1: RTT kirim-ACK diukur di ESP32-S3 (papan A = ASCON, papan B = TinyJAMBU)", fontsize=10)
fig.tight_layout()
fig.savefig(f"{OUT}/fig_mqtt_rtt.png", dpi=200)

pd.set_option("display.width", 220)
print("=== 1. Deskriptif (semua operasi ok, ms) ===")
print(desc.round(2).to_string(index=False))
print("\n=== 2. Percobaan terganggu (median > 1,5 x median seluruh percobaan; deskriptif, post hoc) ===")
print(pt.groupby(["alg", "payload_size"]).terganggu.sum().to_string())
print("\n=== 3. Uji independen pada median per percobaan, SEMUA data (Mann-Whitney, Holm) ===")
print(uji_semua.round(4).to_string(index=False))
print(f"\n=== 4. Sensitivitas: tanpa {len(bad)} percobaan terganggu (post hoc, hanya pembanding) ===")
print(uji_sens.round(4).to_string(index=False))
print(f"\nFile disimpan di folder {OUT}")
