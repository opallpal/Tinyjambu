# Benchmark gabungan ASCON-AEAD128 vs TinyJAMBU-128 (simulasi Python)

> **Data skripsi (BAB II proposal) diambil dengan firmware di [`esp32/`](esp32/README.md)** (ASCON-AEAD128 vs TinyJAMBU-128,
> 31 percobaan x 1000 operasi) dan dianalisis dengan `python analisis_proposal.py --results <folder>`.
> Program Python di folder ini adalah simulasi lama di PC dan bukan bagian dari metode proposal.


Satu program yang menjalankan **kedua algoritma pada harness yang sama**. Alur kerjanya mengikuti
dua repo asal (`ascon-tinyjambu_` dan `Tinyjambu`):

```
Sensor sintetis -> payload JSON -> enkripsi AEAD -> kirim (UART / MQTT simulasi)
   -> penerima: verifikasi tag + dekripsi -> ACK/NACK -> catat ke SQLite & CSV -> analisis
```

Lima fase (Inisialisasi, Pemanasan, Performa, Keamanan, Analisis) dan skenario S1-S4 dipertahankan.
Ditambah **S0 (kripto murni)** karena kedua repo lama tidak mengukur waktu kripto sama sekali.

> **Status:** program di folder ini adalah simulasi Python di PC; firmware ESP32-S3 ada di `esp32/` (belum diuji di papan). Hasilnya valid untuk
> membandingkan dua implementasi Python di mesin yang sama, bukan untuk mengklaim kinerja di
> mikrokontroler. Lihat bagian *Batasan*.

## Cara menjalankan

```bash
pip install -r requirements.txt

python crypto_utils.py          # 1) self-test kedua cipher
python kat_check.py             # 2) validasi KAT resmi (butuh berkas di folder kat/)
python run_benchmark.py --quick # 3) uji cepat (5 pengulangan, ~15 detik)
python run_benchmark.py         # 3) penuh (31 pengulangan)
python analyze.py               # 4) tabel, grafik, results/report.html
```

Windows: `jalankan_semua.bat` (opsi tambahan diteruskan ke `run_benchmark.py`).
Linux/macOS: `./jalankan_semua.sh`.

Opsi penting `run_benchmark.py`:

| Opsi | Fungsi |
|---|---|
| `--scenario S0\|S1\|S2\|S3\|S4\|ALL` | pilih skenario |
| `--algorithms ASCON-128 TinyJAMBU-128` | pilih algoritma (default keduanya) |
| `--repetitions N` | pengulangan per konfigurasi (default 31) |
| `--warmup N` | paket pemanasan per algoritma per kanal (default 5) |
| `--crypto-iters N` | iterasi S0 per algoritma per ukuran (default 300) |
| `--seed N` | seed payload, jitter kanal, urutan blok (default 2026) |
| `--require-kat` | **berhenti bila KAT resmi tidak ada/gagal; pakai ini untuk data skripsi** |

## Struktur (sama seperti repo lama)

| Berkas | Isi |
|---|---|
| `crypto_utils.py` | ASCON-128 dan TinyJAMBU-128 dengan antarmuka identik + self-test |
| `kat_check.py` | verifikasi terhadap berkas KAT resmi NIST LWC (`kat/`) |
| `device_sim.py` | simulator perangkat: payload sintetis, enkripsi, kirim, tunggu ACK |
| `receiver_server.py` | verifikasi tag, dekripsi, balas ACK/NACK, catat ke SQLite |
| `uart_channel.py` / `mqtt_channel.py` | kanal simulasi (antarmuka identik, siap diganti pyserial/paho-mqtt) |
| `attacker.py` | 4 varian tampering, berlaku untuk cipher mana pun |
| `metrics.py` | struktur data hasil + monitor RSS |
| `run_benchmark.py` | orkestrator fase 1-4 |
| `analyze.py` | statistik, uji beda, grafik, `report.html` |

## Skenario

| Kode | Isi | Mengukur |
|---|---|---|
| S0 | enkripsi+dekripsi tanpa kanal, 64/256/1024 B | waktu kripto murni (µs) |
| S1 | baseline 256 B, 1 perangkat, UART & MQTT | enc, dec, RTT, e2e, overhead |
| S2 | payload 64/256/1024 B | idem, terhadap ukuran payload |
| S3 | 1/10/50 perangkat paralel | idem, terhadap konkurensi; CPU%/RSS per blok |
| S4 | normal + 4 varian tampered | detection rate, false rejection rate (+ CI Wilson 95%) |

## Apa yang diubah dari dua repo asal (dan alasannya)

| Masalah di repo lama | Perubahan di sini |
|---|---|
| TinyJAMBU memakai P384 di semua tahap dan menangani blok parsial salah; beban komputasi ±2,1-2,6x lebih ringan dari spesifikasi | Ditulis ulang sesuai TinyJAMBU v2: P1024 (key setup, plaintext, tag-1), P640 (nonce, AD, tag-2), blok parsial tanpa padding + panjang byte di-XOR ke `s1` |
| Waktu enkripsi tidak terukur; RTT tidak memuat enkripsi pengirim | `enc_ms` dan `dec_ms` diukur terpisah dengan `perf_counter_ns`; `rtt_ms` tetap; `e2e_ms = enc + rtt` |
| Dua harness berbeda (kanal, satuan, skema CSV) | Satu harness, parameter kanal sama, satu skema CSV |
| Payload tiap algoritma berbeda | Plaintext identik per (ukuran, perangkat, pengulangan) dari `--seed` |
| Urutan eksekusi tetap | Urutan blok algoritma diacak (seed tetap) dan dicatat di kolom `block_pos` |
| CPU% = rata-rata kumulatif / nol / noise per paket | CPU% = delta `process_time` / waktu dinding per **blok**; RSS rata-rata & puncak per blok |
| ASCON `run_benchmark.py` crash (`args.warmup`), README tidak sesuai kode | Semua opsi CLI didefinisikan dan didokumentasikan |
| Langganan MQTT menumpuk tiap paket | Satu langganan per perangkat, `close()` berhenti berlangganan |
| README TinyJAMBU mengklaim 31 pengulangan padahal data n=5 | `run_metadata.json` mencatat argumen sebenarnya tiap run |
| Tidak ada validasi spesifikasi TinyJAMBU | `kat_check.py` + `--require-kat` |

ASCON-128 memakai kode inti dari repo Anda tanpa perubahan logika. Saya mencocokkannya dengan
penulisan ulang independen pada 4.000 kombinasi panjang AD/plaintext (hasil identik).

## Validasi kripto: yang sudah dan belum

* **ASCON-128:** lolos vektor NIST count=1 (built-in). Vektor itu hanya mencakup plaintext dan AD kosong,
  jadi jalankan KAT lengkap untuk membuktikan jalur multi-blok.
* **TinyJAMBU-128:** **belum ada bukti kesesuaian bit-exact.** Implementasi mengikuti spesifikasi v2,
  tetapi tidak ada test vector resmi di kode ini. Sampai `python kat_check.py` lolos dengan
  `LWC_AEAD_KAT_128_96.txt` resmi, jangan menulis "implementasi sesuai standar" di skripsi.
* Round-trip dan deteksi tamper yang lolos **bukan** bukti kesesuaian (implementasi yang salah pun lolos).
* Varian ASCON di sini adalah **Ascon-128 v1.2**, bukan Ascon-AEAD128 dari NIST SP 800-232.

## Keluaran (`results/`)

Data mentah: `benchmark_results.csv` (per paket), `block_results.csv` (per blok, CPU/RSS),
`crypto_only_results.csv` (S0), `run_metadata.json` (sistem, argumen, status validasi, model kanal, batasan);
`data/log.sqlite` (tabel `valid_data` dan `verification_log`).
Ringkasan: `summary_*.csv`, `figures/*.png`, `report.html` (buka langsung di browser).

Rumus (juga ada di docstring `analyze.py`): mean, SD sampel (n-1), CI95 = mean ± t(0,975; n-1)·SD/√n;
selisih % (B vs A) = (mean_B − mean_A)/mean_A × 100 dengan A = ASCON-128, B = TinyJAMBU-128;
uji Mann-Whitney U dua sisi; interval Wilson 95% untuk proporsi deteksi.

## Batasan (tulis di bab metodologi)

1. **Python di PC, bukan ESP32-S3.** Peringkat kecepatan dua algoritma pada Python murni bisa berbeda
   dengan C/assembly di mikrokontroler. Jangan menggeneralisasi.
2. **Kanal adalah model.** Latensi UART/MQTT berasal dari `time.sleep()` dengan parameter di
   `run_benchmark.py`; RTT sebagian besar mencerminkan parameter itu, bukan algoritma. Untuk
   membandingkan algoritma, gunakan `enc_ms`, `dec_ms`, dan S0.
3. **Satu proses, banyak thread (GIL).** S3 mengukur kontensi thread Python, bukan perilaku banyak perangkat.
   Observasi S3 tidak independen penuh; CI-nya indikatif. Pada 50 perangkat, CPU proses jenuh (~100% satu
   core) pada uji coba saya, sehingga RTT di titik itu sebagian besar mencerminkan penjadwal thread Python.
4. **CPU% dan RSS adalah milik seluruh proses** (pengirim + penerima + monitor), satu nilai per blok, tanpa SD.
5. **Payload sintetis**, deterministik dari seed. Tidak ada sensor fisik.
6. **Detection rate 100% adalah perilaku AEAD yang diharapkan.** Ini memvalidasi pipeline verifikasi,
   bukan keamanan algoritma. Keamanan, kinerja, dan efisiensi sumber daya adalah tiga dimensi terpisah.
7. **Faktor tak terkontrol:** beban mesin lain, frekuensi CPU/thermal, penjadwal OS, resolusi timer
   (`run_metadata.json` mencatat `perf_counter`). Tutup aplikasi lain dan jalankan beberapa sesi bila perlu.

## Langkah ke ESP32-S3

Versi firmware C untuk ESP32-S3 + BME280 (PlatformIO/VS Code), logger serial, uji KAT di perangkat, dan
analisis yang sama ada di folder **`esp32/`**. Mulai dari [`esp32/README.md`](esp32/README.md).
