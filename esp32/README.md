# Benchmark ASCON-AEAD128 vs TinyJAMBU-128 di ESP32-S3 + BME280 (firmware 2.0.0)

Firmware dan alat PC untuk BAB II proposal, dengan **31 percobaan x 1000 operasi**. Satu firmware memuat kedua
algoritma dengan antarmuka dan harness yang sama; PC hanya memerintah, merekam, dan menganalisis.

> **Status verifikasi.** Firmware 2.0.0 **belum dikompilasi untuk Xtensa dan belum dijalankan di papan** (perubahan dibuat
> di lingkungan tanpa PlatformIO dan tanpa papan). Yang sudah diuji di PC (gcc x86, `-Wall -Wextra`, 0 peringatan):
> KAT 1089/1089 untuk kedua algoritma (langsung dan lewat `kat_serial.py`), C sama dengan Python pada 1.400 kasus,
> dan alur logger -> analisis ujung-ke-ujung dengan 31 x 1000 operasi. Data lama di `results_esp32_*` dibuat dengan
> firmware 1.x (Ascon-128 v1.2, payload JSON) dan **tidak sebanding** dengan firmware ini.

## 1. Kesesuaian dengan BAB II proposal

| Proposal | Implementasi |
|---|---|
| ASCON-AEAD128 (NIST SP 800-232), kode ascon-c `crypto_aead/asconaead128/ref`, CC0 | `firmware/src/ascon_aead128/` disalin **tanpa perubahan** (commit di `SUMBER.txt`); `ascon_aead128_wrap.c` hanya menyesuaikan urutan argumen |
| TinyJAMBU-128 v2 | `tinyjambu128.c` (C portabel gaya referensi, ditulis dari spesifikasi v2), lolos 1089/1089 vektor v2 |
| Payload sintetis 16/64/256 B, byte ke-i = (7i + 13) mod 256 | `fill_synth()` |
| Payload BME280 16 B: seq, suhu x100, kelembapan x100, tekanan Pa (4 x 4 B, LE); 100 bacaan direkam lalu dipakai bergiliran | `pack_bme()`, `record_bme()`; disimpan ke `bme_records.csv` |
| Nonce = penghitung 64 bit per pesan, sisanya nol | `make_nonce()` (di luar jendela waktu) |
| AD 8 B (ID perangkat + versi format) | `S3-N01` + `0x0001` LE (`config.h`) |
| Satu core, Wi-Fi/BT mati, tanpa cetak serial di jendela ukur, buffer statis SRAM internal, interupsi mati selama satu operasi | `loop()` berjalan di task Arduino yang disematkan ke core 1 (`#INFO core=`); critical section per operasi; data dicetak setelah tiap blok |
| Pemanasan 100 operasi per kombinasi, tidak dicatat | `BENCH_WARMUP 100` (per blok) |
| **31 percobaan x 1000 operasi** | `BENCH_TRIALS 31`, `BENCH_OPS 1000` |
| Urutan: percobaan ganjil ASCON dulu, genap TinyJAMBU dulu | `cmd_bench()` |
| Cycle counter, C0 = median 10.000 pengukuran kosong, dikurangkan | `calibrate()`; dikurangkan di `analisis_proposal.py` (CSV menyimpan siklus mentah) |
| Flash/RAM statis dari selisih build terhadap baseline | env `baseline` / `ascon_only` / `tinyjambu_only` |
| Stack dari selisih high-water mark di task terpisah; heap `MALLOC_CAP_INTERNAL` | perintah `MEM` -> `memori_per_algoritma.csv` |
| Median, rata-rata, min, maks, SD; rumus (1)-(7); Shapiro-Wilk -> t/Wilcoxon berpasangan; Holm 8 uji; bootstrap CI | `analisis_proposal.py` |

## 2. Perangkat keras

| BME280 | ESP32-S3 |
|---|---|
| VCC / VIN | 3V3 |
| GND | GND |
| SDA | GPIO 6 |
| SCL | GPIO 7 |

Pin lain: ubah `-DPIN_I2C_SDA=..` dan `-DPIN_I2C_SCL=..` di `firmware/platformio.ini`.

## 3. Build dan upload (VS Code + PlatformIO)

1. Buka folder `esp32/firmware`, pilih environment **both**, Build, Upload.
2. Serial Monitor 115200: harus muncul `#READY fw=2.0.0 ... algorithms=2 sensor=BME280`.
   Coba `INFO`, `SELFTEST` (6 vektor KAT harus PASS), `BENCH 1 50`, `PIPE 3 1000`, `MEM`.
3. Tutup Serial Monitor sebelum menjalankan alat Python.
4. Flash/RAM statis: build `baseline`, `ascon_only`, `tinyjambu_only`, catat baris `RAM:` dan `Flash:` dari output build,
   lalu hitung selisih terhadap `baseline`.

## 4. Mengambil data

```bash
pip install -r esp32/requirements.txt
python esp32/pc_tools/esp32_logger.py --list-ports
python esp32/pc_tools/kat_serial.py   --port COM12 --out results_proposal          # 1089 vektor per algoritma DI papan
python esp32/pc_tools/esp32_logger.py --port COM12 --out results_proposal --pipe-n 30 \
       --note "fw 2.0.0 env=both -O2, suhu ruang ..., catu USB laptop"
python analisis_proposal.py --results results_proposal                            # -> results_proposal/analisis/
```

Default logger = 31 percobaan x 1000 operasi x 4 payload x 2 algoritma = 248.000 baris (496.000 pengukuran).
Perkiraan waktu 7-10 menit, terutama untuk mengirim data lewat UART 115200. Jangan mencabut kabel selama BENCH.

## 5. Validasi

* KAT: `kat/LWC_AEAD_KAT_128_128.txt` (ascon-c, resmi tim ASCON) dan
  `kat/TinyJAMBU-128_v2_rweather-lwc-finalists.txt` (salinan pihak ketiga; sumbernya di `kat/README.txt`).
  Bila Anda memperoleh `LWC_AEAD_KAT_128_96.txt` dari paket submisi final-round NIST, letakkan di `kat/`; berkas itu dipakai lebih dulu.
* `SELFTEST` di papan memuat vektor count 1, 530, dan 1089 dari kedua berkas di atas.
* Setiap paket PIPE didekripsi ulang di PC (payload biner 16 B dicocokkan dengan nilai sensor).

## 6. Batasan (tulis di metodologi)

1. Implementasi = C referensi/portabel, tidak dioptimasi untuk Xtensa; hasil berlaku untuk kode dan flag `-O2` ini.
2. Kode berjalan dari flash lewat cache; pemanasan mengurangi tetapi tidak menghilangkan efek cache.
3. `t_tx` di PIPE = kirim hex lewat UART (2x ukuran byte), bukan waktu kripto.
4. Energi tidak diukur. Keamanan, kinerja, dan efisiensi sumber daya adalah dimensi terpisah.
5. Kunci demo `000102...0F` ada di kode: hanya untuk benchmark.

## 7. Masalah umum

| Gejala | Kemungkinan penyebab dan tindakan |
|---|---|
| Tidak ada keluaran di Serial Monitor | port USB native dipakai padahal firmware keluar lewat UART0: pindah ke port UART atau pakai env `both_usbcdc`; baud harus 115200 |
| `Tidak bisa membuka COMx` | Serial Monitor PlatformIO masih terbuka, atau nama port salah (`--list-ports`) |
| `sensor=NONE` | jalankan `I2C`: periksa kabel/3V3; chip-ID 0x58 berarti BMP280 |
| `timeout ... menunggu balasan` | env `baseline` terunggah, papan hang, atau baud salah |
| Build gagal | kirim seluruh log; kemungkinan perbedaan API library atau versi platform |
| Papan reboot-loop setelah upload | varian modul dengan PSRAM octal: tambahkan `board_build.arduino.memory_type = qio_opi` di `[env]` |

## 8. Uji di PC tanpa papan (hanya uji alur)

```bash
cd esp32/host_test && make            # Linux/macOS/WSL; butuh gcc dan g++
python crossmatch.py ./xcheck         # C vs Python
python ../pc_tools/esp32_logger.py --port "exec:$PWD/fw_host" --out /tmp/uji
```

Data dari mode ini otomatis ditandai `host_stub` di `report.html` dan grafik: waktunya **bukan** data ESP32.
`HOST_NO_SENSOR=1` mensimulasikan sensor tidak terpasang.

## 9. Struktur

```
esp32/
  firmware/            proyek PlatformIO (src/: main.cpp, config.h, aead.h, ascon_aead128_wrap.c, ascon_aead128/, tinyjambu128.c)
  pc_tools/            esp32_logger.py, kat_serial.py, serial_link.py
  host_test/           stub Arduino, Makefile, xcheck.c, crossmatch.py (uji di PC)
  requirements.txt
```
