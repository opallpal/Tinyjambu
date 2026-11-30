# Benchmark ASCON-128 vs TinyJAMBU-128 di ESP32-S3 + BME280

Versi perangkat keras dari program simulasi di folder induk. Satu firmware memuat **kedua algoritma dengan
antarmuka dan harness yang sama**; PC hanya bertugas memerintah, merekam, dan menganalisis.

> **Status verifikasi (baca dulu).** Kode ini **belum pernah dikompilasi untuk Xtensa/ESP32-S3 dan belum pernah
> dijalankan di papan**, karena lingkungan tempat saya mengerjakannya tidak punya PlatformIO maupun papan Anda.
> Yang sudah saya uji: (1) inti kripto C identik dengan `crypto_utils.py` pada 1.400 kombinasi panjang AD/plaintext
> (x86, ASan+UBSan, 0 selisih) dan lolos vektor NIST ASCON count=1; (2) `main.cpp` dikompilasi tanpa peringatan untuk
> keempat environment memakai stub Arduino lalu dijalankan di PC; (3) logger, KAT-serial, dan `analyze.py` berjalan
> ujung-ke-ujung terhadap firmware itu. Yang **belum** terbukti: build PlatformIO sungguhan, API library BME280 di papan,
> pin I2C pada papan Anda, dan seluruh angka waktu/memori. Bila build gagal, kirim log lengkapnya.

## 1. Cara kerja

```
 BME280 --I2C--> ESP32-S3 (firmware) --UART/USB--> PC (Python)
                   |                                  |
   sensor -> payload JSON -> enkripsi AEAD -> kirim   esp32_logger.py: kirim perintah, rekam CSV,
   (waktu tiap tahap dicatat terpisah)                dekripsi ulang tiap paket di PC (uji ujung-ke-ujung)
                                                      kat_serial.py : uji vektor resmi NIST di perangkat
                                                      analyze.py    : tabel, uji statistik, grafik, report.html
```

Firmware menunggu perintah per baris lewat Serial (115200 baud):

| Perintah | Fungsi | Mengukur |
|---|---|---|
| `INFO` | metadata: chip, clock nominal dan **terukur**, flag optimasi, sensor, algoritma | - |
| `I2C` | pindai bus I2C, baca chip-ID (0x60 = BME280, 0x58 = BMP280 tanpa kelembapan) | diagnosis kabel |
| `SELFTEST` | vektor NIST ASCON count=1 + 4 vektor regresi buatan Python (**bukan resmi**) | build benar |
| `BENCH [n]` | kripto murni 64/256/1024 B, enkripsi dan dekripsi, urutan algoritma **berselang-seling** per iterasi, payload identik, pemanasan 20x | siklus CPU dan µs |
| `PIPE [n] [ms]` | sensor -> payload JSON -> enkripsi -> kirim paket hex; **empat waktu dipisah** | µs per tahap |
| `KAT/KATD ...` | enkripsi/dekripsi satu vektor hex (dipakai `kat_serial.py`) | kesesuaian standar |
| `MEM` | heap, stack, ukuran sketch | memori runtime |

Metode ukur kripto: `ESP.getCycleCount()` di dalam critical section; overhead pembacaan timer dikalibrasi
(minimum 2000 pembacaan) dan dilaporkan di metadata; `µs = siklus / clock terukur`. Nonce acak (`esp_random`) dibuat
**di luar** jendela waktu. Tidak ada alokasi dinamis.

## 2. Perangkat keras

| BME280 | ESP32-S3 |
|---|---|
| VCC / VIN | 3V3 (jangan 5V kecuali modul Anda jelas bertuliskan toleran 5V) |
| GND | GND |
| SDA | GPIO 8 |
| SCL | GPIO 9 |
| SDO (bila ada) | GND = alamat 0x76, VCC = 0x77 (firmware mencoba keduanya) |

Pin lain boleh dipakai: ubah `-DPIN_I2C_SDA=..` dan `-DPIN_I2C_SCL=..` di `firmware/platformio.ini`.
Sensor yang dijual sebagai "BME280" kadang sebenarnya **BMP280** (tanpa kelembapan). Perintah `I2C` akan menunjukkan
chip-ID; jika 0x58, firmware memakai nilai sintetis berlabel `SYNTH` dan Anda perlu sensor BME280 asli untuk data nyata.

## 3. Menjalankan di VS Code (PlatformIO)

1. Pasang VS Code, lalu ekstensi **PlatformIO IDE** (tunggu instalasi selesai; butuh internet).
2. **File > Open Folder** dan pilih folder `esp32/firmware` (bukan folder induk). Build pertama mengunduh toolchain
   (beberapa menit).
3. Colok papan ke port USB berlabel **UART** (pada DevKitC-1 ada dua port; yang berlabel UART memakai CP210x/CH340).
   Bila driver belum ada, pasang driver CP210x/CH340. Hanya punya port USB native? Pakai environment `both_usbcdc`
   (waktu transmisi pada mode itu bukan UART).
4. Pilih environment di status bar bawah (ikon "Switch PlatformIO Project Environment"): **both** untuk data skripsi.
5. Klik **Build** (centang), lalu **Upload** (panah). Gagal upload? Tahan tombol BOOT, tekan RST, lepas BOOT, ulangi Upload.
6. Klik **Serial Monitor** (ikon colokan). Anda harus melihat `#READY ... algorithms=2 sensor=BME280`. Ketik:
   `INFO`, `I2C`, `SELFTEST`, `PIPE 3 1000`, `BENCH 50`.
7. **Tutup Serial Monitor** sebelum memakai alat Python: hanya satu program boleh membuka port.

Versi yang dikunci: `espressif32@6.9.0` (Arduino core 2.0.17, saya cek rilisnya ada), Adafruit BME280 Library 2.2.4,
Adafruit Unified Sensor 1.1.14. Catat versi yang benar-benar terpasang di bab metodologi.

## 4. Mengambil data untuk skripsi

Di terminal VS Code (folder induk `benchmark-lwc`):

```bash
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS: source .venv/bin/activate
pip install -r esp32/requirements.txt

python esp32/pc_tools/esp32_logger.py --list-ports
python esp32/pc_tools/esp32_logger.py --port COM5 --out results_esp32 --iters 500 --pipe-n 30 \
       --note "env=both -O2, suhu ruang ..., catu USB laptop"
python esp32/pc_tools/kat_serial.py   --port COM5 --out results_esp32      # setelah berkas KAT resmi ada di kat/
python analyze.py --results results_esp32                                  # -> results_esp32/report.html
```

Logger berhenti bila `SELFTEST` gagal, mencatat dekripsi gagal, dan **mendekripsi ulang setiap paket PIPE di PC**.
Keluaran: `crypto_only_results.csv` (mentah, termasuk `enc_cycles`/`dec_cycles`), `pipeline_results.csv`,
`memori_perangkat.txt`, `run_metadata.json`, lalu ringkasan, grafik, dan `report.html` dari `analyze.py`.

Saran desain eksperimen (asumsi saya, bukan keharusan): ulangi seluruh sesi minimal 3 kali dengan reset papan di antaranya
dan bandingkan antar-sesi; jaga suhu ruang dan catu daya tetap; jangan membuka aplikasi serial lain; jalankan `PIPE`
dengan jeda 1000 ms agar tidak menumpuk dengan pembacaan sensor.

### Flash dan RAM (per algoritma)

Build tiap environment, salin dua baris `RAM:` dan `Flash:` dari output PlatformIO, lalu hitung selisih terhadap `baseline`
(biaya algoritma = selisih, bukan total). Isi tabel ini dari output build Anda sendiri:

| Environment | Flash (byte) | RAM statis (byte) | Delta Flash vs baseline | Delta RAM vs baseline |
|---|---|---|---|---|
| baseline | [DATA BENCHMARK] | [DATA BENCHMARK] | 0 | 0 |
| ascon_only | [DATA BENCHMARK] | [DATA BENCHMARK] | [DATA BENCHMARK] | [DATA BENCHMARK] |
| tinyjambu_only | [DATA BENCHMARK] | [DATA BENCHMARK] | [DATA BENCHMARK] | [DATA BENCHMARK] |
| both | [DATA BENCHMARK] | [DATA BENCHMARK] | [DATA BENCHMARK] | [DATA BENCHMARK] |

Pemakaian stack per algoritma **tidak diukur** oleh program ini.

## 5. Validasi: yang sudah dan belum

* **ASCON-128:** lolos vektor NIST count=1 (di perangkat lewat `SELFTEST`). Itu hanya PT dan AD kosong; jalur multi-blok
  baru terbukti lewat KAT lengkap (`kat_serial.py`) atau, sementara, lewat kecocokan dengan Python (1.400 kasus).
* **TinyJAMBU-128:** **belum ada bukti kesesuaian bit-exact dengan standar.** Vektor `REGRESI_PY` hanya membuktikan C
  sama dengan Python, dan Python ditulis dari spesifikasi yang sama oleh orang yang sama, jadi kesalahan interpretasi
  akan ikut terbawa di keduanya. Letakkan `LWC_AEAD_KAT_128_96.txt` **resmi** NIST di `kat/`, jalankan `kat_serial.py`;
  baru setelah lolos penuh Anda boleh menulis "sesuai spesifikasi". Jangan melanjutkan ke bab hasil bila gagal.
* `kat_serial.py` tidak dapat memeriksa keaslian berkas KAT; jangan memakai berkas buatan sendiri sebagai bukti.
* Varian ASCON di sini adalah **Ascon-128 v1.2**, bukan Ascon-AEAD128 (NIST SP 800-232).

## 6. Batasan (tulis di metodologi)

1. Implementasi = **C portabel gaya referensi**, tidak dioptimasi untuk Xtensa. ASCON memakai operasi 64-bit pada CPU
   32-bit, TinyJAMBU memakai operasi 32-bit; ini kemungkinan memengaruhi peringkat, tetapi itu dugaan saya
   (**estimasi/asumsi, bukan hasil eksperimen**). Hasil berlaku untuk implementasi ini dan flag `-O2` ini saja.
2. Kode berjalan dari flash lewat cache; pemanasan mengurangi tetapi tidak menghilangkan efek cache. Interupsi inti
   yang sama dimatikan selama pengukuran, inti lain tetap berjalan.
3. `t_tx` = pengiriman paket **dalam hex** lewat UART 115200 + `flush()`; ukuran hex = 2x byte, sehingga ini terutama
   mencerminkan jumlah byte (tag 16 B vs 8 B), bukan kecepatan algoritma. `t_sensor` (sekitar milidetik, ditentukan
   sensor/I2C) jauh melebihi waktu enkripsi: jangan mencampur ketiganya.
4. Energi tidak diukur. Keamanan, kinerja, dan efisiensi sumber daya adalah tiga dimensi terpisah: algoritma yang lebih cepat
   atau lebih hemat RAM tidak otomatis lebih aman.
5. Kunci demo (`000102...0F`) ada di kode: hanya untuk benchmark.
6. Pengukuran dan sensor tersambung ke satu papan; variasi antar-papan, suhu chip, dan catu daya adalah faktor tak terkontrol.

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
  firmware/            proyek PlatformIO (src/: main.cpp, config.h, aead.h, ascon128.c, tinyjambu128.c)
  pc_tools/            esp32_logger.py, kat_serial.py, serial_link.py
  host_test/           stub Arduino, Makefile, xcheck.c, crossmatch.py (uji di PC)
  requirements.txt
```
