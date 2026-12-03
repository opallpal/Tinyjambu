# Benchmark ASCON-AEAD128 vs TinyJAMBU-128 di ESP32-S3 + BME280 (firmware 2.0.0)

Firmware dan alat PC untuk BAB II proposal, dengan **31 percobaan x 1000 operasi**. Satu firmware memuat kedua
algoritma dengan antarmuka dan harness yang sama; PC hanya memerintah, merekam, dan menganalisis.

> **Status verifikasi.** Firmware 2.0.0 **belum dikompilasi untuk Xtensa dan belum dijalankan di papan** (perubahan dibuat
> di lingkungan tanpa PlatformIO dan tanpa papan). Yang sudah diuji di PC (gcc x86, `-Wall -Wextra`, 0 peringatan, juga
> dengan ASan/UBSan): KAT 1089/1089 untuk kedua algoritma (langsung dan lewat `kat_serial.py`), C sama dengan Python pada
> 1.400 kasus, alur logger -> analisis ujung-ke-ujung dengan 31 x 1000 operasi, dan uji kanal CHAN lewat UART (pipa) serta
> lewat broker MQTT sungguhan (jembatan `host_test/mqtt_bridge.py`). **Kode WiFi/MQTT di sisi ESP32 (`io_link.h`) hanya
> diperiksa sintaksnya terhadap stub API `256dpi/MQTT` buatan sendiri; belum dikompilasi dengan pustaka aslinya.** Data lama di `results_esp32_*` dibuat dengan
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
| Satu core, Wi-Fi/BT mati, tanpa cetak serial di jendela ukur, buffer statis SRAM internal, interupsi mati selama satu operasi | `loop()` berjalan di task Arduino yang disematkan ke core 1 (`#INFO core=`); critical section per operasi; data dicetak setelah tiap blok. **WiFi mati pada mode UART** (BENCH ditolak di mode MQTT) |
| **Uji kanal UART dan MQTT** (revisi): tujuan sama, metode kirim beda | perintah `CHAN`; kripto murni + kirim + ACK; RTT dari jam ESP32 (bagian 4) |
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

## 4. Uji kanal: UART (kabel ke laptop) dan MQTT (WiFi)

Tujuan pengujian sama; yang beda cara paket terenkripsi dikirim. Papan **memilih kanal sendiri saat boot** (env `both`):

| Kondisi saat boot | Kanal | WiFi |
|---|---|---|
| Laptop menyapa lewat kabel serial (alat Python mengirim `HELLO`, atau Anda mengetik apa pun di Serial Monitor) dalam 8 detik | **UART** | mati |
| Tidak ada sapaan dalam 8 detik (papan di charger) dan `src/secrets.h` terisi | **MQTT**: WiFi ke Mosquitto di laptop | aktif |
| Papan di mode MQTT lalu ada aktivitas di kabel serial | pindah ke UART, WiFi dimatikan | mati |

Alur satu paket pada `CHAN` (sama di kedua kanal): enkripsi diukur murni (critical section, siklus mentah) -> paket
`nonce||ciphertext||tag` diubah ke hex (di luar jendela RTT) -> kirim -> **laptop langsung membalas ACK** -> ESP32 mencatat
**RTT** dengan jamnya sendiri (tanpa sinkron jam). Laptop mendekripsi dan memverifikasi belakangan di thread terpisah
(tidak masuk RTT). Pemanasan 100 paket per blok memakai jalur yang sama dan tidak dicatat. Payload, urutan bergantian, dan
31 percobaan x 1000 operasi x 4 payload x 2 algoritma = **248.000 paket per kanal**. Perkiraan kasar (hitungan, bukan hasil ukur): UART sekitar 2 jam karena 115200 baud, MQTT sekitar 1-1,5 jam.
Hasil per blok tersimpan bertahap; `--skip-chan` menjalankan kripto murni saja, `--skip-bench --skip-pipe` hanya CHAN.

Persiapan sekali (semua di **laptop** yang menjalankan broker):
1. Pasang Mosquitto. Buat `mosquitto_lwc.conf` berisi dua baris: `listener 18830 0.0.0.0` dan `allow_anonymous true`.
   Jalankan: `mosquitto -c mosquitto_lwc.conf -v` (Windows: `"C:\Program Files\mosquitto\mosquitto.exe" -c mosquitto_lwc.conf -v`).
   Port 18830 dipilih agar tidak bentrok dengan service Mosquitto bawaan Windows (1883).
2. Izinkan port 18830 di firewall Windows (jaringan Private). Laptop dan ESP32 harus satu WiFi **2,4 GHz** (atau hotspot 2,4 GHz).
3. Salin `firmware/src/secrets.example.h` menjadi `secrets.h`, isi SSID, password, IP laptop (`ipconfig`), port 18830.
   `secrets.h` ada di `.gitignore`; jangan dikirim ke siapa pun.
4. Upload env **both**.

Tahap A, kanal UART (USB ke laptop; BENCH + PIPE + CHAN + MEM):
```bash
pip install -r esp32/requirements.txt
python esp32/pc_tools/kat_serial.py   --port COM12 --out results_proposal
python esp32/pc_tools/esp32_logger.py --port COM12 --out results_proposal --note "fw 2.0.0 env=both -O2, ..."
```
Tahap B, kanal MQTT (cabut dari laptop, colok ke charger/stopkontak; tunggu sekitar 15 detik; broker tetap jalan di laptop):
```bash
mosquitto_sub -p 18830 -t "lwc/#" -v        # opsional, terminal laptop lain: harus muncul "#READY ... mode=MQTT"
python esp32/pc_tools/esp32_logger.py --port mqtt:127.0.0.1:18830:S3-N01 --out results_proposal --note "MQTT QoS1, WiFi ..., jarak ..., charger"
python analisis_proposal.py --results results_proposal
```
Tahap B memakai folder keluaran yang sama; berkasnya tidak saling menimpa (`channel_results_uart.csv`, `channel_results_mqtt.csv`,
`run_metadata_mqtt.json`). Hasil: `analisis/ringkasan_kanal.md`, `tabel_kanal_*.csv`, `fig_kanal_rtt_vs_payload.png`.

Hal yang perlu dicek pada data nyata:
* `channel_verifikasi_*.csv`: kolom gagal harus 0. `timeout`/`tautan_putus` pada ringkasan harus 0 atau sangat kecil.
* RTT MQTT yang melompat ke kelipatan ~40 ms adalah tanda Nagle/ACK-tertunda (firmware sudah memanggil `setNoDelay(true)`; alat PC
  sudah memasang `TCP_NODELAY`). Pada uji PC awal, tanpa itu RTT 88 ms; dengan itu 0,9 ms.
* Catat RSSI WiFi (`INFO`), jarak ke router, dan beban jaringan; kondisi WiFi tidak dikendalikan dan masuk batasan.
* Selisih RTT antar-algoritma sebagian berasal dari ukuran paket (ASCON: nonce 16 + tag 16 B; TinyJAMBU: nonce 12 + tag 8 B).
* Perintah `PIPE` hanya di mode UART; `BENCH` ditolak di mode MQTT (WiFi harus mati saat kripto murni).

## 4b. Mengambil data kripto murni saja (UART)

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
3. `t_tx` di PIPE = kirim hex lewat UART (2x ukuran byte), bukan waktu kripto. RTT pada CHAN mencakup transmisi, broker (MQTT),
   dan waktu laptop membalas ACK; klien MQTT di firmware tidak melakukan retransmisi aplikasi (tanpa ACK = timeout, dicatat).
   Waktu enkripsi pada CHAN-MQTT diukur dengan radio WiFi aktif; jangan dicampur dengan data BENCH.
4. Energi tidak diukur. Keamanan, kinerja, dan efisiensi sumber daya adalah dimensi terpisah.
5. Kunci demo `000102...0F` ada di kode: hanya untuk benchmark.

## 7. Masalah umum

| Gejala | Kemungkinan penyebab dan tindakan |
|---|---|
| Tidak ada keluaran di Serial Monitor | port USB native dipakai padahal firmware keluar lewat UART0: pindah ke port UART atau pakai env `both_usbcdc`; baud harus 115200 |
| Papan tidak masuk mode MQTT | `secrets.h` belum diisi/salah; WiFi 5 GHz; broker tidak mendengarkan di `0.0.0.0` atau firewall menutup port; lihat `#MODE ...` di Serial Monitor saat boot |
| `--port MQTT dipilih, tetapi papan tidak menjawab` | papan belum selesai boot (tunggu 15 detik), device/topik beda (`S3-N01`), atau kabel serial masih terhubung (papan pindah ke UART) |
| Build gagal di `MQTT.h` / `setNoDelay` | versi pustaka beda: ganti `256dpi/MQTT@2.5.1` di `platformio.ini` ke versi yang terpasang dan kirim log |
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
  firmware/            proyek PlatformIO (src/: main.cpp, io_link.h, secrets.example.h, config.h, aead.h, ascon_aead128_wrap.c, ascon_aead128/, tinyjambu128.c)
  pc_tools/            esp32_logger.py, chan_runner.py, kat_serial.py, serial_link.py (UART, exec:, mqtt:)
  host_test/           stub Arduino, Makefile, xcheck.c, crossmatch.py, mqtt_bridge.py (uji di PC)
  requirements.txt
```
