# Paket uji dua papan: ASCON (papan A) vs TinyJAMBU (papan B), 31 percobaan x 1000 operasi

Semua perintah dijalankan di **PowerShell**, di folder `work` (folder yang berisi folder `esp32`).
Nomor COM di bawah mengikuti keadaan terakhir: **papan A = COM15** (SER 5C83131004, ASCON) dan **papan B = COM16**
(SER 5C83030254, TinyJAMBU). Nomor COM menempel pada soket USB laptop, jadi jangan menukar soket.
Kalau berbeda, cek dengan: `python -m serial.tools.list_ports -v` (cari dua baris CH343).

## Isi paket (salin SEMUA file ke folder `work`)

| File | Fungsi |
|---|---|
| terapkan_payload_bme.py | ubah payload uji jadi data BME280 asli 16/64/256 B (tanpa SYN), sesuai proposal revisi |
| patch_read_sensor.py | baca ulang bacaan sensor yang rusak (sensor dipakai bersama dua papan) |
| flash_dua_papan.bat | flash papan A (ascon_only) dan papan B (tinyjambu_only) |
| lihat_suhu.py | tampilkan suhu, RH, tekanan langsung di terminal (cek sensor per papan) |
| jalankan_dua_papan.bat | menjalankan uji UART di kedua papan, dua jendela |
| cek_bme_dua_papan.py | periksa bacaan sensor yang terekam (nilai tidak masuk akal, selisih antar-papan) |
| analisis_dua_papan.py | analisis akhir untuk dua folder hasil (uji independen, koreksi Holm) |

## Urutan kerja

### A. Persiapan (sekali)
1. Salin semua file paket ke `work`.
2. `python terapkan_payload_bme.py`  -> harus tercetak `OK` untuk 4 berkas. Kalau ada "tidak cocok persis", berhenti dan kirim pesannya.
3. `python patch_read_sensor.py`  -> harus tercetak `OK: read_sensor() diubah`.
4. `.\flash_dua_papan.bat COM15 COM16`  -> kedua papan harus `SUCCESS`. Catat MAC dari log (untuk dokumentasi).

### B. Cek sensor
5. Sensor ke hub: VIN hanya ke 3V3 papan A; GND, SDA (terminal 6), SCL (terminal 7) ke kedua papan.
6. `python lihat_suhu.py --port COM15 --n 5` lalu `python lihat_suhu.py --port COM16 --n 5`
   Syarat lanjut: kedua papan "sensor BME280 terbaca", RH sekitar 50-70 % (BUKAN 0), suhu kedua papan selisih beberapa persepuluh derajat.
   Kalau RH 0: cabut USB kedua papan 10 detik, colok lagi, ulangi.

### C. Uji kecil (wajib sebelum uji resmi)
7. `.\jalankan_dua_papan.bat COM15 COM16 30 1 100`  (1 percobaan x 100 operasi; data masuk folder `_uji`, bukan untuk skripsi)
   Biarkan dua jendela terbuka sampai selesai. Jangan ditutup.
8. `python cek_bme_dua_papan.py results_uart_ascon_uji results_uart_tinyjambu_uji`
   Syarat lanjut: "Bacaan mencurigakan total" kecil dan tidak mengelompok. Bacaan rusak yang masih lolos akan terdaftar per baris.
9. Simpan data uji: `Rename-Item results_uart_ascon_uji results_uart_ascon_uji1` dan `Rename-Item results_uart_tinyjambu_uji results_uart_tinyjambu_uji1`.

### D. Uji resmi 31 x 1000 (UART)
Sebelum mulai: laptop dicolok charger dan jangan masuk mode tidur; tutup Serial Monitor PlatformIO; jeda sinkronisasi OneDrive
untuk folder `work` selama uji (file CSV besar ditulis terus); jangan menyentuh kabel sensor atau USB sampai selesai.
10. `.\jalankan_dua_papan.bat COM15 COM16 30`
    Skrip menolak jalan bila folder `results_uart_ascon` atau `results_uart_tinyjambu` sudah ada (agar data lama tidak tertimpa).
    Dua jendela berjalan: SELFTEST, BENCH, PIPE, CHAN, MEM, lalu KAT. Perkiraan waktu mengikuti yang dicetak jendela (CHAN bisa lebih dari satu jam).
11. Setelah KEDUA jendela selesai: `python cek_bme_dua_papan.py results_uart_ascon results_uart_tinyjambu`
12. `python analisis_dua_papan.py --ascon results_uart_ascon --tinyjambu results_uart_tinyjambu`
    Hasil di folder `analisis_dua_papan` (ringkasan.md, tabel CSV, grafik PNG).

### E. Setelah UART selesai
MQTT dikerjakan terpisah (broker Mosquitto di laptop, tiap papan punya DEVICE_ID dan client id sendiri). Jangan dicampur dengan data UART.

## Yang harus dicatat untuk skripsi (reproducibility)
- MAC dan nomor seri tiap papan; chip ESP32-S3 revisi, kristal 40 MHz, 240 MHz; profil PlatformIO (N8, 8 MB flash, tanpa PSRAM).
- espressif32@6.9.0, Arduino core 2.0.17, flag -O2; Adafruit BME280 2.2.4, Unified Sensor 1.1.14, BusIO 1.17.4 (tidak dipatok versinya).
- Ukuran image tiap env (bukan ukuran algoritma saja; kurangkan env `baseline` bila ingin ukuran algoritma).
- Satu sensor BME280 dipakai bersama dua papan; bacaan rusak dibaca ulang (maks 4x) dan sisanya dilaporkan, bukan dibuang diam-diam.
- Uji beda memakai uji INDEPENDEN (bukan berpasangan) karena dua papan berjalan terpisah dan bersamaan.

## Batasan yang harus ditulis jujur
- Algoritma dan papan berbeda sekaligus: selisih waktu memuat pengaruh algoritma dan pengaruh unit papan.
- Dua papan membaca satu sensor di satu jalur I2C: tabrakan bisa merusak sebagian bacaan; waktu enkripsi tidak bergantung pada nilai sensor.
- RTT UART memuat ukuran paket yang berbeda antar-algoritma (nonce dan tag).
- Data uji dari `fw_host` (firmware di PC) BUKAN data ESP32, dan tidak boleh masuk skripsi.
