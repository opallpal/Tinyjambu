/*
 * config.h - semua pengaturan yang mungkin perlu Anda ubah ada di sini.
 * Nilai default mengikuti BAB II proposal (Tabel 2.4) dengan 31 percobaan x 1000 operasi.
 */
#ifndef CONFIG_H
#define CONFIG_H

#define FW_VERSION "2.0.0"

/* Associated Data 8 byte tetap = ID perangkat (6 byte ASCII) || versi format payload (uint16 little-endian).
 * Sama untuk kedua algoritma. */
#ifndef DEVICE_ID
#define DEVICE_ID "S3-N01"          /* tepat 6 karakter */
#endif
#define PAYLOAD_FORMAT_VERSION 1u
#define AD_LEN 8

/* Kunci DEMO untuk benchmark (000102...0F, sama dengan kunci di berkas KAT).
 * JANGAN dipakai untuk sistem nyata: kunci ada di kode sumber dan di repo. */
#define DEMO_KEY_HEX "000102030405060708090A0B0C0D0E0F"

/* Pin I2C ke BME280. Ubah di platformio.ini (-DPIN_I2C_SDA=..) atau di sini. */
#ifndef PIN_I2C_SDA
#define PIN_I2C_SDA 6
#endif
#ifndef PIN_I2C_SCL
#define PIN_I2C_SCL 7
#endif
#define I2C_FREQ_HZ 100000u

#define SERIAL_BAUD 115200

/* Lampu status: LED RGB (WS2812) di papan. 0 = tidak pernah menyala (untuk pengukuran "murni" tanpa kode lampu).
 * Pin: GPIO48 pada DevKitC-1 v1.0, GPIO38 pada v1.1. Ubah di platformio.ini (-DPIN_RGB_LED=38) bila lampu tidak menyala.
 * Lampu HANYA diubah di luar jendela pengukuran waktu (tidak pernah di dalam time_cycles_critical). */
#ifndef STATUS_LED
#define STATUS_LED 1
#endif
#ifndef PIN_RGB_LED
#define PIN_RGB_LED 48
#endif
#ifndef LED_LEVEL
#define LED_LEVEL 24               /* kecerahan 1-255; kecil = tidak menyilaukan */
#endif

/* ---- Benchmark kripto murni (perintah BENCH) - Tabel 2.4 ----
 * Payload: data BME280 asli 16/64/256 B = 1/4/16 rekaman 16 B berurutan
 * (100 hasil baca direkam dulu, lalu dipakai bergiliran dengan urutan yang sama untuk kedua algoritma). */
#define BENCH_TRIALS 31            /* jumlah percobaan (putaran) */
#define BENCH_OPS 1000             /* operasi enkripsi+dekripsi per percobaan per kombinasi */
#define BENCH_WARMUP 100           /* operasi pemanasan per kombinasi, tidak dicatat */
#define BENCH_SYN_SIZES { 16, 64, 256 }   /* nama lama; kini ukuran payload BME */
#define BENCH_N_SYN 3                     /* jumlah ukuran payload */
#define BME_PAYLOAD_LEN 16
#define BME_RECORDS 100
#define C0_SAMPLES 10000           /* pengukuran kosong untuk overhead pengukuran C0 (median) */
#define MAX_PAYLOAD 256

/* Pipeline sensor -> payload -> enkripsi -> transmisi (perintah PIPE) */
#define PIPE_DEFAULT_N 20
#define PIPE_DEFAULT_INTERVAL_MS 1000

/* Pengukuran stack per algoritma (perintah MEM): task terpisah dengan stack sebesar ini. */
#define STACK_PROBE_BYTES 8192

#define LINE_BUF 1400              /* panjang maksimum satu baris perintah */

/* ---- Uji kanal (perintah CHAN): enkripsi + kirim + tunggu ACK dari laptop; waktu putar-balik (RTT) diukur jam ESP32 ----
 * Payload, jumlah percobaan, operasi, pemanasan, dan urutan algoritma sama dengan BENCH. Kanal: UART atau MQTT.
 * Pada MQTT, topik: lwc/<DEVICE_ID>/up (ESP32 -> laptop) dan lwc/<DEVICE_ID>/down (laptop -> ESP32), QoS 1. */
#ifndef LINK_MQTT
#define LINK_MQTT 0                /* 1 = ikutkan WiFi + MQTT (env "both"); 0 = UART saja */
#endif
#define HELLO_WAIT_MS 8000         /* saat boot: tunggu laptop menyapa lewat serial; tidak ada = mode MQTT */
#define CHAN_ACK_TIMEOUT_UART_US 2000000
#define CHAN_ACK_TIMEOUT_MQTT_US 5000000

#endif /* CONFIG_H */
