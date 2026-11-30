/*
 * config.h - semua pengaturan yang mungkin perlu Anda ubah ada di sini.
 */
#ifndef CONFIG_H
#define CONFIG_H

#define FW_VERSION "1.1.1"

/* Identitas perangkat; dipakai sebagai Associated Data (AD) dan di payload. */
#ifndef DEVICE_ID
#define DEVICE_ID "ESP32S3-01"
#endif

/* Kunci DEMO untuk benchmark. Sama dengan KAT NIST (000102...0F).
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

/* Benchmark kripto murni (perintah BENCH) */
#define BENCH_SEED 2026u
#define BENCH_WARMUP 20            /* enkripsi+dekripsi pemanasan per algoritma per ukuran */
#define BENCH_DEFAULT_ITERS 500
#define BENCH_MAX_ITERS 1000       /* batas buffer hasil di RAM (2 algoritma x 2 x 4 B x iters) */
#define BENCH_SIZES { 64, 256, 1024 }
#define BENCH_NSIZES 3
#define MAX_PAYLOAD 1024

/* Pipeline sensor -> payload -> enkripsi -> transmisi (perintah PIPE) */
#define PIPE_DEFAULT_N 20
#define PIPE_DEFAULT_INTERVAL_MS 1000

#define LINE_BUF 1400              /* panjang maksimum satu baris perintah */

#endif /* CONFIG_H */
