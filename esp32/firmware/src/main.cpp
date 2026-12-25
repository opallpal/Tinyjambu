/*
 * main.cpp - firmware benchmark ASCON-AEAD128 vs TinyJAMBU-128 pada ESP32-S3 + BME280 (sesuai BAB II proposal).
 *
 * Kendali lewat Serial (UART, 115200 8N1), satu perintah per baris:
 *   HELP | INFO | I2C | LED TEST | SELFTEST | MEM
 *   BENCH [trials] [ops]     kripto murni, default 31 percobaan x 1000 operasi x 4 payload x 2 algoritma
 *   PIPE [n] [interval_ms]   sensor -> payload 16 B -> enkripsi -> transmisi, waktu tiap tahap dipisah
 *   KAT  <ALG> <key> <nonce> <ad|-> <pt|->     enkripsi satu vektor (hex), balasan "K,ENC,<ct||tag>"
 *   KATD <ALG> <key> <nonce> <ad|-> <ct|->     dekripsi satu vektor (hex), balasan "K,DEC,OK,<pt>" / "K,DEC,FAIL"
 *
 * Kelas baris keluaran (agar mudah diparse PC):
 *   #...   informasi/metadata          B,...  awal satu blok BENCH      R,...  satu operasi BENCH / satu baris PIPE
 *   P,...  paket terenkripsi (PIPE)    K,...  balasan KAT                !...   galat
 *
 * Pengukuran waktu kripto: ESP.getCycleCount() (cycle counter CPU) di dalam critical section
 * (interupsi inti ini dimatikan selama SATU operasi). Nilai yang dicetak = siklus MENTAH;
 * overhead pengukuran C0 (median 10.000 pengukuran kosong) dicetak terpisah dan dikurangkan di PC.
 * Tidak ada alokasi dinamis; semua buffer statis di SRAM internal.
 */
#include <Arduino.h>
#include <Wire.h>
#include <Adafruit_BME280.h>
#include <esp_timer.h>
#include <esp_system.h>
#include <esp_heap_caps.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "aead.h"
#include "config.h"
#include "io_link.h"

/* ------------------------------------------------------------------ state global */
static const aead_algo_t *g_algs[2];
static int g_nalgs = 0;

static_assert(sizeof(DEVICE_ID) - 1 == 6, "DEVICE_ID harus tepat 6 karakter (AD = 6 B ID + 2 B versi format)");

static uint8_t g_key[16];
static uint8_t g_pt[MAX_PAYLOAD];
static uint8_t g_ct[MAX_PAYLOAD + 16];
static uint8_t g_dec[MAX_PAYLOAD + 16];
static uint8_t g_ad[AD_LEN];
static const size_t g_adlen = AD_LEN;

/* hasil satu blok BENCH (satu algoritma x satu payload x satu percobaan); dicetak setelah blok selesai */
static uint32_t g_enc_cyc[BENCH_OPS];
static uint32_t g_dec_cyc[BENCH_OPS];
static uint8_t g_dec_ok[BENCH_OPS];
static uint8_t g_bme_rec[BME_RECORDS][BME_PAYLOAD_LEN];   /* 100 hasil baca BME280 yang direkam sebelum BENCH */

/* nonce = penghitung pesan 64 bit (little-endian di 8 byte pertama), sisanya nol; satu penghitung per algoritma.
 * Naik setiap pesan sehingga tidak berulang selama satu sesi (kunci sama). Dibuat DI LUAR jendela waktu. */
static uint64_t g_nonce_ctr[2] = {0, 0};

static volatile uint8_t g_sink;          /* mencegah kompiler membuang hasil */
static portMUX_TYPE g_mux = portMUX_INITIALIZER_UNLOCKED;
static uint32_t g_c0_median = 0;         /* overhead pengukuran C0: median siklus pengukuran kosong */
static uint32_t g_c0_min = 0, g_c0_max = 0;
static float g_mhz_measured = 240.0f;

static Adafruit_BME280 g_bme;
static bool g_sensor_ok = false;

/* ---- lampu status RGB -------------------------------------------------------------------------------
 * PUTIH redup = siap, menunggu perintah | BIRU = BENCH berjalan | HIJAU = PIPE berjalan (sensor nyata; terang saat
 * memproses paket, redup saat menunggu interval) | KUNING = peringatan: sensor tidak terdeteksi (idle) atau PIPE
 * memakai data SYNTH | MERAH = SELFTEST terakhir gagal atau BENCH terakhir mencatat dekripsi gagal.
 * Lampu hanya diubah di luar jendela pengukuran waktu. */
enum LedColor { LED_OFF, LED_WHITE, LED_BLUE, LED_GREEN, LED_GREEN_DIM, LED_AMBER, LED_AMBER_DIM, LED_RED };
static bool g_selftest_fail = false;
static bool g_run_fail = false;
static void led(LedColor c) {
#if STATUS_LED
    const unsigned L = LED_LEVEL, D = (LED_LEVEL / 4) ? (LED_LEVEL / 4) : 1, W = (LED_LEVEL / 3) ? (LED_LEVEL / 3) : 1;
    unsigned r = 0, g = 0, b = 0;
    switch (c) {
        case LED_WHITE: r = g = b = W; break;
        case LED_BLUE: b = L; break;
        case LED_GREEN: g = L; break;
        case LED_GREEN_DIM: g = D; break;
        case LED_AMBER: r = L; g = (L * 2) / 5; break;
        case LED_AMBER_DIM: r = D; g = (D * 2) / 5; break;
        case LED_RED: r = L; break;
        default: break;
    }
    neopixelWrite(PIN_RGB_LED, (uint8_t)r, (uint8_t)g, (uint8_t)b);
#else
    (void)c;
#endif
}
static void led_idle() { led((g_selftest_fail || g_run_fail) ? LED_RED : (g_sensor_ok ? LED_WHITE : LED_AMBER)); }
/* Pelangi tanpa merah (merah khusus masalah). Dipanggil hanya sesudah RTT dicatat, di luar jendela ukur. */
static void led_pelangi(uint32_t n) {
#if STATUS_LED
    static const uint8_t c[5][3] = {{24,18,0},{0,24,0},{0,24,24},{0,0,24},{20,0,24}};
    neopixelWrite(PIN_RGB_LED, c[n % 5][0], c[n % 5][1], c[n % 5][2]);
#else
    (void)n;
#endif
}
static bool scan_skip(int p) { return STATUS_LED && p == PIN_RGB_LED; }   /* pin lampu jangan disentuh pemindai I2C */
static uint8_t g_sensor_addr = 0;
static int g_sensor_chip = -1;

static Io io;                                          /* kanal aktif: UART atau MQTT (io_link.h) */
static char g_line[LINE_BUF];                          /* buffer perintah masuk */
static char g_out[2 * (MAX_PAYLOAD + 16) + 96];          /* buffer baris keluaran (hex) */

/* ------------------------------------------------------------------ util */
template <typename F>
static inline uint32_t time_cycles_critical(F f) {
    portENTER_CRITICAL(&g_mux);
    uint32_t t0 = ESP.getCycleCount();
    f();
    uint32_t t1 = ESP.getCycleCount();
    portEXIT_CRITICAL(&g_mux);
    return t1 - t0;
}

static inline float cyc_to_us(uint32_t c) { return (float)c / g_mhz_measured; }

static int hex2bytes(const char *s, uint8_t *out, size_t max) {
    if (s[0] == '-' && s[1] == 0) return 0;
    size_t n = strlen(s);
    if (n % 2 || n / 2 > max) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        int hi, lo;
        char a = s[2 * i], b = s[2 * i + 1];
        hi = (a >= '0' && a <= '9') ? a - '0' : (a >= 'a' && a <= 'f') ? a - 'a' + 10 : (a >= 'A' && a <= 'F') ? a - 'A' + 10 : -1;
        lo = (b >= '0' && b <= '9') ? b - '0' : (b >= 'a' && b <= 'f') ? b - 'a' + 10 : (b >= 'A' && b <= 'F') ? b - 'A' + 10 : -1;
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(n / 2);
}

static void bytes2hex(const uint8_t *in, size_t n, char *out) {
    static const char H[] = "0123456789ABCDEF";
    for (size_t i = 0; i < n; i++) { out[2 * i] = H[in[i] >> 4]; out[2 * i + 1] = H[in[i] & 15]; }
    out[2 * n] = 0;
}

static int alg_index(const aead_algo_t *a) {
    for (int i = 0; i < g_nalgs; i++)
        if (g_algs[i] == a) return i;
    return 0;
}

static const aead_algo_t *find_alg(const char *name) {
    for (int i = 0; i < g_nalgs; i++)
        if (!strcasecmp(name, g_algs[i]->name)) return g_algs[i];
    return NULL;
}

/* payload sintetis (proposal, Bahan Penelitian a): byte ke-i = (7i + 13) mod 256, sama untuk kedua algoritma */
static void fill_synth(uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)((7u * i + 13u) & 0xFFu);
}

static int alg_index(const aead_algo_t *a);

static void make_nonce(const aead_algo_t *a, uint8_t *nonce) {
    const int k = alg_index(a);
    const uint64_t c = ++g_nonce_ctr[k];
    memset(nonce, 0, a->nonce_len);
    for (int i = 0; i < 8; i++) nonce[i] = (uint8_t)(c >> (8 * i));
}

static void put32le(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t)x; p[1] = (uint8_t)(x >> 8); p[2] = (uint8_t)(x >> 16); p[3] = (uint8_t)(x >> 24);
}

/* ------------------------------------------------------------------ sensor */
static int g_i2c_err = 0;   /* kode galat Wire terakhir: 0 ok, 2/3 NACK, 4 lain, 5 timeout, 100 = baca 1 byte gagal */
static int i2c_chip_id(uint8_t addr) {
    Wire.beginTransmission(addr);
    Wire.write((uint8_t)0xD0);
    g_i2c_err = Wire.endTransmission(false);
    if (g_i2c_err != 0) return -1;
    if (Wire.requestFrom(addr, (uint8_t)1) != 1) { g_i2c_err = 100; return -1; }
    return Wire.read();
}

static int g_probe_tries = 0;      /* berapa kali deteksi sensor dicoba sejak boot */
static int g_probe_err[2] = {-1, -1};   /* galat Wire terakhir untuk 0x76 dan 0x77 */
static void init_sensor() {
    Wire.begin(PIN_I2C_SDA, PIN_I2C_SCL);
    Wire.setClock(I2C_FREQ_HZ);
    g_probe_tries++;
    const uint8_t cand[2] = {0x76, 0x77};
    for (int i = 0; i < 2 && !g_sensor_ok; i++) {
        int id = i2c_chip_id(cand[i]);
        g_probe_err[i] = g_i2c_err;
        if (id < 0) continue;
        g_sensor_addr = cand[i];
        g_sensor_chip = id;
        if (id == 0x60 && g_bme.begin(cand[i], &Wire)) {
            g_bme.setSampling(Adafruit_BME280::MODE_FORCED, Adafruit_BME280::SAMPLING_X1,
                              Adafruit_BME280::SAMPLING_X1, Adafruit_BME280::SAMPLING_X1,
                              Adafruit_BME280::FILTER_OFF);
            g_sensor_ok = true;
        }
    }
}

/* Sensor belum terdeteksi? Coba lagi (kabel longgar saat boot, modul belum siap). Dipanggil di INFO dan awal PIPE. */
static void ensure_sensor() {
    if (g_sensor_ok) return;
    init_sensor();
    if (g_sensor_ok) led_idle();
}

struct Reading { float t, h, p; const char *src; };

static Reading read_sensor(uint32_t seq) {
    Reading r;
    if (g_sensor_ok) {
        /* Sensor dipakai bersama dua papan di satu jalur I2C: transaksi yang tumpang tindih bisa merusak
         * bacaan. Bacaan di luar rentang fisik BME280 dibaca ulang (maks 4x, jeda acak 1-7 ms). */
        for (int tr = 0; tr < 4; tr++) {
            g_bme.takeForcedMeasurement();
            r.t = g_bme.readTemperature();
            r.p = g_bme.readPressure() / 100.0f;
            r.h = g_bme.readHumidity();
            if (r.t >= -40.0f && r.t <= 85.0f && r.h >= 0.5f && r.h <= 100.0f &&
                r.p >= 300.0f && r.p <= 1100.0f) break;
            delay(1 + (esp_random() % 7));
        }
        r.src = "BME280";
    } else {                       /* sensor tidak ada: nilai sintetis, DIBERI LABEL SYNTH */
        r.t = 25.0f + 0.01f * (float)(seq % 100);
        r.h = 60.0f + 0.02f * (float)(seq % 100);
        r.p = 1008.0f + 0.01f * (float)(seq % 100);
        r.src = "SYNTH";
    }
    return r;
}

/* payload sensor 16 B (proposal, Bahan Penelitian b): 4 bidang x 4 byte little-endian =
 * nomor urut, suhu (0,01 degC, int32), kelembapan (0,01 %RH), tekanan (Pa) */
static void pack_bme(uint8_t *buf, uint32_t seq, const Reading &r) {
    put32le(buf + 0, seq);
    put32le(buf + 4, (uint32_t)(int32_t)lroundf(r.t * 100.0f));
    put32le(buf + 8, (uint32_t)lroundf(r.h * 100.0f));
    put32le(buf + 12, (uint32_t)lroundf(r.p * 100.0f));   /* r.p dalam hPa -> Pa */
}

/* ------------------------------------------------------------------ perintah */
static void cmd_info() {
    ensure_sensor();
    io.printf("#INFO fw_version=%s\n", FW_VERSION);
    io.printf("#INFO device_id=%s\n", DEVICE_ID);
#ifdef HOST_TEST
    io.printf("#INFO platform=HOST_STUB\n");
#else
    io.printf("#INFO platform=ESP32\n");
#endif
    io.printf("#INFO chip_model=%s\n", ESP.getChipModel());
    io.printf("#INFO chip_revision=%u\n", (unsigned)ESP.getChipRevision());
    io.printf("#INFO chip_cores=%u\n", (unsigned)ESP.getChipCores());
    io.printf("#INFO cpu_mhz_nominal=%u\n", (unsigned)ESP.getCpuFreqMHz());
    io.printf("#INFO cpu_mhz_measured=%.2f\n", g_mhz_measured);
    io.printf("#INFO sdk_version=%s\n", ESP.getSdkVersion());
    io.printf("#INFO compiler=%s\n", __VERSION__);
#ifdef __OPTIMIZE_SIZE__
    io.printf("#INFO optimize=size(-Os)\n");
#elif defined(__OPTIMIZE__)
    io.printf("#INFO optimize=speed(-O1/-O2/-O3; lihat platformio.ini)\n");
#else
    io.printf("#INFO optimize=none(-O0)\n");
#endif
    io.printf("#INFO timer=ESP.getCycleCount in critical section (per operasi)\n");
    io.printf("#INFO c0_median_cycles=%lu\n", (unsigned long)g_c0_median);
    io.printf("#INFO c0_min_cycles=%lu c0_max_cycles=%lu c0_samples=%d\n", (unsigned long)g_c0_min,
                  (unsigned long)g_c0_max, C0_SAMPLES);
    io.printf("#INFO core=%d\n", (int)xPortGetCoreID());
    bytes2hex(g_ad, g_adlen, g_out);
    io.printf("#INFO ad_hex=%s\n", g_out);
    io.printf("#INFO key_demo=%s\n", DEMO_KEY_HEX);
    io.printf("#INFO nonce=counter64_le\n");
    io.printf("#INFO bench_trials=%d bench_ops=%d bench_warmup=%d\n", BENCH_TRIALS, BENCH_OPS, BENCH_WARMUP);
    io.printf("#INFO uart_baud=%d\n", SERIAL_BAUD);
    io.printf("#INFO mode=%s link_mqtt_compiled=%d\n", io.mode == IO_MQTT ? "MQTT" : "UART", (int)LINK_MQTT);
#if LINK_MQTT
    if (io.mode == IO_MQTT)
        io.printf("#INFO wifi_ip=%s rssi_dbm=%d broker=%s:%d topic_up=%s topic_down=%s mqtt_qos=1 tx_drop=%lu\n",
                  WiFi.localIP().toString().c_str(), (int)WiFi.RSSI(), MQTT_HOST, (int)MQTT_PORT, io.up_topic(),
                  io.down_topic(), io.tx_drop);
#endif
    io.printf("#INFO chan_ack_timeout_ms uart=%d mqtt=%d\n", CHAN_ACK_TIMEOUT_UART_US / 1000, CHAN_ACK_TIMEOUT_MQTT_US / 1000);
    io.printf("#INFO i2c_sda=%d i2c_scl=%d i2c_hz=%u\n", PIN_I2C_SDA, PIN_I2C_SCL, (unsigned)I2C_FREQ_HZ);
    io.printf("#INFO status_led=%d pin=%d level=%d\n", (int)STATUS_LED, PIN_RGB_LED, LED_LEVEL);
    io.printf("#INFO sensor_probe tries=%d err_0x76=%d err_0x77=%d (0=ok 2/3=tidak menjawab 5=timeout 100=baca gagal)\n",
                  g_probe_tries, g_probe_err[0], g_probe_err[1]);
    io.printf("#INFO sensor=%s addr=0x%02X chip_id=0x%02X\n", g_sensor_ok ? "BME280" : "NONE",
                  g_sensor_addr, g_sensor_chip < 0 ? 0 : g_sensor_chip);
    for (int i = 0; i < g_nalgs; i++)
        io.printf("#INFO algorithm=%s key=%u nonce=%u tag=%u\n", g_algs[i]->name,
                      g_algs[i]->key_len, g_algs[i]->nonce_len, g_algs[i]->tag_len);
    if (!g_nalgs) io.printf("#INFO algorithm=NONE (env baseline)\n");
    io.printf("#INFO END\n");
}

/* ---- diagnostik I2C ------------------------------------------------------------------------------
 * I2C             : pindai alamat 1..126 pada pin yang dikonfigurasi (PIN_I2C_SDA/SCL).
 * I2C <sda> <scl> : pindai pada pasangan pin lain (mis. I2C 7 6), lalu kembali ke pin konfigurasi.
 * I2C SCAN        : cari sensor di SEMUA pasangan pin aman (alamat 0x76 0x77 0x27 0x3F) + uji tarikan-naik.
 * Pin yang dilewati: GPIO0 (tombol BOOT), 19/20 (USB), 26-37 (flash/PSRAM), 43/44 (UART0 = jalur serial ini). */
static const int8_t SCAN_PINS[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                                   21, 38, 39, 40, 41, 42, 45, 46, 47, 48};
#define N_SCAN_PINS ((int)(sizeof(SCAN_PINS) / sizeof(SCAN_PINS[0])))

static bool i2c_pin_ok(int p) {
    if (scan_skip(p)) return false;
    for (int i = 0; i < N_SCAN_PINS; i++)
        if (SCAN_PINS[i] == p) return true;
    return false;
}

static bool i2c_probe(uint8_t a) {
    Wire.beginTransmission(a);
    return Wire.endTransmission() == 0;
}

static const char *chip_name(int id) {
    return id == 0x60 ? "BME280: suhu+kelembapan+tekanan"
           : (id >= 0x56 && id <= 0x58) ? "BMP280: TANPA kelembapan, bukan BME280"
                                        : "tidak dikenal";
}

static void i2c_restore_pins() {
    Wire.end();
    Wire.begin(PIN_I2C_SDA, PIN_I2C_SCL);
    Wire.setClock(I2C_FREQ_HZ);
}

static void i2c_autoscan() {
    const uint8_t addrs[4] = {0x76, 0x77, 0x27, 0x3F};
    long neff = 0;
    for (int i = 0; i < N_SCAN_PINS; i++) if (!scan_skip(SCAN_PINS[i])) neff++;
    const long total = neff * (neff - 1);
    io.printf("#I2CSCAN mulai: %d pin, %ld pasangan (SDA,SCL), alamat 0x76 0x77 0x27 0x3F. Kirim byte apa pun untuk berhenti.\n",
                  (int)neff, total);
    uint16_t old_to = Wire.getTimeOut();
    Wire.end();

    /* Uji 1: pin mana yang terbaca HIGH walau ditarik turun ~45 kOhm? Itu tanda ada tarikan-naik eksternal
     * (resistor pull-up pada modul I2C yang berdaya) atau kabel yang tersambung ke 3V3. */
    char list[160];
    size_t n = 0;
    list[0] = 0;
    for (int i = 0; i < N_SCAN_PINS; i++) {
        if (scan_skip(SCAN_PINS[i])) continue;
        pinMode(SCAN_PINS[i], INPUT_PULLDOWN);
        delay(2);
        if (digitalRead(SCAN_PINS[i]) && n + 6 < sizeof list)
            n += (size_t)snprintf(list + n, sizeof list - n, "%s%d", n ? "," : "", SCAN_PINS[i]);
    }
    for (int i = 0; i < N_SCAN_PINS; i++) if (!scan_skip(SCAN_PINS[i])) pinMode(SCAN_PINS[i], INPUT);
    io.printf("#I2CSCAN pin_high_saat_pulldown=%s\n", n ? list : "(tidak ada)");

    /* Uji 2: pindai setiap pasangan. */
    Wire.setTimeOut(10);
    int hits = 0;
    long done = 0;
    bool aborted = false;
    for (int i = 0; i < N_SCAN_PINS && !aborted; i++) {
        for (int j = 0; j < N_SCAN_PINS; j++) {
            if (i == j) continue;
            const int sda = SCAN_PINS[i], scl = SCAN_PINS[j];
            if (scan_skip(sda) || scan_skip(scl)) continue;
            Wire.end();
            if (Wire.begin(sda, scl)) {
                Wire.setClock(I2C_FREQ_HZ);
                for (int k = 0; k < 4; k++) {
                    if (!i2c_probe(addrs[k])) continue;
                    hits++;
                    int id = (addrs[k] == 0x76 || addrs[k] == 0x77) ? i2c_chip_id(addrs[k]) : -1;
                    if (id >= 0)
                        io.printf("#I2CSCAN DITEMUKAN sda=%d scl=%d addr=0x%02X chip_id=0x%02X (%s)\n", sda, scl,
                                      addrs[k], id, chip_name(id));
                    else
                        io.printf("#I2CSCAN DITEMUKAN sda=%d scl=%d addr=0x%02X\n", sda, scl, addrs[k]);
                }
            }
            if (++done % 200 == 0) io.printf("#I2CSCAN kemajuan %ld/%ld\n", done, total);
            if (io.available()) {
                while (io.available()) io.read();
                aborted = true;
                break;
            }
        }
    }
    Wire.setTimeOut(old_to);
    i2c_restore_pins();
    io.printf("#I2CSCAN selesai%s pasangan_dicoba=%ld ditemukan=%d\n", aborted ? " (DIHENTIKAN)" : "", done, hits);
    if (!hits)
        io.printf("!ERR tidak ada perangkat di pasangan pin mana pun. Periksa daya modul (VIN-3V3, GND), konektor longgar, atau modul rusak\n");
}

static void cmd_i2c(int argc, char **argv) {
    if (argc >= 2 && !strcasecmp(argv[1], "SCAN")) {
        i2c_autoscan();
        io.printf("#I2C END\n");
        return;
    }
    int sda = PIN_I2C_SDA, scl = PIN_I2C_SCL;
    const bool custom = argc >= 3;
    if (custom) {
        sda = atoi(argv[1]);
        scl = atoi(argv[2]);
        if (sda == scl || !i2c_pin_ok(sda) || !i2c_pin_ok(scl)) {
            io.printf("!ERR pin tidak valid/tidak aman (%d,%d). Pakai: I2C <sda> <scl> dari GPIO 1-18,21,38-42,45-48\n", sda, scl);
            io.printf("#I2C END\n");
            return;
        }
        Wire.end();
        Wire.begin(sda, scl);
        Wire.setClock(I2C_FREQ_HZ);
    }
    io.printf("#I2C pin sda=%d scl=%d%s\n", sda, scl, custom ? " (kustom)" : " (konfigurasi firmware)");
    int found = 0;
    for (uint8_t a = 1; a < 127; a++) {
        if (i2c_probe(a)) {
            io.printf("#I2C found 0x%02X\n", a);
            found++;
        }
    }
    for (uint8_t a = 0x76; a <= 0x77; a++) {
        int id = i2c_chip_id(a);
        if (id >= 0) io.printf("#I2C 0x%02X chip_id=0x%02X (%s)\n", a, id, chip_name(id));
    }
    if (!found) io.printf("!ERR tidak ada perangkat I2C pada SDA=%d SCL=%d. Periksa kabel, VCC=3V3, GND\n", sda, scl);
    if (custom) i2c_restore_pins();
    io.printf("#I2C END\n");
}

/* Stack per algoritma: operasi dijalankan di task terpisah (stack STACK_PROBE_BYTES), high-water mark dibaca
 * sebelum dan sesudah; selisihnya = stack yang dipakai operasi itu. Heap internal dibaca sebelum/sesudah. */
struct StackProbe { const aead_algo_t *a; size_t n; unsigned hwm_before, hwm_after; int ok; volatile bool done; };

static void stack_probe_task(void *arg) {
    StackProbe *sp = (StackProbe *)arg;
    sp->hwm_before = (unsigned)uxTaskGetStackHighWaterMark(NULL);
    uint8_t nonce[16];
    make_nonce(sp->a, nonce);
    sp->a->encrypt(g_key, nonce, g_ad, g_adlen, g_pt, sp->n, g_ct);
    sp->ok = sp->a->decrypt(g_key, nonce, g_ad, g_adlen, g_ct, sp->n + sp->a->tag_len, g_dec) == 0;
    sp->hwm_after = (unsigned)uxTaskGetStackHighWaterMark(NULL);
    sp->done = true;
    vTaskDelete(NULL);
}

static void cmd_mem() {
    io.printf("#MEM heap_total=%u heap_free=%u heap_min_free=%u heap_largest_block=%u\n",
                  (unsigned)ESP.getHeapSize(), (unsigned)ESP.getFreeHeap(),
                  (unsigned)ESP.getMinFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
    io.printf("#MEM loop_stack_free_min_bytes=%u\n", (unsigned)uxTaskGetStackHighWaterMark(NULL));
    io.printf("#MEM sketch_size=%u sketch_free=%u flash_size=%u\n", (unsigned)ESP.getSketchSize(),
                  (unsigned)ESP.getFreeSketchSpace(), (unsigned)ESP.getFlashChipSize());
    io.printf("#MEM_COLUMNS M,algorithm,payload_B,stack_used_B,heap_internal_before_B,heap_internal_after_B,heap_internal_min_B,ok\n");
    const int sizes[BENCH_N_SYN] = BENCH_SYN_SIZES;
    for (int i = 0; i < g_nalgs; i++) {
        for (int si = 0; si < BENCH_N_SYN; si++) {
            static StackProbe sp;
            sp = StackProbe{g_algs[i], (size_t)sizes[si], 0, 0, 0, false};
            fill_synth(g_pt, sp.n);
            const unsigned heap_before = (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
            TaskHandle_t h = NULL;
            if (xTaskCreatePinnedToCore(stack_probe_task, "stackprobe", STACK_PROBE_BYTES, &sp,
                                        uxTaskPriorityGet(NULL) + 1, &h, xPortGetCoreID()) != pdPASS) {
                io.printf("!ERR task stack probe gagal dibuat\n");
                continue;
            }
            for (int w = 0; w < 1000 && !sp.done; w++) delay(1);
            delay(5);                                   /* beri IDLE kesempatan membebaskan stack task */
            const unsigned heap_after = (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
            io.printf("M,%s,%u,%u,%u,%u,%u,%d\n", g_algs[i]->name, (unsigned)sp.n,
                          sp.done ? sp.hwm_before - sp.hwm_after : 0u, heap_before, heap_after,
                          (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL), sp.done && sp.ok);
        }
    }
    io.printf("#MEM END\n");
}

struct Vec { const char *alg, *label, *key, *nonce, *ad, *pt, *ct; };
static const char KEY16[] = "000102030405060708090A0B0C0D0E0F";
static const char NON16[] = "101112131415161718191A1B1C1D1E1F";
static const char NON12[] = "000102030405060708090A0B";
static const Vec VECS[] = {
    /* ASCON-AEAD128: dari LWC_AEAD_KAT_128_128.txt ascon-c (crypto_aead/asconaead128). */
    {"ASCON-AEAD128", "KAT_count1", KEY16, NON16, "-", "-", "4F9C278211BEC9316BF68F46EE8B2EC6"},
    {"ASCON-AEAD128", "KAT_count530", KEY16, NON16, "30", "202122232425262728292A2B2C2D2E2F",
     "96107D8A29A7529A7941BDC7DF1FE3C6B48691673A22DA04BCC261FEE0FD6A4D"},
    {"ASCON-AEAD128", "KAT_count1089", KEY16, NON16,
     "303132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F",
     "202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F",
     "CB34D04660A66DBFBE9C856601F5B8AA51A499B55AC8F7FBEFBC331A613EE9CDFD191750A47F211C0A15ED28173D7CAA"},
    /* TinyJAMBU-128 v2: dari berkas KAT di kat/ (sumber dicatat di kat/README.txt). */
    {"TinyJAMBU-128", "KAT_count1", KEY16, NON12, "-", "-", "ED7B37CC6E9BDC7B"},
    {"TinyJAMBU-128", "KAT_count530", KEY16, NON12, "00", "000102030405060708090A0B0C0D0E0F",
     "A133304B3BBE0790C0842E6079C348492A34619CBF137BFF"},
    {"TinyJAMBU-128", "KAT_count1089", KEY16, NON12,
     "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
     "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
     "BB28A2FF7EAE50BB6388C5F5A82276E093BCCD71ADD0F302B5597B9CEF223D06B8498BA24F4F03CB"},
};

static void cmd_selftest() {
    int fails = 0, ran = 0;
    static uint8_t key[16], nonce[16], ad[32], pt[64], ct[96], exp[96], out[96], back[96];   /* cukup untuk vektor di atas */
    for (size_t v = 0; v < sizeof(VECS) / sizeof(VECS[0]); v++) {
        const Vec &x = VECS[v];
        const aead_algo_t *a = find_alg(x.alg);
        if (!a) continue;
        int kl = hex2bytes(x.key, key, sizeof key), nl = hex2bytes(x.nonce, nonce, sizeof nonce);
        int al = hex2bytes(x.ad, ad, sizeof ad), pl = hex2bytes(x.pt, pt, sizeof pt);
        int el = hex2bytes(x.ct, exp, sizeof exp);
        bool ok = kl == a->key_len && nl == a->nonce_len && al >= 0 && pl >= 0 && el == pl + a->tag_len;
        if (ok) {
            a->encrypt(key, nonce, ad, (size_t)al, pt, (size_t)pl, ct);
            ok = memcmp(ct, exp, (size_t)el) == 0;                           /* ciphertext||tag sesuai */
            memcpy(out, exp, (size_t)el);
            ok = ok && a->decrypt(key, nonce, ad, (size_t)al, out, (size_t)el, back) == 0 &&
                 memcmp(back, pt, (size_t)pl) == 0;                          /* dekripsi kembali ke PT */
            out[el - 1] ^= 1;
            ok = ok && a->decrypt(key, nonce, ad, (size_t)al, out, (size_t)el, back) != 0; /* tag rusak ditolak */
        }
        ran++;
        if (!ok) fails++;
        io.printf("#SELFTEST %s %s %s\n", x.alg, x.label, ok ? "PASS" : "FAIL");
    }
    io.printf("#SELFTEST_RESULT %s ran=%d fail=%d\n", (fails == 0 && ran > 0) ? "PASS" : "FAIL", ran, fails);
    g_selftest_fail = !(fails == 0 && ran > 0);
    led_idle();
}

static void cmd_kat(bool decrypt, char **argv, int argc) {
    if (argc != 6) { io.printf("!ERR pakai: %s <ALG> <key> <nonce> <ad|-> <%s|->\n", decrypt ? "KATD" : "KAT", decrypt ? "ct||tag" : "pt"); return; }
    const aead_algo_t *a = find_alg(argv[1]);
    if (!a) { io.printf("!ERR algoritma tidak ada di build ini: %s\n", argv[1]); return; }
    static uint8_t key[16], nonce[16], ad[256];
    int kl = hex2bytes(argv[2], key, sizeof key), nl = hex2bytes(argv[3], nonce, sizeof nonce);
    int al = hex2bytes(argv[4], ad, sizeof ad), pl = hex2bytes(argv[5], decrypt ? g_ct : g_pt, MAX_PAYLOAD);
    if (kl != a->key_len || nl != a->nonce_len || al < 0 || pl < 0) { io.printf("!ERR panjang/format hex salah\n"); return; }
    if (!decrypt) {
        a->encrypt(key, nonce, ad, (size_t)al, g_pt, (size_t)pl, g_ct);
        bytes2hex(g_ct, (size_t)pl + a->tag_len, g_out);
        io.printf("K,ENC,%s\n", g_out);
    } else {
        if (pl < a->tag_len) { io.printf("K,DEC,FAIL\n"); return; }
        if (a->decrypt(key, nonce, ad, (size_t)al, g_ct, (size_t)pl, g_dec) != 0) { io.printf("K,DEC,FAIL\n"); return; }
        bytes2hex(g_dec, (size_t)pl - a->tag_len, g_out);
        io.printf("K,DEC,OK,%s\n", g_out);
    }
}

/* Rekam 100 hasil baca BME280 (payload 16 B) sebelum BENCH. Waktu membaca sensor tidak dihitung. */
static const char *record_bme() {
    ensure_sensor();
    for (int i = 0; i < BME_RECORDS; i++) {
        Reading r = read_sensor((uint32_t)(i + 1));
        pack_bme(g_bme_rec[i], (uint32_t)(i + 1), r);
    }
    return g_sensor_ok ? "BME280" : "SYNTH";
}

/* Payload n byte (kelipatan 16) = n/16 rekaman BME280 berurutan mulai indeks `start` (mod BME_RECORDS). */
static void fill_bme_payload(uint8_t *dst, size_t n, unsigned start) {
    for (size_t off = 0; off < n; off += BME_PAYLOAD_LEN)
        memcpy(dst + off, g_bme_rec[(start + off / BME_PAYLOAD_LEN) % BME_RECORDS], BME_PAYLOAD_LEN);
}

/* Satu blok = satu algoritma x satu payload x satu percobaan: pemanasan BENCH_WARMUP (tidak dicatat),
 * lalu `ops` operasi; tiap operasi = enkripsi (diukur) + dekripsi (diukur) + cek plaintext (tidak diukur). */
static unsigned run_block(const aead_algo_t *al, int ptype, size_t n, int ops, unsigned *warm_fail) {
    unsigned fails = 0;
    uint8_t nonce[16];
    (void)ptype;
    for (int w = 0; w < BENCH_WARMUP; w++) {
        fill_bme_payload(g_pt, n, (unsigned)w);
        make_nonce(al, nonce);
        al->encrypt(g_key, nonce, g_ad, g_adlen, g_pt, n, g_ct);
        if (al->decrypt(g_key, nonce, g_ad, g_adlen, g_ct, n + al->tag_len, g_dec) != 0) fails++;
        g_sink ^= g_dec[0];
    }
    *warm_fail = fails;
    fails = 0;
    for (int it = 0; it < ops; it++) {
        fill_bme_payload(g_pt, n, (unsigned)it);   /* di luar jendela waktu */
        make_nonce(al, nonce);                                                     /* di luar jendela waktu */
        g_enc_cyc[it] = time_cycles_critical([&] {
            al->encrypt(g_key, nonce, g_ad, g_adlen, g_pt, n, g_ct);
        });
        g_sink ^= g_ct[n];
        int rc = -1;
        g_dec_cyc[it] = time_cycles_critical([&] {
            rc = al->decrypt(g_key, nonce, g_ad, g_adlen, g_ct, n + al->tag_len, g_dec);
        });
        g_dec_ok[it] = (rc == 0 && memcmp(g_dec, g_pt, n) == 0) ? 1 : 0;
        if (!g_dec_ok[it]) fails++;
        g_sink ^= g_dec[0];
    }
    return fails;
}

static void cmd_bench(int trials, int ops) {
    if (!g_nalgs) { io.printf("!ERR build ini tidak memuat algoritma (env baseline)\n"); return; }
    if (io.mode == IO_MQTT) { io.printf("!ERR BENCH (kripto murni) hanya di mode UART: WiFi harus mati saat pengukuran. Sambungkan kabel USB ke laptop.\n"); return; }
    if (trials < 1) trials = BENCH_TRIALS;
    if (ops < 1 || ops > BENCH_OPS) ops = BENCH_OPS;
    const int syn[BENCH_N_SYN] = BENCH_SYN_SIZES;
    led(LED_BLUE);
    const char *bme_src = record_bme();
    bytes2hex(g_ad, g_adlen, g_out);
    io.printf("#BENCH_BEGIN trials=%d ops=%d warmup=%d algorithms=%d bme_src=%s core=%d ad_hex=%s\n", trials, ops,
                  BENCH_WARMUP, g_nalgs, bme_src, (int)xPortGetCoreID(), g_out);
    io.printf("#BENCH c0_median_cycles=%lu c0_min_cycles=%lu cpu_mhz_measured=%.2f (kolom R = siklus MENTAH, C0 belum dikurangkan)\n",
                  (unsigned long)g_c0_median, (unsigned long)g_c0_min, g_mhz_measured);
    for (int i = 0; i < BME_RECORDS; i++) {          /* simpan payload BME280 yang dipakai, agar dapat diulang */
        bytes2hex(g_bme_rec[i], BME_PAYLOAD_LEN, g_out);
        io.printf("#BMEREC %d %s\n", i, g_out);
    }
    io.printf("#BENCH_COLUMNS B,trial,pos,algorithm,payload_type,payload_B,warmup_fail | R,op,enc_cycles,dec_cycles,dec_ok\n");
    unsigned long total_fail = 0;
    for (int t = 1; t <= trials; t++) {
        for (int pt = 0; pt < BENCH_N_SYN; pt++) {      /* tiga ukuran payload, semuanya data BME280 */
            const size_t n = (size_t)syn[pt];
            char ptname[12];
            snprintf(ptname, sizeof ptname, "BME%u", (unsigned)n);
            for (int pos = 0; pos < g_nalgs; pos++) {
                /* percobaan ganjil: algoritma ke-0 (ASCON) dulu; genap: algoritma ke-1 (TinyJAMBU) dulu */
                const int a = (g_nalgs == 2 && (t % 2 == 0)) ? 1 - pos : pos;
                const aead_algo_t *al = g_algs[a];
                unsigned wf = 0;
                total_fail += run_block(al, pt, n, ops, &wf);
                total_fail += wf;
                /* cetak SETELAH pengukuran blok selesai, agar I/O serial tidak mengganggu waktu */
                io.printf("B,%d,%d,%s,%s,%u,%u\n", t, pos, al->name, ptname, (unsigned)n, wf);
                for (int it = 0; it < ops; it++)
                    io.printf("R,%d,%lu,%lu,%d\n", it, (unsigned long)g_enc_cyc[it], (unsigned long)g_dec_cyc[it],
                                  g_dec_ok[it]);
                io.flush();
                delay(1);                                   /* beri kesempatan task lain berjalan (di luar pengukuran) */
            }
        }
        io.printf("#TRIAL_END %d/%d\n", t, trials);
    }
    io.printf("#BENCH_END failures=%lu\n", total_fail);
    g_run_fail = total_fail > 0;
    led_idle();
}

static void cmd_pipe(int n, int interval_ms) {
    if (!g_nalgs) { io.printf("!ERR build ini tidak memuat algoritma (env baseline)\n"); return; }
    if (io.mode == IO_MQTT) { io.printf("!ERR PIPE hanya di mode UART (t_tx mengukur UART). Pakai CHAN untuk kanal MQTT.\n"); return; }
    if (n < 1) n = PIPE_DEFAULT_N;
    if (interval_ms < 0) interval_ms = PIPE_DEFAULT_INTERVAL_MS;
    ensure_sensor();
    io.printf("#PIPE_BEGIN n=%d interval_ms=%d sensor=%s\n", n, interval_ms, g_sensor_ok ? "BME280" : "SYNTH(sensor tidak terdeteksi)");
    io.printf("#PIPE_COLUMNS R,PIPE,algorithm,seq,sensor_src,t_sensor_us,t_format_us,t_enc_us,t_tx_us,payload_B,packet_B,temp_C,hum_pct,pres_hPa\n");
    io.printf("#PIPE_NOTE payload = 16 B biner (seq, suhu x100, kelembapan x100, tekanan Pa; LE). t_tx = pengiriman paket (hex) lewat UART + flush; ukuran hex = 2x byte. Sensor/payload sama untuk kedua algoritma pada seq yang sama.\n");
    for (int seq = 1; seq <= n; seq++) {
        if (Serial.available()) {                           /* byte apa pun dari PC = hentikan PIPE */
            while (Serial.available()) Serial.read();
            io.printf("#PIPE_ABORT at_seq=%d\n", seq);
            break;
        }
        led(g_sensor_ok ? LED_GREEN : LED_AMBER);           /* terang: sedang memproses paket (di luar jendela ukur) */
        Reading r;
        uint32_t c_sensor = 0, c_format = 0;
        const int plen = BME_PAYLOAD_LEN;
        { uint32_t t0 = ESP.getCycleCount(); r = read_sensor((uint32_t)seq); c_sensor = ESP.getCycleCount() - t0; }
        {
            uint32_t t0 = ESP.getCycleCount();
            pack_bme(g_pt, (uint32_t)seq, r);
            c_format = ESP.getCycleCount() - t0;
        }
        for (int k = 0; k < g_nalgs; k++) {
            const int a = (g_nalgs == 2) ? ((seq & 1) ? 1 - k : k) : k;
            const aead_algo_t *al = g_algs[a];
            uint8_t nonce[16];
            make_nonce(al, nonce);
            uint32_t c_enc = time_cycles_critical([&] {
                al->encrypt(g_key, nonce, g_ad, g_adlen, g_pt, (size_t)plen, g_ct);
            });
            const size_t clen = (size_t)plen + al->tag_len;
            char *p = g_out;
            p += snprintf(p, 64, "P,%s,%d,", al->name, seq);
            bytes2hex(nonce, al->nonce_len, p); p += 2 * al->nonce_len; *p++ = ',';
            bytes2hex(g_ct, clen, p);
            Serial.flush();                       /* kosongkan UART dulu: baris R algoritma sebelumnya tidak boleh ikut terhitung di t_tx */
            uint32_t t0 = ESP.getCycleCount();
            Serial.print(g_out);
            Serial.print('\n');
            Serial.flush();
            uint32_t c_tx = ESP.getCycleCount() - t0;
            io.printf("R,PIPE,%s,%d,%s,%.2f,%.2f,%.2f,%.2f,%d,%u,%.2f,%.2f,%.2f\n", al->name, seq, r.src,
                          cyc_to_us(c_sensor), cyc_to_us(c_format), cyc_to_us(c_enc), cyc_to_us(c_tx), plen,
                          (unsigned)(al->nonce_len + clen), (double)r.t, (double)r.h, (double)r.p);
        }
        led(g_sensor_ok ? LED_GREEN_DIM : LED_AMBER_DIM);   /* redup: menunggu interval berikutnya */
        for (int w = 0; w < interval_ms && !Serial.available(); w += 10) delay(10);   /* jeda yang bisa disela */
    }
    io.printf("#PIPE_END\n");
    led_idle();
}

/* ------------------------------------------------------------------ uji kanal (CHAN)
 * Per operasi: (1) enkripsi diukur murni di critical section (sama seperti BENCH), (2) paket "nonce||ciphertext||tag"
 * diubah ke hex DI LUAR jendela RTT, (3) RTT = dari mulai kirim sampai ACK "A,<seq>" dari laptop terbaca, jam esp_timer ESP32.
 * Laptop membalas ACK SEGERA setelah baris diterima, lalu mendekripsi dan memverifikasi belakangan (tidak masuk RTT).
 * Pemanasan BENCH_WARMUP op per blok memakai jalur yang sama dan tidak dicatat (op < 0). Tanpa retransmisi aplikasi:
 * paket tanpa ACK dalam batas waktu dicatat status 1 (timeout), tautan putus status 2. */
static uint32_t g_rtt_us[BENCH_OPS];
static uint8_t g_chan_st[BENCH_OPS];
static uint32_t g_chan_seq = 0;
static uint8_t g_pkt[16 + MAX_PAYLOAD + 16];
static char g_hex[2 * (16 + MAX_PAYLOAD + 16) + 1];
static char g_pktline[IO_LINE_MAX];

/* Satu baris dari tautan; false bila lewat batas waktu. *t_got = esp_timer (us) saat '\n' terbaca. */
static bool read_line_until(char *buf, size_t cap, int64_t deadline_us, int64_t *t_got) {
    size_t n = 0;
    for (;;) {
        if (esp_timer_get_time() >= deadline_us) return false;
        if (!io.available()) { yield(); continue; }
        const int c = io.read();
        if (c < 0) continue;
        if (c == '\n') { *t_got = esp_timer_get_time(); buf[n] = 0; return true; }
        if (c != '\r' && n < cap - 1) buf[n++] = (char)c;
    }
}

static bool wait_ack(uint32_t seq, int64_t deadline_us, int64_t *t_got) {
    char buf[40];
    while (read_line_until(buf, sizeof buf, deadline_us, t_got))
        if (buf[0] == 'A' && buf[1] == ',' && (uint32_t)strtoul(buf + 2, NULL, 10) == seq) return true;   /* ACK lama diabaikan */
    return false;
}

#ifdef DIAG_PUBTIME
#define ENC_STORE diag_pub
#else
#define ENC_STORE cyc
#endif
static unsigned chan_block(const aead_algo_t *al, int trial, int ptype, size_t n, const char *ptname, int ops,
                           int64_t timeout_us) {
    uint8_t nonce[16];
    unsigned bad = 0;
    (void)ptype;
    for (int op = -BENCH_WARMUP; op < ops; op++) {          /* op < 0 = pemanasan, tidak dicatat */
        fill_bme_payload(g_pt, n, (unsigned)(op < 0 ? op + BENCH_WARMUP : op));   /* op >= 0: mulai dari indeks op, sama dgn BENCH */
        make_nonce(al, nonce);
        const uint32_t cyc = time_cycles_critical([&] {
            al->encrypt(g_key, nonce, g_ad, g_adlen, g_pt, n, g_ct);
        });
        g_sink ^= g_ct[n];
        memcpy(g_pkt, nonce, al->nonce_len);
        memcpy(g_pkt + al->nonce_len, g_ct, n + al->tag_len);
        bytes2hex(g_pkt, al->nonce_len + n + al->tag_len, g_hex);
        const uint32_t seq = ++g_chan_seq;
        const int len = snprintf(g_pktline, sizeof g_pktline, "D,%lu,%d,%s,%s,%u,%d,%s\n", (unsigned long)seq, trial,
                                 al->name, ptname, (unsigned)n, op, g_hex);
        int st = 0;
        uint32_t rtt = 0;
        uint32_t diag_pub = 0;
        if (!io.ensure()) st = 2;
        else {
            const int64_t t0 = esp_timer_get_time();
            io.write(g_pktline, (size_t)len);
            io.flush();
            #ifdef DIAG_PUBTIME
            diag_pub = (uint32_t)(esp_timer_get_time() - t0);
#endif
            int64_t t1 = 0;
            if (wait_ack(seq, t0 + timeout_us, &t1)) rtt = (uint32_t)(t1 - t0); else st = 1;
        }
        if (op >= 0) { g_enc_cyc[op] = ENC_STORE; g_rtt_us[op] = rtt; g_chan_st[op] = (uint8_t)st; if (st) bad++; }
        if (st) g_run_fail = true;
        if (g_run_fail) led(LED_RED);
        else if (op % 10 == 0) led_pelangi(seq / 10);
    }
    return bad;
}

static void cmd_chan(int trials, int ops) {
    if (!g_nalgs) { io.printf("!ERR build ini tidak memuat algoritma (env baseline)\n"); return; }
    if (trials < 1) trials = BENCH_TRIALS;
    if (ops < 1 || ops > BENCH_OPS) ops = BENCH_OPS;
    const int syn[BENCH_N_SYN] = BENCH_SYN_SIZES;
    const char *chan = (io.mode == IO_MQTT) ? "MQTT" : "UART";
    const int64_t timeout_us = (io.mode == IO_MQTT) ? CHAN_ACK_TIMEOUT_MQTT_US : CHAN_ACK_TIMEOUT_UART_US;
    g_run_fail = false;
    led(LED_BLUE);
    const char *bme_src = record_bme();
    bytes2hex(g_ad, g_adlen, g_hex);
    io.printf("#CHAN_BEGIN channel=%s trials=%d ops=%d warmup=%d algorithms=%d bme_src=%s core=%d ad_hex=%s ack_timeout_ms=%d\n",
              chan, trials, ops, BENCH_WARMUP, g_nalgs, bme_src, (int)xPortGetCoreID(), g_hex, (int)(timeout_us / 1000));
    io.printf("#CHAN c0_median_cycles=%lu cpu_mhz_measured=%.2f (enc_cycles = siklus MENTAH, C0 belum dikurangkan)\n",
              (unsigned long)g_c0_median, g_mhz_measured);
    for (int i = 0; i < BME_RECORDS; i++) {
        bytes2hex(g_bme_rec[i], BME_PAYLOAD_LEN, g_hex);
        io.printf("#BMEREC %d %s\n", i, g_hex);
    }
    io.printf("#CHAN_COLUMNS B,trial,pos,algorithm,payload_type,payload_B,timeouts | C,op,enc_cycles,rtt_us,status(0=ok 1=timeout 2=tautan_putus) | D,seq,trial,algorithm,payload_type,payload_B,op,hex(nonce||ciphertext||tag) (op<0 = pemanasan)\n");
    io.flush();
    unsigned long total_bad = 0;
    for (int t = 1; t <= trials; t++) {
        for (int pt = 0; pt < BENCH_N_SYN; pt++) {      /* tiga ukuran payload, semuanya data BME280 */
            const size_t n = (size_t)syn[pt];
            char ptname[12];
            snprintf(ptname, sizeof ptname, "BME%u", (unsigned)n);
            for (int pos = 0; pos < g_nalgs; pos++) {
                const int a = (g_nalgs == 2 && (t % 2 == 0)) ? 1 - pos : pos;   /* urutan bergantian, sama dengan BENCH */
                const aead_algo_t *al = g_algs[a];
                const unsigned bad = chan_block(al, t, pt, n, ptname, ops, timeout_us);
                total_bad += bad;
                io.printf("B,%d,%d,%s,%s,%u,%u\n", t, pos, al->name, ptname, (unsigned)n, bad);
                for (int it = 0; it < ops; it++)
                    io.printf("C,%d,%lu,%lu,%d\n", it, (unsigned long)g_enc_cyc[it], (unsigned long)g_rtt_us[it], (int)g_chan_st[it]);
                io.flush();
                delay(1);
            }
        }
        io.printf("#TRIAL_END %d/%d\n", t, trials);
        io.flush();
    }
    io.printf("#CHAN_END channel=%s failures=%lu tx_drop=%lu\n", chan, total_bad, io.tx_drop);
    io.flush();
    g_run_fail = total_bad > 0;
    led_idle();
}

static void cmd_led(int argc, char **argv) {
#if STATUS_LED
    if (argc >= 2 && !strcasecmp(argv[1], "TEST")) {
        io.printf("#LED TEST pin=%d level=%d: urutan MERAH, HIJAU, BIRU, PUTIH, KUNING (0,6 dtk tiap warna)\n", PIN_RGB_LED, LED_LEVEL);
        const LedColor seq[5] = {LED_RED, LED_GREEN, LED_BLUE, LED_WHITE, LED_AMBER};
        const char *nm[5] = {"MERAH", "HIJAU", "BIRU", "PUTIH", "KUNING"};
        for (int i = 0; i < 5; i++) {
            io.printf("#LED %s\n", nm[i]);
            led(seq[i]);
            delay(600);
        }
        led_idle();
    } else {
        io.printf("!ERR pakai: LED TEST\n");
    }
#else
    (void)argc; (void)argv;
    io.printf("!ERR lampu status dimatikan pada build ini (STATUS_LED=0)\n");
#endif
    io.printf("#LED END\n");
}

static void cmd_help() {
    io.printf("#HELP INFO | I2C [sda scl | SCAN] | LED TEST | SELFTEST | MEM | BENCH [trials] [ops<=%d] | PIPE [n] [interval_ms] | CHAN [trials] [ops<=%d] | HELLO | KAT/KATD <ALG> <key> <nonce> <ad|-> <pt|ct|->\n", BENCH_OPS, BENCH_OPS);
}

static int split(char *line, char **argv, int maxn) {
    int n = 0;
    char *p = line;
    while (*p && n < maxn) {
        while (*p == ' ' || *p == '\t') *p++ = 0;
        if (!*p) break;
        argv[n++] = p;
        while (*p && *p != ' ' && *p != '\t') p++;
    }
    return n;
}

static void handle_line(char *line) {
    char *argv[8];
    int argc = split(line, argv, 8);
    if (!argc) return;
    for (char *c = argv[0]; *c; c++) *c = (char)toupper((unsigned char)*c);
    const char *cmd = argv[0];
    if (!strcmp(cmd, "HELP")) cmd_help();
    else if (!strcmp(cmd, "INFO")) cmd_info();
    else if (!strcmp(cmd, "I2C")) cmd_i2c(argc, argv);
    else if (!strcmp(cmd, "LED")) cmd_led(argc, argv);
    else if (!strcmp(cmd, "MEM")) cmd_mem();
    else if (!strcmp(cmd, "SELFTEST")) cmd_selftest();
    else if (!strcmp(cmd, "BENCH")) cmd_bench(argc > 1 ? atoi(argv[1]) : -1, argc > 2 ? atoi(argv[2]) : -1);
    else if (!strcmp(cmd, "CHAN")) cmd_chan(argc > 1 ? atoi(argv[1]) : -1, argc > 2 ? atoi(argv[2]) : -1);
    else if (!strcmp(cmd, "HELLO")) io.printf("#HELLO mode=%s fw=%s device=%s\n", io.mode == IO_MQTT ? "MQTT" : "UART", FW_VERSION, DEVICE_ID);
    else if (!strcmp(cmd, "PIPE")) cmd_pipe(argc > 1 ? atoi(argv[1]) : -1, argc > 2 ? atoi(argv[2]) : -1);
    else if (!strcmp(cmd, "KAT")) cmd_kat(false, argv, argc);
    else if (!strcmp(cmd, "KATD")) cmd_kat(true, argv, argc);
    else io.printf("!ERR perintah tidak dikenal: %s (ketik HELP)\n", cmd);
}

/* ------------------------------------------------------------------ setup / loop */
/* C0 = median selisih cycle counter pada C0_SAMPLES pengukuran kosong (histogram, tanpa alokasi). */
static void calibrate() {
    static uint32_t hist[256];
    uint32_t over = 0, mn = 0xFFFFFFFFu, mx = 0;
    memset(hist, 0, sizeof hist);
    for (int i = 0; i < C0_SAMPLES; i++) {
        uint32_t c = time_cycles_critical([] {});
        if (c < 256) hist[c]++; else over++;
        if (c < mn) mn = c;
        if (c > mx) mx = c;
    }
    uint32_t acc = 0, med = 255;
    for (uint32_t v = 0; v < 256; v++) {
        acc += hist[v];
        if (acc * 2 >= (uint32_t)C0_SAMPLES) { med = v; break; }
    }
    g_c0_median = med;
    g_c0_min = mn;
    g_c0_max = mx;
    (void)over;
    uint32_t c0 = ESP.getCycleCount();
    int64_t u0 = esp_timer_get_time();
    delay(100);
    uint32_t c1 = ESP.getCycleCount();
    int64_t u1 = esp_timer_get_time();
    if (u1 > u0) g_mhz_measured = (float)(c1 - c0) / (float)(u1 - u0);
}

#if LINK_MQTT
/* Pilih kanal saat boot. Laptop di kabel serial (menyapa HELLO atau mengetik apa pun dalam HELLO_WAIT_MS) -> UART, WiFi mati.
 * Tidak ada -> WiFi + MQTT (papan ditenagai charger). Byte yang terbaca tidak dibuang: tetap diproses loop(). */
static void choose_link() {
    const uint32_t t0 = millis();
    while (millis() - t0 < HELLO_WAIT_MS) {
        if (Serial.available()) { Serial.printf("#MODE UART (laptop terdeteksi di kabel serial)\n"); return; }
        delay(10);
    }
    if (!Io::configured()) { Serial.printf("#MODE UART (src/secrets.h belum diisi: WiFi/MQTT tidak dipakai)\n"); return; }
    Serial.printf("#MODE mencoba WiFi/MQTT ke %s:%d ...\n", MQTT_HOST, (int)MQTT_PORT);
    if (io.start()) {
        Serial.printf("#MODE MQTT ip=%s\n", WiFi.localIP().toString().c_str());
        io.printf("#READY fw=%s device=%s algorithms=%d sensor=%s mode=MQTT\n", FW_VERSION, DEVICE_ID, g_nalgs,
                  g_sensor_ok ? "BME280" : "NONE");
        io.flush();
    } else {
        const int ws = (int)WiFi.status();   /* 3 = WiFi OK (berarti MQTT yang gagal); 1 = SSID tidak ditemukan; 4/6 = gagal terhubung/password */
        WiFiClient probe;   /* tcp=1: broker terjangkau (masalah di MQTT); tcp=0: tidak terjangkau (firewall/isolasi hotspot/broker mati) */
        const int tcp = (ws == 3) ? probe.connect(MQTT_HOST, MQTT_PORT, 5000) : -1;
        probe.stop();
        io.stop();
        led(LED_RED);
        Serial.printf("#MODE UART (WiFi/MQTT gagal tersambung, wifi_status=%d tcp=%d; reset papan untuk mencoba lagi)\n", ws, tcp);
    }
}
#endif

void setup() {
    Serial.begin(SERIAL_BAUD);
    delay(300);
#ifdef USE_ASCON
    g_algs[g_nalgs++] = &ASCON_AEAD128;
#endif
#ifdef USE_TINYJAMBU
    g_algs[g_nalgs++] = &TINYJAMBU128;
#endif
    hex2bytes(DEMO_KEY_HEX, g_key, sizeof g_key);
    memcpy(g_ad, DEVICE_ID, 6);
    g_ad[6] = (uint8_t)(PAYLOAD_FORMAT_VERSION & 0xFF);
    g_ad[7] = (uint8_t)(PAYLOAD_FORMAT_VERSION >> 8);
    for (int t = 0; t < 5 && !g_sensor_ok; t++) {   /* beri modul waktu siap; berhenti segera setelah terdeteksi */
        init_sensor();
        if (!g_sensor_ok) delay(100);
    }
    calibrate();
    led_idle();
    io.printf("\n#READY fw=%s device=%s algorithms=%d sensor=%s\n", FW_VERSION, DEVICE_ID, g_nalgs,
                  g_sensor_ok ? "BME280" : "NONE");
#if LINK_MQTT
    choose_link();
#endif
}

void loop() {
    static size_t len = 0;
    static bool overflow = false;
#if LINK_MQTT
    if (io.mode == IO_MQTT && Serial.available()) {   /* kabel serial dicolok belakangan: kembali ke UART, WiFi dimatikan */
        io.stop();
        Serial.printf("#MODE UART (aktivitas di kabel serial; WiFi dimatikan)\n");
    }
#endif
    while (io.available()) {
        int c = io.read();
        if (c < 0) break;
        if (c == '\r') continue;
        if (c == '\n') {
            if (overflow) io.printf("!ERR baris terlalu panjang (>%d)\n", LINE_BUF - 1);
            else { g_line[len] = 0; handle_line(g_line); }
            io.flush();
            len = 0;
            overflow = false;
            continue;
        }
        if (len < sizeof g_line - 1) g_line[len++] = (char)c;
        else overflow = true;
    }
}
