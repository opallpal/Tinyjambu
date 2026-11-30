/*
 * main.cpp - firmware benchmark ASCON-128 vs TinyJAMBU-128 pada ESP32-S3 + BME280.
 *
 * Kendali lewat Serial (UART, 115200 8N1), satu perintah per baris:
 *   HELP | INFO | I2C | SELFTEST | MEM
 *   BENCH [iters]            kripto murni: 64/256/1024 B, enc+dec, urutan algoritma berselang-seling
 *   PIPE [n] [interval_ms]   sensor -> payload -> enkripsi -> transmisi, waktu tiap tahap dipisah
 *   KAT  <ALG> <key> <nonce> <ad|-> <pt|->     enkripsi satu vektor (hex), balasan "K,ENC,<ct||tag>"
 *   KATD <ALG> <key> <nonce> <ad|-> <ct|->     dekripsi satu vektor (hex), balasan "K,DEC,OK,<pt>" / "K,DEC,FAIL"
 *
 * Kelas baris keluaran (agar mudah diparse PC):
 *   #...   informasi/metadata (komentar)       R,... rekaman benchmark (CSV)
 *   P,...  paket terenkripsi (hasil PIPE)      K,... balasan KAT
 *   !...   galat
 *
 * Pengukuran waktu kripto: ESP.getCycleCount() (cycle counter CPU) di dalam critical section
 * (interupsi inti ini dimatikan sebentar). Overhead pembacaan timer dikalibrasi dan dilaporkan.
 * Tidak ada alokasi dinamis; semua buffer statis.
 */
#include <Arduino.h>
#include <Wire.h>
#include <Adafruit_BME280.h>
#include <esp_timer.h>
#include <esp_system.h>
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

/* ------------------------------------------------------------------ state global */
static const aead_algo_t *g_algs[2];
static int g_nalgs = 0;

static uint8_t g_key[16];
static uint8_t g_pt[MAX_PAYLOAD];
static uint8_t g_ct[MAX_PAYLOAD + 16];
static uint8_t g_dec[MAX_PAYLOAD + 16];
static uint8_t g_ad[sizeof(DEVICE_ID) - 1];
static const size_t g_adlen = sizeof(DEVICE_ID) - 1;

static uint32_t g_enc_cyc[2][BENCH_MAX_ITERS];
static uint32_t g_dec_cyc[2][BENCH_MAX_ITERS];
static uint8_t g_dec_ok[2][BENCH_MAX_ITERS];

static volatile uint8_t g_sink;          /* mencegah kompiler membuang hasil */
static portMUX_TYPE g_mux = portMUX_INITIALIZER_UNLOCKED;
static uint32_t g_timer_overhead = 0;    /* siklus, minimum dari dua pembacaan berurutan */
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
static bool scan_skip(int p) { return STATUS_LED && p == PIN_RGB_LED; }   /* pin lampu jangan disentuh pemindai I2C */
static uint8_t g_sensor_addr = 0;
static int g_sensor_chip = -1;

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

static const aead_algo_t *find_alg(const char *name) {
    for (int i = 0; i < g_nalgs; i++)
        if (!strcasecmp(name, g_algs[i]->name)) return g_algs[i];
    return NULL;
}

/* payload sintetis deterministik: identik untuk kedua algoritma pada (seed, size, iter) yang sama */
static void fill_payload(uint8_t *buf, size_t n, uint32_t seed, uint32_t size, uint32_t iter) {
    uint32_t x = seed ^ (size * 2654435761u) ^ (iter * 40503u + 0x9E3779B9u);
    if (!x) x = 1;
    for (size_t i = 0; i < n; i++) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;      /* xorshift32 */
        buf[i] = (uint8_t)(x >> 8);
    }
}

static void fill_random(uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i += 4) {
        uint32_t r = esp_random();
        for (size_t j = 0; j < 4 && i + j < n; j++) buf[i + j] = (uint8_t)(r >> (8 * j));
    }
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
        g_bme.takeForcedMeasurement();
        r.t = g_bme.readTemperature();
        r.p = g_bme.readPressure() / 100.0f;
        r.h = g_bme.readHumidity();
        r.src = "BME280";
    } else {                       /* sensor tidak ada: nilai sintetis, DIBERI LABEL SYNTH */
        r.t = 25.0f + 0.01f * (float)(seq % 100);
        r.h = 60.0f + 0.02f * (float)(seq % 100);
        r.p = 1008.0f + 0.01f * (float)(seq % 100);
        r.src = "SYNTH";
    }
    return r;
}

/* ------------------------------------------------------------------ perintah */
static void cmd_info() {
    ensure_sensor();
    Serial.printf("#INFO fw_version=%s\n", FW_VERSION);
    Serial.printf("#INFO device_id=%s\n", DEVICE_ID);
#ifdef HOST_TEST
    Serial.printf("#INFO platform=HOST_STUB\n");
#else
    Serial.printf("#INFO platform=ESP32\n");
#endif
    Serial.printf("#INFO chip_model=%s\n", ESP.getChipModel());
    Serial.printf("#INFO chip_revision=%u\n", (unsigned)ESP.getChipRevision());
    Serial.printf("#INFO chip_cores=%u\n", (unsigned)ESP.getChipCores());
    Serial.printf("#INFO cpu_mhz_nominal=%u\n", (unsigned)ESP.getCpuFreqMHz());
    Serial.printf("#INFO cpu_mhz_measured=%.2f\n", g_mhz_measured);
    Serial.printf("#INFO sdk_version=%s\n", ESP.getSdkVersion());
    Serial.printf("#INFO compiler=%s\n", __VERSION__);
#ifdef __OPTIMIZE_SIZE__
    Serial.printf("#INFO optimize=size(-Os)\n");
#elif defined(__OPTIMIZE__)
    Serial.printf("#INFO optimize=speed(-O1/-O2/-O3; lihat platformio.ini)\n");
#else
    Serial.printf("#INFO optimize=none(-O0)\n");
#endif
    Serial.printf("#INFO timer=ESP.getCycleCount in critical section\n");
    Serial.printf("#INFO timer_overhead_cycles=%lu\n", (unsigned long)g_timer_overhead);
    Serial.printf("#INFO ad=%s\n", DEVICE_ID);
    Serial.printf("#INFO key_demo=%s\n", DEMO_KEY_HEX);
    Serial.printf("#INFO bench_seed=%u warmup=%d\n", (unsigned)BENCH_SEED, BENCH_WARMUP);
    Serial.printf("#INFO uart_baud=%d\n", SERIAL_BAUD);
    Serial.printf("#INFO i2c_sda=%d i2c_scl=%d i2c_hz=%u\n", PIN_I2C_SDA, PIN_I2C_SCL, (unsigned)I2C_FREQ_HZ);
    Serial.printf("#INFO status_led=%d pin=%d level=%d\n", (int)STATUS_LED, PIN_RGB_LED, LED_LEVEL);
    Serial.printf("#INFO sensor_probe tries=%d err_0x76=%d err_0x77=%d (0=ok 2/3=tidak menjawab 5=timeout 100=baca gagal)\n",
                  g_probe_tries, g_probe_err[0], g_probe_err[1]);
    Serial.printf("#INFO sensor=%s addr=0x%02X chip_id=0x%02X\n", g_sensor_ok ? "BME280" : "NONE",
                  g_sensor_addr, g_sensor_chip < 0 ? 0 : g_sensor_chip);
    for (int i = 0; i < g_nalgs; i++)
        Serial.printf("#INFO algorithm=%s key=%u nonce=%u tag=%u\n", g_algs[i]->name,
                      g_algs[i]->key_len, g_algs[i]->nonce_len, g_algs[i]->tag_len);
    if (!g_nalgs) Serial.printf("#INFO algorithm=NONE (env baseline)\n");
    Serial.printf("#INFO END\n");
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
    Serial.printf("#I2CSCAN mulai: %d pin, %ld pasangan (SDA,SCL), alamat 0x76 0x77 0x27 0x3F. Kirim byte apa pun untuk berhenti.\n",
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
    Serial.printf("#I2CSCAN pin_high_saat_pulldown=%s\n", n ? list : "(tidak ada)");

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
                        Serial.printf("#I2CSCAN DITEMUKAN sda=%d scl=%d addr=0x%02X chip_id=0x%02X (%s)\n", sda, scl,
                                      addrs[k], id, chip_name(id));
                    else
                        Serial.printf("#I2CSCAN DITEMUKAN sda=%d scl=%d addr=0x%02X\n", sda, scl, addrs[k]);
                }
            }
            if (++done % 200 == 0) Serial.printf("#I2CSCAN kemajuan %ld/%ld\n", done, total);
            if (Serial.available()) {
                while (Serial.available()) Serial.read();
                aborted = true;
                break;
            }
        }
    }
    Wire.setTimeOut(old_to);
    i2c_restore_pins();
    Serial.printf("#I2CSCAN selesai%s pasangan_dicoba=%ld ditemukan=%d\n", aborted ? " (DIHENTIKAN)" : "", done, hits);
    if (!hits)
        Serial.printf("!ERR tidak ada perangkat di pasangan pin mana pun. Periksa daya modul (VIN-3V3, GND), konektor longgar, atau modul rusak\n");
}

static void cmd_i2c(int argc, char **argv) {
    if (argc >= 2 && !strcasecmp(argv[1], "SCAN")) {
        i2c_autoscan();
        Serial.printf("#I2C END\n");
        return;
    }
    int sda = PIN_I2C_SDA, scl = PIN_I2C_SCL;
    const bool custom = argc >= 3;
    if (custom) {
        sda = atoi(argv[1]);
        scl = atoi(argv[2]);
        if (sda == scl || !i2c_pin_ok(sda) || !i2c_pin_ok(scl)) {
            Serial.printf("!ERR pin tidak valid/tidak aman (%d,%d). Pakai: I2C <sda> <scl> dari GPIO 1-18,21,38-42,45-48\n", sda, scl);
            Serial.printf("#I2C END\n");
            return;
        }
        Wire.end();
        Wire.begin(sda, scl);
        Wire.setClock(I2C_FREQ_HZ);
    }
    Serial.printf("#I2C pin sda=%d scl=%d%s\n", sda, scl, custom ? " (kustom)" : " (konfigurasi firmware)");
    int found = 0;
    for (uint8_t a = 1; a < 127; a++) {
        if (i2c_probe(a)) {
            Serial.printf("#I2C found 0x%02X\n", a);
            found++;
        }
    }
    for (uint8_t a = 0x76; a <= 0x77; a++) {
        int id = i2c_chip_id(a);
        if (id >= 0) Serial.printf("#I2C 0x%02X chip_id=0x%02X (%s)\n", a, id, chip_name(id));
    }
    if (!found) Serial.printf("!ERR tidak ada perangkat I2C pada SDA=%d SCL=%d. Periksa kabel, VCC=3V3, GND\n", sda, scl);
    if (custom) i2c_restore_pins();
    Serial.printf("#I2C END\n");
}

static void cmd_mem() {
    Serial.printf("#MEM heap_total=%u heap_free=%u heap_min_free=%u heap_largest_block=%u\n",
                  (unsigned)ESP.getHeapSize(), (unsigned)ESP.getFreeHeap(),
                  (unsigned)ESP.getMinFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
    Serial.printf("#MEM loop_stack_free_min_bytes=%u\n", (unsigned)uxTaskGetStackHighWaterMark(NULL));
    Serial.printf("#MEM sketch_size=%u sketch_free=%u flash_size=%u\n", (unsigned)ESP.getSketchSize(),
                  (unsigned)ESP.getFreeSketchSpace(), (unsigned)ESP.getFlashChipSize());
    Serial.printf("#MEM END\n");
}

struct Vec { const char *alg, *label, *key, *nonce, *ad, *pt, *ct; };
static const char KEY16[] = "000102030405060708090A0B0C0D0E0F";
static const char NON16[] = "000102030405060708090A0B0C0D0E0F";
static const char NON12[] = "000102030405060708090A0B";
static const Vec VECS[] = {
    /* Resmi: vektor NIST LWC Count=1 untuk Ascon-128 (PT dan AD kosong). */
    {"ASCON-128", "NIST_KAT_count1", KEY16, NON16, "-", "-", "E355159F292911F794CB1432A0103A8A"},
    /* Regresi: dibuat oleh crypto_utils.py (Python). BUKAN vektor resmi. Hanya membuktikan build
       di perangkat sama dengan build di PC (endianness, optimasi kompiler), bukan kesesuaian standar. */
    {"ASCON-128", "REGRESI_PY_ad11_pt21", KEY16, NON16, "000102030405060708090A",
     "101112131415161718191A1B1C1D1E1F2021222324",
     "66906B7458997CF5C2B2ACA2D39E6703169A72ADDCE44B10D59FDCE4E1E947DD52BCFDC42A"},
    {"TinyJAMBU-128", "REGRESI_PY_ad0_pt0", KEY16, NON12, "-", "-", "ED7B37CC6E9BDC7B"},
    {"TinyJAMBU-128", "REGRESI_PY_ad7_pt13", KEY16, NON12, "00010203040506", "101112131415161718191A1B1C",
     "21EE9281FE5BAFFA26C92E870B7C760F4AB8107188"},
    {"TinyJAMBU-128", "REGRESI_PY_ad8_pt16", KEY16, NON12, "0001020304050607", "101112131415161718191A1B1C1D1E1F",
     "B0FF4BA583E5596A45368981328D3307C3AD0D6B469762D7"},
};

static void cmd_selftest() {
    int fails = 0, ran = 0;
    static uint8_t key[16], nonce[16], ad[32], pt[64], ct[96], exp[96], out[96], back[96];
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
        Serial.printf("#SELFTEST %s %s %s%s\n", x.alg, x.label, ok ? "PASS" : "FAIL",
                      strncmp(x.label, "NIST", 4) == 0 ? " (vektor resmi)" : " (regresi Python, BUKAN resmi)");
    }
    Serial.printf("#SELFTEST_RESULT %s ran=%d fail=%d\n", (fails == 0 && ran > 0) ? "PASS" : "FAIL", ran, fails);
    g_selftest_fail = !(fails == 0 && ran > 0);
    led_idle();
}

static void cmd_kat(bool decrypt, char **argv, int argc) {
    if (argc != 6) { Serial.printf("!ERR pakai: %s <ALG> <key> <nonce> <ad|-> <%s|->\n", decrypt ? "KATD" : "KAT", decrypt ? "ct||tag" : "pt"); return; }
    const aead_algo_t *a = find_alg(argv[1]);
    if (!a) { Serial.printf("!ERR algoritma tidak ada di build ini: %s\n", argv[1]); return; }
    static uint8_t key[16], nonce[16], ad[256];
    int kl = hex2bytes(argv[2], key, sizeof key), nl = hex2bytes(argv[3], nonce, sizeof nonce);
    int al = hex2bytes(argv[4], ad, sizeof ad), pl = hex2bytes(argv[5], decrypt ? g_ct : g_pt, MAX_PAYLOAD);
    if (kl != a->key_len || nl != a->nonce_len || al < 0 || pl < 0) { Serial.printf("!ERR panjang/format hex salah\n"); return; }
    if (!decrypt) {
        a->encrypt(key, nonce, ad, (size_t)al, g_pt, (size_t)pl, g_ct);
        bytes2hex(g_ct, (size_t)pl + a->tag_len, g_out);
        Serial.printf("K,ENC,%s\n", g_out);
    } else {
        if (pl < a->tag_len) { Serial.printf("K,DEC,FAIL\n"); return; }
        if (a->decrypt(key, nonce, ad, (size_t)al, g_ct, (size_t)pl, g_dec) != 0) { Serial.printf("K,DEC,FAIL\n"); return; }
        bytes2hex(g_dec, (size_t)pl - a->tag_len, g_out);
        Serial.printf("K,DEC,OK,%s\n", g_out);
    }
}

static void cmd_bench(int iters) {
    if (!g_nalgs) { Serial.printf("!ERR build ini tidak memuat algoritma (env baseline)\n"); return; }
    if (iters < 1) iters = BENCH_DEFAULT_ITERS;
    if (iters > BENCH_MAX_ITERS) iters = BENCH_MAX_ITERS;
    const int sizes[BENCH_NSIZES] = BENCH_SIZES;
    led(LED_BLUE);
    Serial.printf("#BENCH_BEGIN iters=%d warmup=%d seed=%u ad_len=%u algorithms=%d\n", iters, BENCH_WARMUP,
                  (unsigned)BENCH_SEED, (unsigned)g_adlen, g_nalgs);
    Serial.printf("#BENCH timer_overhead_cycles=%lu cpu_mhz_measured=%.2f (nilai di kolom R adalah siklus MENTAH, belum dikurangi overhead)\n",
                  (unsigned long)g_timer_overhead, g_mhz_measured);
    Serial.printf("#BENCH_COLUMNS R,CRYPTO,algorithm,payload_B,iter,pos,enc_cycles,dec_cycles,dec_ok\n");
    uint8_t nonce[16];
    unsigned long total_fail = 0;
    for (int si = 0; si < BENCH_NSIZES; si++) {
        const size_t n = (size_t)sizes[si];
        for (int a = 0; a < g_nalgs; a++) {                 /* pemanasan: isi cache instruksi dan data */
            const aead_algo_t *al = g_algs[a];
            for (int w = 0; w < BENCH_WARMUP; w++) {
                fill_payload(g_pt, n, BENCH_SEED, (uint32_t)n, 0xFFFF0000u + (uint32_t)w);
                fill_random(nonce, al->nonce_len);
                al->encrypt(g_key, nonce, g_ad, g_adlen, g_pt, n, g_ct);
                g_sink ^= g_ct[0];
                if (al->decrypt(g_key, nonce, g_ad, g_adlen, g_ct, n + al->tag_len, g_dec) != 0) total_fail++;
            }
        }
        for (int it = 0; it < iters; it++) {
            fill_payload(g_pt, n, BENCH_SEED, (uint32_t)n, (uint32_t)it);  /* payload sama untuk semua algoritma */
            for (int k = 0; k < g_nalgs; k++) {
                const int a = (g_nalgs == 2) ? ((it & 1) ? 1 - k : k) : k;   /* urutan berselang-seling */
                const aead_algo_t *al = g_algs[a];
                fill_random(nonce, al->nonce_len);                           /* di luar jendela waktu */
                g_enc_cyc[k][it] = time_cycles_critical([&] {
                    al->encrypt(g_key, nonce, g_ad, g_adlen, g_pt, n, g_ct);
                });
                g_sink ^= g_ct[n];
                int rc = -1;
                g_dec_cyc[k][it] = time_cycles_critical([&] {
                    rc = al->decrypt(g_key, nonce, g_ad, g_adlen, g_ct, n + al->tag_len, g_dec);
                });
                g_dec_ok[k][it] = (rc == 0 && memcmp(g_dec, g_pt, n) == 0) ? 1 : 0;
                if (!g_dec_ok[k][it]) total_fail++;
                g_sink ^= g_dec[0];
            }
        }
        /* cetak SETELAH pengukuran selesai, agar I/O serial tidak mengganggu waktu */
        for (int it = 0; it < iters; it++)
            for (int k = 0; k < g_nalgs; k++) {
                const int a = (g_nalgs == 2) ? ((it & 1) ? 1 - k : k) : k;   /* sama dengan saat pengukuran */
                Serial.printf("R,CRYPTO,%s,%d,%d,%d,%lu,%lu,%d\n", g_algs[a]->name, (int)n, it, k,
                              (unsigned long)g_enc_cyc[k][it], (unsigned long)g_dec_cyc[k][it], g_dec_ok[k][it]);
            }
        Serial.flush();
    }
    Serial.printf("#BENCH_END failures=%lu\n", total_fail);
    g_run_fail = total_fail > 0;
    led_idle();
}

static void cmd_pipe(int n, int interval_ms) {
    if (!g_nalgs) { Serial.printf("!ERR build ini tidak memuat algoritma (env baseline)\n"); return; }
    if (n < 1) n = PIPE_DEFAULT_N;
    if (interval_ms < 0) interval_ms = PIPE_DEFAULT_INTERVAL_MS;
    ensure_sensor();
    Serial.printf("#PIPE_BEGIN n=%d interval_ms=%d sensor=%s\n", n, interval_ms, g_sensor_ok ? "BME280" : "SYNTH(sensor tidak terdeteksi)");
    Serial.printf("#PIPE_COLUMNS R,PIPE,algorithm,seq,sensor_src,t_sensor_us,t_format_us,t_enc_us,t_tx_us,payload_B,packet_B,temp_C,hum_pct,pres_hPa\n");
    Serial.printf("#PIPE_NOTE t_tx = pengiriman paket (hex) lewat UART + flush; ukuran hex = 2x byte. Sensor/payload sama untuk kedua algoritma pada seq yang sama.\n");
    static char pay[160];
    for (int seq = 1; seq <= n; seq++) {
        if (Serial.available()) {                           /* byte apa pun dari PC = hentikan PIPE */
            while (Serial.available()) Serial.read();
            Serial.printf("#PIPE_ABORT at_seq=%d\n", seq);
            break;
        }
        led(g_sensor_ok ? LED_GREEN : LED_AMBER);           /* terang: sedang memproses paket (di luar jendela ukur) */
        Reading r;
        uint32_t c_sensor = 0, c_format = 0;
        int plen = 0;
        { uint32_t t0 = ESP.getCycleCount(); r = read_sensor((uint32_t)seq); c_sensor = ESP.getCycleCount() - t0; }
        {
            uint32_t t0 = ESP.getCycleCount();
            plen = snprintf(pay, sizeof pay, "{\"id\":\"%s\",\"seq\":%d,\"t\":%.2f,\"h\":%.2f,\"p\":%.2f}",
                            DEVICE_ID, seq, (double)r.t, (double)r.h, (double)r.p);
            c_format = ESP.getCycleCount() - t0;
        }
        if (plen < 0 || plen >= (int)sizeof pay) { Serial.printf("!ERR payload terpotong\n"); continue; }
        memcpy(g_pt, pay, (size_t)plen);
        for (int k = 0; k < g_nalgs; k++) {
            const int a = (g_nalgs == 2) ? ((seq & 1) ? 1 - k : k) : k;
            const aead_algo_t *al = g_algs[a];
            uint8_t nonce[16];
            fill_random(nonce, al->nonce_len);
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
            Serial.printf("R,PIPE,%s,%d,%s,%.2f,%.2f,%.2f,%.2f,%d,%u,%.2f,%.2f,%.2f\n", al->name, seq, r.src,
                          cyc_to_us(c_sensor), cyc_to_us(c_format), cyc_to_us(c_enc), cyc_to_us(c_tx), plen,
                          (unsigned)(al->nonce_len + clen), (double)r.t, (double)r.h, (double)r.p);
        }
        led(g_sensor_ok ? LED_GREEN_DIM : LED_AMBER_DIM);   /* redup: menunggu interval berikutnya */
        for (int w = 0; w < interval_ms && !Serial.available(); w += 10) delay(10);   /* jeda yang bisa disela */
    }
    Serial.printf("#PIPE_END\n");
    led_idle();
}

static void cmd_led(int argc, char **argv) {
#if STATUS_LED
    if (argc >= 2 && !strcasecmp(argv[1], "TEST")) {
        Serial.printf("#LED TEST pin=%d level=%d: urutan MERAH, HIJAU, BIRU, PUTIH, KUNING (0,6 dtk tiap warna)\n", PIN_RGB_LED, LED_LEVEL);
        const LedColor seq[5] = {LED_RED, LED_GREEN, LED_BLUE, LED_WHITE, LED_AMBER};
        const char *nm[5] = {"MERAH", "HIJAU", "BIRU", "PUTIH", "KUNING"};
        for (int i = 0; i < 5; i++) {
            Serial.printf("#LED %s\n", nm[i]);
            led(seq[i]);
            delay(600);
        }
        led_idle();
    } else {
        Serial.printf("!ERR pakai: LED TEST\n");
    }
#else
    (void)argc; (void)argv;
    Serial.printf("!ERR lampu status dimatikan pada build ini (STATUS_LED=0)\n");
#endif
    Serial.printf("#LED END\n");
}

static void cmd_help() {
    Serial.printf("#HELP INFO | I2C [sda scl | SCAN] | LED TEST | SELFTEST | MEM | BENCH [iters<=%d] | PIPE [n] [interval_ms] | KAT/KATD <ALG> <key> <nonce> <ad|-> <pt|ct|->\n", BENCH_MAX_ITERS);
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
    else if (!strcmp(cmd, "BENCH")) cmd_bench(argc > 1 ? atoi(argv[1]) : -1);
    else if (!strcmp(cmd, "PIPE")) cmd_pipe(argc > 1 ? atoi(argv[1]) : -1, argc > 2 ? atoi(argv[2]) : -1);
    else if (!strcmp(cmd, "KAT")) cmd_kat(false, argv, argc);
    else if (!strcmp(cmd, "KATD")) cmd_kat(true, argv, argc);
    else Serial.printf("!ERR perintah tidak dikenal: %s (ketik HELP)\n", cmd);
}

/* ------------------------------------------------------------------ setup / loop */
static void calibrate() {
    uint32_t best = 0xFFFFFFFFu;
    for (int i = 0; i < 2000; i++) {
        uint32_t c = time_cycles_critical([] {});
        if (c < best) best = c;
    }
    g_timer_overhead = best;
    uint32_t c0 = ESP.getCycleCount();
    int64_t u0 = esp_timer_get_time();
    delay(100);
    uint32_t c1 = ESP.getCycleCount();
    int64_t u1 = esp_timer_get_time();
    if (u1 > u0) g_mhz_measured = (float)(c1 - c0) / (float)(u1 - u0);
}

void setup() {
    Serial.begin(SERIAL_BAUD);
    delay(300);
#ifdef USE_ASCON
    g_algs[g_nalgs++] = &ASCON128;
#endif
#ifdef USE_TINYJAMBU
    g_algs[g_nalgs++] = &TINYJAMBU128;
#endif
    hex2bytes(DEMO_KEY_HEX, g_key, sizeof g_key);
    memcpy(g_ad, DEVICE_ID, g_adlen);
    for (int t = 0; t < 5 && !g_sensor_ok; t++) {   /* beri modul waktu siap; berhenti segera setelah terdeteksi */
        init_sensor();
        if (!g_sensor_ok) delay(100);
    }
    calibrate();
    led_idle();
    Serial.printf("\n#READY fw=%s device=%s algorithms=%d sensor=%s\n", FW_VERSION, DEVICE_ID, g_nalgs,
                  g_sensor_ok ? "BME280" : "NONE");
}

void loop() {
    static size_t len = 0;
    static bool overflow = false;
    while (Serial.available()) {
        int c = Serial.read();
        if (c < 0) break;
        if (c == '\r') continue;
        if (c == '\n') {
            if (overflow) Serial.printf("!ERR baris terlalu panjang (>%d)\n", LINE_BUF - 1);
            else { g_line[len] = 0; handle_line(g_line); }
            len = 0;
            overflow = false;
            continue;
        }
        if (len < sizeof g_line - 1) g_line[len++] = (char)c;
        else overflow = true;
    }
}
