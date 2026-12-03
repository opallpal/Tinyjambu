/* Stub Arduino.h untuk menjalankan firmware di PC (HOST). BUKAN pengukuran perangkat keras. */
#ifndef STUB_ARDUINO_H
#define STUB_ARDUINO_H
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/select.h>
#include <ctype.h>
#include <math.h>

typedef int portMUX_TYPE;
#define portMUX_INITIALIZER_UNLOCKED 0
#define portENTER_CRITICAL(m) ((void)(m))
#define portEXIT_CRITICAL(m) ((void)(m))

static inline uint64_t stub_now_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static inline void delay(uint32_t ms) { usleep(ms * 1000u); }
static inline void yield() {}
#define INPUT 0x01
#define INPUT_PULLDOWN 0x09
static inline void pinMode(int, int) {}
static inline int digitalRead(int) { return 0; }
static inline void neopixelWrite(int, uint8_t, uint8_t, uint8_t) {}

class EspClass {
public:
    /* "siklus" palsu = 0,24 x nanodetik (seolah-olah 240 MHz). Nilainya TIDAK bermakna sebagai kinerja ESP32. */
    uint32_t getCycleCount() { return (uint32_t)((double)stub_now_ns() * 0.24); }
    const char *getChipModel() { return "HOST_STUB"; }
    uint32_t getChipRevision() { return 0; }
    uint32_t getChipCores() { return 1; }
    uint32_t getCpuFreqMHz() { return 240; }
    const char *getSdkVersion() { return "host"; }
    uint32_t getHeapSize() { return 0; }
    uint32_t getFreeHeap() { return 0; }
    uint32_t getMinFreeHeap() { return 0; }
    uint32_t getMaxAllocHeap() { return 0; }
    uint32_t getSketchSize() { return 0; }
    uint32_t getFreeSketchSpace() { return 0; }
    uint32_t getFlashChipSize() { return 0; }
};
inline EspClass ESP;

class HostSerial {
    unsigned char buf_[8192];
    size_t head_ = 0, tail_ = 0;
    bool eof_ = false;
    void fill() {
        if (head_ < tail_ || eof_) return;
        fd_set fs; FD_ZERO(&fs); FD_SET(0, &fs);
        struct timeval tv = {0, 5000};
        if (select(1, &fs, NULL, NULL, &tv) > 0) {
            ssize_t n = ::read(0, buf_, sizeof buf_);
            if (n <= 0) eof_ = true; else { head_ = 0; tail_ = (size_t)n; }
        }
    }
public:
    void begin(unsigned long) {}
    int available() { fflush(stdout); fill(); return (int)(tail_ - head_); }   /* flush: supaya pipa terlihat seperti UART */
    int read() { fill(); return head_ < tail_ ? buf_[head_++] : -1; }
    bool host_eof() const { return eof_ && head_ >= tail_; }
    void flush() { fflush(stdout); }
    size_t write(const uint8_t *b, size_t n) { return fwrite(b, 1, n, stdout); }
    size_t print(const char *s) { return fputs(s, stdout) >= 0 ? strlen(s) : 0; }
    size_t print(char c) { return putchar(c) != EOF ? 1 : 0; }
    size_t println(const char *s) { size_t n = print(s); putchar('\n'); return n + 1; }
    int printf(const char *fmt, ...) __attribute__((format(printf, 2, 3))) {
        va_list ap; va_start(ap, fmt);
        int n = vprintf(fmt, ap);
        va_end(ap);
        return n;
    }
};
inline HostSerial Serial;

void setup();
void loop();
#endif
