#ifndef STUB_ESP_SYSTEM_H
#define STUB_ESP_SYSTEM_H
#include <Arduino.h>
static inline uint32_t esp_random(void) {
    static uint64_t s = 0x9E3779B97F4A7C15ull ^ stub_now_ns();
    s ^= s << 13; s ^= s >> 7; s ^= s << 17;      /* xorshift64: hanya untuk uji di PC */
    return (uint32_t)(s >> 16);
}
#endif
