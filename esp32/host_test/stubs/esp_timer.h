#ifndef STUB_ESP_TIMER_H
#define STUB_ESP_TIMER_H
#include <Arduino.h>
static inline int64_t esp_timer_get_time() { return (int64_t)(stub_now_ns() / 1000ull); }
#endif
