#ifndef STUB_ESP_HEAP_CAPS_H
#define STUB_ESP_HEAP_CAPS_H
#define MALLOC_CAP_INTERNAL 0
static inline unsigned heap_caps_get_free_size(int) { return 0; }
static inline unsigned heap_caps_get_minimum_free_size(int) { return 0; }
#endif
