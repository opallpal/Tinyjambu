#ifndef STUB_FREERTOS_TASK_H
#define STUB_FREERTOS_TASK_H
/* Stub: task dijalankan SINKRON di PC; high-water mark selalu 0 (stack tidak terukur di PC). */
typedef void *TaskHandle_t;
typedef void (*TaskFunction_t)(void *);
#define pdPASS 1
static inline unsigned uxTaskGetStackHighWaterMark(void *) { return 0; }
static inline unsigned uxTaskPriorityGet(void *) { return 1; }
static inline int xPortGetCoreID(void) { return 0; }
static inline void vTaskDelete(void *) {}
static inline int xTaskCreatePinnedToCore(TaskFunction_t fn, const char *, unsigned, void *arg, unsigned, TaskHandle_t *h, int) {
    if (h) *h = 0;
    fn(arg);
    return pdPASS;
}
#endif
