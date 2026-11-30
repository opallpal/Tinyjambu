/* Stub BME280: nilai palsu deterministik. Hanya untuk uji alur di PC. */
#ifndef STUB_BME280_H
#define STUB_BME280_H
#include <Wire.h>
class Adafruit_BME280 {
    int n_ = 0;
public:
    enum sensor_sampling { SAMPLING_NONE = 0, SAMPLING_X1 = 1, SAMPLING_X2 = 2, SAMPLING_X16 = 5 };
    enum sensor_mode { MODE_SLEEP = 0, MODE_FORCED = 1, MODE_NORMAL = 3 };
    enum sensor_filter { FILTER_OFF = 0, FILTER_X2 = 1 };
    enum standby_duration { STANDBY_MS_0_5 = 0, STANDBY_MS_1000 = 5 };
    bool begin(uint8_t = 0x76, TwoWire * = &Wire) { return true; }
    void setSampling(sensor_mode = MODE_NORMAL, sensor_sampling = SAMPLING_X16, sensor_sampling = SAMPLING_X16,
                     sensor_sampling = SAMPLING_X16, sensor_filter = FILTER_OFF, standby_duration = STANDBY_MS_0_5) {}
    bool takeForcedMeasurement() { n_++; usleep(2000); return true; }
    float readTemperature() { return 27.0f + 0.01f * (float)(n_ % 50); }
    float readPressure() { return 100800.0f + (float)(n_ % 20); }
    float readHumidity() { return 61.0f + 0.02f * (float)(n_ % 50); }
};
#endif
