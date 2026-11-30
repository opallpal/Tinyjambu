/* Stub I2C: alamat 0x76 menjawab chip_id 0x60 (BME280 palsu). HOST_NO_SENSOR=1 -> tidak ada perangkat. */
#ifndef STUB_WIRE_H
#define STUB_WIRE_H
#include <Arduino.h>
class TwoWire {
    uint8_t addr_ = 0, last_reg_ = 0;
    bool present(uint8_t a) { return a == 0x76 && !getenv("HOST_NO_SENSOR"); }
public:
    bool begin(int = -1, int = -1, uint32_t = 0) { return true; }
    bool setClock(uint32_t) { return true; }
    void beginTransmission(uint8_t a) { addr_ = a; }
    size_t write(uint8_t r) { last_reg_ = r; return 1; }
    uint8_t endTransmission(bool = true) { return present(addr_) ? 0 : 2; }
    uint8_t requestFrom(uint8_t a, uint8_t n) { addr_ = a; return (present(a) && n == 1) ? 1 : 0; }
    int read() { return last_reg_ == 0xD0 ? 0x60 : 0; }
    bool end() { return true; }
    uint16_t getTimeOut() { return 50; }
    void setTimeOut(uint16_t) {}
};
inline TwoWire Wire;
#endif
