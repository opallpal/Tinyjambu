/* Penjalan host: memanggil setup()/loop() firmware dengan stdin/stdout sebagai Serial. */
#include <Arduino.h>
int main() {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    setup();
    while (!Serial.host_eof()) loop();
    fflush(stdout);
    return 0;
}
