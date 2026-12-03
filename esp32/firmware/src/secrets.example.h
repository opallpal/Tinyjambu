/* Salin berkas ini menjadi secrets.h (satu folder) lalu isi. secrets.h TIDAK ikut git (.gitignore). */
#define WIFI_SSID "NamaWiFi2G4"        /* ESP32-S3 hanya mendukung 2,4 GHz */
#define WIFI_PASS "isi-password"
#define MQTT_HOST "192.168.1.10"       /* alamat IP laptop yang menjalankan Mosquitto (ipconfig / ip addr) */
#define MQTT_PORT 18830                /* sesuaikan dengan port Mosquitto; 1883 bila tidak bentrok dengan service Windows */
