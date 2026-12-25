/*
 * io_link.h - satu antarmuka masukan/keluaran baris untuk dua kanal: UART (kabel USB ke laptop) dan MQTT (WiFi).
 *
 * Seluruh protokol firmware berbasis baris teks. Kanal hanya mengganti PENGANGKUTNYA:
 *   UART : Serial 115200 8N1.
 *   MQTT : keluaran dikumpulkan lalu dikirim ke topik  lwc/<DEVICE_ID>/up   (QoS 1);
 *          masukan (perintah, ACK) datang dari topik   lwc/<DEVICE_ID>/down (QoS 1).
 * Bagian WiFi/MQTT hanya ikut dikompilasi bila LINK_MQTT=1 (env "both"). Tanpa itu, kelas ini murni pembungkus Serial.
 *
 * Aturan yang dijaga: kode di sini TIDAK PERNAH dipanggil di dalam jendela ukur siklus kripto (time_cycles_critical).
 */
#ifndef IO_LINK_H
#define IO_LINK_H

#ifndef UP_QOS
#define UP_QOS 1
#endif

#include <Arduino.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "config.h"

#if LINK_MQTT
#include <WiFi.h>
#include <MQTT.h> /* 256dpi/arduino-mqtt */
#if __has_include("secrets.h")
#include "secrets.h" /* WIFI_SSID, WIFI_PASS, MQTT_HOST, MQTT_PORT - berkas lokal, tidak masuk git */
#endif
#ifndef WIFI_SSID
#define WIFI_SSID ""
#endif
#ifndef WIFI_PASS
#define WIFI_PASS ""
#endif
#ifndef MQTT_HOST
#define MQTT_HOST ""
#endif
#ifndef MQTT_PORT
#define MQTT_PORT 1883
#endif
#endif

#define IO_LINE_MAX 768   /* satu baris keluaran terpanjang: paket D = 2 x (16+256+16) hex + kepala */

enum IoMode { IO_UART = 0, IO_MQTT = 1 };

class Io {
public:
    IoMode mode = IO_UART;
    unsigned long tx_drop = 0;   /* potongan keluaran MQTT yang gagal terkirim (harus 0) */

    int printf(const char *fmt, ...) __attribute__((format(printf, 2, 3))) {
        char tmp[IO_LINE_MAX];
        va_list ap;
        va_start(ap, fmt);
        int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
        va_end(ap);
        if (n < 0) return 0;
        if ((size_t)n >= sizeof tmp) n = (int)sizeof tmp - 1;
        write(tmp, (size_t)n);
        return n;
    }

    void write(const char *p, size_t n) {
#if LINK_MQTT
        if (mode == IO_MQTT) {
            if (txn_ + n > sizeof tx_) publish_tx();
            if (n > sizeof tx_) n = sizeof tx_;
            memcpy(tx_ + txn_, p, n);
            txn_ += n;
            if (txn_ >= IO_TX_FLUSH_AT) publish_tx();
            return;
        }
#endif
        Serial.write((const uint8_t *)p, n);
    }

    /* UART: tunggu sampai semua byte keluar dari FIFO. MQTT: kirim sisa keluaran sekarang. */
    void flush() {
#if LINK_MQTT
        if (mode == IO_MQTT) { publish_tx(); return; }
#endif
        Serial.flush();
    }

    int available() {
#if LINK_MQTT
        if (mode == IO_MQTT) {
            mqtt_->loop();
            return (int)rxn_;
        }
#endif
        return Serial.available();
    }

    int read() {
#if LINK_MQTT
        if (mode == IO_MQTT) {
            if (!rxn_) return -1;
            int c = (unsigned char)rx_[rxh_];
            rxh_ = (rxh_ + 1) % sizeof rx_;
            rxn_--;
            return c;
        }
#endif
        return Serial.read();
    }

    /* UART: selalu siap. MQTT: sambung ulang WiFi/broker bila putus (di LUAR jendela ukur). */
    bool ensure() {
#if LINK_MQTT
        if (mode == IO_MQTT) {
            if (WiFi.status() == WL_CONNECTED && mqtt_->connected()) return true;
            return connect_net(10000);
        }
#endif
        return true;
    }

#if LINK_MQTT
    static bool configured() { return WIFI_SSID[0] && MQTT_HOST[0]; }

    /* Dipanggil saat boot bila tidak ada laptop di kabel serial. true = WiFi dan broker tersambung. */
    bool start() {
        if (!configured()) return false;
        snprintf(up_topic_, sizeof up_topic_, "lwc/%s/up", DEVICE_ID);
        snprintf(down_topic_, sizeof down_topic_, "lwc/%s/down", DEVICE_ID);
        if (!mqtt_) mqtt_ = new MQTTClient(2048);
        self_ = this;
        txn_ = rxn_ = rxh_ = 0;
        if (!connect_net(20000)) return false;
        mode = IO_MQTT;
        return true;
    }

    /* Kembali ke UART dan matikan radio (WiFi tidak boleh aktif saat pengukuran kripto murni). */
    void stop() {
        if (mqtt_) mqtt_->disconnect();
        WiFi.disconnect(true, false);
        WiFi.mode(WIFI_OFF);
        mode = IO_UART;
        txn_ = rxn_ = rxh_ = 0;
    }

    const char *up_topic() const { return up_topic_; }
    const char *down_topic() const { return down_topic_; }
#endif

private:
#if LINK_MQTT
    static const size_t IO_TX_FLUSH_AT = 1000;
    MQTTClient *mqtt_ = nullptr;
    WiFiClient net_;
    char up_topic_[40] = {0}, down_topic_[40] = {0};
    char tx_[1400];
    size_t txn_ = 0;
    char rx_[2048];
    size_t rxh_ = 0, rxn_ = 0;
    static Io *self_;

    static void on_msg(MQTTClient *, char *topic, char *bytes, int length) {
        Io *o = self_;
        if (!o || strcmp(topic, o->down_topic_) != 0) return;
        for (int i = 0; i < length && o->rxn_ < sizeof o->rx_; i++)
            o->rx_[(o->rxh_ + o->rxn_++) % sizeof o->rx_] = bytes[i];
        if ((length == 0 || bytes[length - 1] != '\n') && o->rxn_ < sizeof o->rx_)   /* mosquitto_pub tanpa \n */
            o->rx_[(o->rxh_ + o->rxn_++) % sizeof o->rx_] = '\n';
    }

    bool connect_net(uint32_t wifi_timeout_ms) {
        if (WiFi.status() != WL_CONNECTED) {
            WiFi.mode(WIFI_STA);
            WiFi.setSleep(false);   /* tanpa power-save modem: latensi lebih stabil */
            WiFi.begin(WIFI_SSID, WIFI_PASS);
            const uint32_t t0 = millis();
            while (WiFi.status() != WL_CONNECTED && millis() - t0 < wifi_timeout_ms) delay(100);
            if (WiFi.status() != WL_CONNECTED) return false;
        }
        if (!mqtt_->connected()) {
            mqtt_->begin(MQTT_HOST, MQTT_PORT, net_);
            mqtt_->setOptions(30, true, 5000);   /* keepalive 30 s, clean session, timeout 5 s */
            mqtt_->onMessageAdvanced(&Io::on_msg);
            char cid[32];
            snprintf(cid, sizeof cid, "esp32s3-%s", DEVICE_ID);
            if (!mqtt_->connect(cid)) return false;
            net_.setNoDelay(true);   /* tanpa Nagle: paket kecil (ACK) tidak tertahan oleh ACK-tertunda sisi lawan */
            if (!mqtt_->subscribe(down_topic_, 1)) return false;
        }
        return true;
    }

    void publish_tx() {
        if (!txn_) return;
        const bool ok = ensure() && mqtt_->publish(up_topic_, tx_, (int)txn_, false, UP_QOS);   /* QoS 1 (default proposal); -DUP_QOS=0 hanya untuk diagnosis latensi */
        #ifdef DIAG_KICK
        if (ok && UP_QOS > 0) mqtt_->publish("lwc/kick", "", 0, false, 0);   /* diagnosis: paket kecil pembawa ACK TCP */
#endif
        if (!ok) tx_drop++;
        txn_ = 0;
    }
#endif
};

#if LINK_MQTT
Io *Io::self_ = nullptr;
#endif

#endif /* IO_LINK_H */
