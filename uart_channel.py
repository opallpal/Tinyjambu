"""
uart_channel.py
================
Jalur UART SIMULASI (in-memory) antara simulator perangkat dan penerima.

Ini BUKAN pengukuran UART nyata. Latensi dimodelkan: waktu transmisi dari baudrate
(8N1 = 10 bit/byte) + latensi dasar + jitter acak. Karena memakai time.sleep(),
RTT yang terukur sebagian besar adalah angka model ini, bukan kinerja kripto.
Parameter yang SAMA dipakai untuk kedua algoritma.

Antarmuka dibuat identik dengan MQTTChannel (send/receive/reply/wait_reply/close)
sehingga bisa diganti pyserial pada ESP32 sungguhan tanpa mengubah modul lain.
"""

import queue
import random
import time


class UARTChannel:
    def __init__(self, name: str, baudrate: int = 115200, base_latency_ms: float = 2.0,
                 jitter_ms: float = 0.5, seed: int = 0):
        self.name = name
        self.baudrate = baudrate
        self.base_latency_ms = base_latency_ms
        self.jitter_ms = jitter_ms
        self._rng = random.Random(f"{seed}|uart|{name}")   # jitter reprodusibel
        self._uplink: "queue.Queue[bytes]" = queue.Queue()
        self._downlink: "queue.Queue[bytes]" = queue.Queue()
        self.last_dec_ns = 0   # diisi penerima: durasi dekripsi paket terakhir

    def _delay_s(self, n_bytes: int) -> float:
        tx = (n_bytes * 10) / self.baudrate
        return tx + (self.base_latency_ms + self._rng.uniform(0, self.jitter_ms)) / 1000.0

    # pengirim (device) -> penerima
    def send(self, payload: bytes) -> float:
        d = self._delay_s(len(payload))
        time.sleep(d)
        self._uplink.put(payload)
        return d

    def receive(self, timeout: float = 5.0):
        try:
            return self._uplink.get(timeout=timeout)
        except queue.Empty:
            return None

    # penerima -> pengirim (ACK/NACK)
    def reply(self, payload: bytes) -> float:
        d = self._delay_s(len(payload))
        time.sleep(d)
        self._downlink.put(payload)
        return d

    def wait_reply(self, timeout: float = 5.0):
        try:
            return self._downlink.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self):
        pass
