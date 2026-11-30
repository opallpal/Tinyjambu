"""
mqtt_channel.py
================
Jalur publish/subscribe MQTT SIMULASI (broker in-memory), bukan Mosquitto sungguhan.

Latensi dimodelkan (jaringan + overhead broker + jitter) memakai time.sleep(), jadi RTT
yang terukur sebagian besar adalah angka model ini. Parameter SAMA untuk kedua algoritma.

Perbaikan dari versi lama: tiap kanal berlangganan topik SEKALI dan berhenti berlangganan
saat close(), sehingga antrean tidak menumpuk selama benchmark.

Antarmuka identik dengan UARTChannel (send/receive/reply/wait_reply/close); bisa diganti
paho-mqtt + Mosquitto sungguhan tanpa mengubah modul lain.
"""

import queue
import random
import threading
import time


class InMemoryBroker:
    def __init__(self, broker_latency_ms: float = 4.0, jitter_ms: float = 3.0, seed: int = 0):
        self.broker_latency_ms = broker_latency_ms
        self.jitter_ms = jitter_ms
        self._rng = random.Random(f"{seed}|broker")
        self._subs = {}
        self._lock = threading.Lock()

    def subscribe(self, topic: str) -> "queue.Queue[bytes]":
        q: "queue.Queue[bytes]" = queue.Queue()
        with self._lock:
            self._subs.setdefault(topic, []).append(q)
        return q

    def unsubscribe(self, topic: str, q):
        with self._lock:
            lst = self._subs.get(topic, [])
            if q in lst:
                lst.remove(q)

    def publish(self, topic: str, payload: bytes) -> float:
        with self._lock:
            delay = (self.broker_latency_ms + self._rng.uniform(0, self.jitter_ms)) / 1000.0
            targets = list(self._subs.get(topic, []))
        time.sleep(delay)
        for q in targets:
            q.put(payload)
        return delay


class MQTTChannel:
    def __init__(self, name: str, broker: InMemoryBroker = None, network_latency_ms: float = 8.0,
                 jitter_ms: float = 5.0, seed: int = 0):
        self.name = name
        self.broker = broker or InMemoryBroker(seed=seed)
        self.network_latency_ms = network_latency_ms
        self.jitter_ms = jitter_ms
        self._rng = random.Random(f"{seed}|mqtt|{name}")
        self.up_topic = f"iot/{name}/data"
        self.down_topic = f"iot/{name}/ack"
        self._up_q = self.broker.subscribe(self.up_topic)        # sisi penerima
        self._down_q = self.broker.subscribe(self.down_topic)    # sisi pengirim
        self.last_dec_ns = 0

    def _net_delay_s(self) -> float:
        return (self.network_latency_ms + self._rng.uniform(0, self.jitter_ms)) / 1000.0

    def send(self, payload: bytes) -> float:
        d = self._net_delay_s()
        time.sleep(d)
        return d + self.broker.publish(self.up_topic, payload)

    def receive(self, timeout: float = 5.0):
        try:
            return self._up_q.get(timeout=timeout)
        except queue.Empty:
            return None

    def reply(self, payload: bytes) -> float:
        d = self._net_delay_s()
        time.sleep(d)
        return d + self.broker.publish(self.down_topic, payload)

    def wait_reply(self, timeout: float = 5.0):
        try:
            return self._down_q.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self):
        self.broker.unsubscribe(self.up_topic, self._up_q)
        self.broker.unsubscribe(self.down_topic, self._down_q)
