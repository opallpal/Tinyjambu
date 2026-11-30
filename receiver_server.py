"""
receiver_server.py
===================
Penerima (gateway): mengambil paket dari kanal (UART/MQTT), memverifikasi tag + dekripsi
dengan cipher yang dipilih, membalas ACK/NACK, lalu mencatat ke SQLite.

Urutan penting: dekripsi diukur -> BALAS -> baru tulis database. Penulisan disk tidak
ikut dalam RTT. Durasi dekripsi disimpan di channel.last_dec_ns sebelum membalas.

Penerima tidak tahu apakah paket 'tampered'; label kebenaran (ground truth) hanya ada
di CSV sisi pengirim. Tabel verification_log menyimpan keputusan penerima + algoritma.
"""

import os
import sqlite3
import threading
import time

from device_sim import ACK, NACK, HEADER_LEN

_DB_LOCK = threading.Lock()


def init_db(path: str) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    if os.path.exists(path):
        os.remove(path)                       # satu database per run
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.execute("PRAGMA synchronous=OFF")
    conn.execute("""CREATE TABLE valid_data (
        id INTEGER PRIMARY KEY AUTOINCREMENT, algorithm TEXT, device_id TEXT,
        channel TEXT, payload TEXT, received_at REAL)""")
    conn.execute("""CREATE TABLE verification_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, algorithm TEXT, device_id TEXT,
        channel TEXT, result TEXT, dec_ms REAL, received_at REAL)""")
    conn.commit()
    return conn


class ReceiverServer:
    def __init__(self, cipher, key: bytes, channel, channel_type: str, db: sqlite3.Connection):
        self.cipher = cipher
        self.key = key
        self.channel = channel
        self.channel_type = channel_type
        self.db = db
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)

    def _loop(self):
        while not self._stop.is_set():
            packet = self.channel.receive(timeout=0.1)
            if packet is not None:
                self.handle_packet(packet)

    def handle_packet(self, packet: bytes):
        nl = self.cipher.nonce_len
        header = packet[:HEADER_LEN]
        nonce = packet[HEADER_LEN:HEADER_LEN + nl]
        ct_tag = packet[HEADER_LEN + nl:]
        ad = header.rstrip(b"\x00")

        t = time.perf_counter_ns()
        try:
            plaintext = self.cipher.decrypt(self.key, nonce, ct_tag, ad)
        except Exception:                    # paket rusak -> tolak, jangan matikan penerima
            plaintext = None
        dec_ns = time.perf_counter_ns() - t

        self.channel.last_dec_ns = dec_ns
        self.channel.reply(ACK if plaintext is not None else NACK)

        device_id = ad.decode("utf-8", errors="replace")
        now = time.time()
        with _DB_LOCK:
            if plaintext is not None:
                self.db.execute(
                    "INSERT INTO valid_data (algorithm, device_id, channel, payload, received_at) "
                    "VALUES (?,?,?,?,?)",
                    (self.cipher.name, device_id, self.channel_type,
                     plaintext.decode("utf-8", errors="replace"), now))
            self.db.execute(
                "INSERT INTO verification_log (algorithm, device_id, channel, result, dec_ms, received_at) "
                "VALUES (?,?,?,?,?,?)",
                (self.cipher.name, device_id, self.channel_type,
                 "ACCEPTED" if plaintext is not None else "REJECTED", dec_ns / 1e6, now))
            self.db.commit()
