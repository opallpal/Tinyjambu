"""mqtt_bridge.py - alat uji di PC: menjembatani firmware PC (fw_host) ke broker MQTT, meniru papan di mode MQTT.

    stdout fw_host -> publish ke lwc/<device>/up (QoS 1, dikumpulkan per ~1000 byte seperti Io::publish_tx)
    lwc/<device>/down -> stdin fw_host

Hanya menguji sisi LAPTOP (esp32_logger.py --port mqtt:..., chan_runner.py) dan protokolnya. Kode WiFi/MQTT di
firmware ESP32 (io_link.h) TIDAK ikut teruji di sini. Balasan "#HELLO mode=UART" diubah jadi MQTT agar logger mau jalan.
Pakai:  python mqtt_bridge.py --host 127.0.0.1 --port 18830 --fw ./fw_host
"""
import argparse
import socket
import subprocess
import threading

import paho.mqtt.client as mqtt

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", type=int, default=18830)
ap.add_argument("--device", default="S3-N01")
ap.add_argument("--fw", default="./fw_host")
ap.add_argument("--tamper-op", type=int, default=-1, help="uji: ubah satu bit ciphertext pada paket D dengan op ini")
a = ap.parse_args()

up, down = f"lwc/{a.device}/up", f"lwc/{a.device}/down"
proc = subprocess.Popen([a.fw], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
cli = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="fw-bridge")


def on_connect(c, *_):
    c.socket().setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    c.subscribe(down, qos=1)


def on_message(_c, _u, msg):
    proc.stdin.write(msg.payload if msg.payload.endswith(b"\n") else msg.payload + b"\n")
    proc.stdin.flush()


cli.on_connect, cli.on_message = on_connect, on_message
cli.connect(a.host, a.port, keepalive=30)
cli.loop_start()

lock = threading.Lock()
buf = bytearray()


def flush_buf():
    global buf
    with lock:
        if buf:
            cli.publish(up, bytes(buf), qos=1)
            buf = bytearray()


def flusher():            # sisa keluaran terkirim paling lambat 50 ms kemudian
    import time
    while True:
        time.sleep(0.05)
        flush_buf()


threading.Thread(target=flusher, daemon=True).start()
tampered = False
for raw in iter(proc.stdout.readline, b""):
    if raw.startswith(b"#HELLO"):
        raw = raw.replace(b"mode=UART", b"mode=MQTT")
    if a.tamper_op >= 0 and not tampered and raw.startswith(b"D,"):
        f = raw.rstrip(b"\n").split(b",", 7)
        if int(f[6]) == a.tamper_op:
            h = bytearray(f[7]); h[-1] = ord("0") if h[-1] != ord("0") else ord("1"); f[7] = bytes(h)
            raw = b",".join(f) + b"\n"; tampered = True
    with lock:
        buf += raw
    if raw.startswith(b"D,") or len(buf) >= 1000:    # paket D menunggu ACK: kirim segera
        flush_buf()
