"""
device_sim.py
==============
Simulator perangkat IoT. Alur satu paket (sama untuk semua algoritma):

    Sensor (sintetis) -> Payload JSON -> Enkripsi AEAD -> [Tamper?] -> Kirim (UART/MQTT)
    -> tunggu ACK/NACK dari penerima

Payload sintetis: tidak ada sensor fisik. Payload dibangkitkan DETERMINISTIK dari
(seed, ukuran, indeks perangkat, pengulangan), sehingga kedua algoritma menerima
plaintext yang IDENTIK pada setiap pengulangan.

Format paket di kanal:  header(16 B: device_id, di-pad 0x00) || nonce || ciphertext || tag
Associated data (AD)  :  device_id (sama untuk kedua algoritma)
"""

import json
import random
import string
import time

import attacker
from metrics import PacketRecord

HEADER_LEN = 16
ACK, NACK = b"ACK", b"NACK"


def generate_sensor_reading(target_size: int, rng: random.Random, index: int = 0) -> bytes:
    """JSON sensor (suhu/kelembaban/cahaya) dengan panjang TEPAT target_size byte."""
    reading = {
        "ts": 1_700_000_000 + index,
        "t": round(rng.uniform(20.0, 35.0), 2),
        "h": round(rng.uniform(30.0, 90.0), 1),
        "l": round(rng.uniform(0.0, 1000.0), 1),
    }
    base = json.dumps(reading, separators=(",", ":"))
    if len(base) == target_size:
        return base.encode()
    pad_needed = target_size - len(base) - len(',"pad":""')
    if pad_needed < 0:
        raise ValueError(f"payload_size={target_size} terlalu kecil (minimum {len(base) + 9} byte)")
    reading["pad"] = "".join(rng.choices(string.ascii_lowercase, k=pad_needed))
    payload = json.dumps(reading, separators=(",", ":")).encode()
    assert len(payload) == target_size, (len(payload), target_size)
    return payload


def payload_for(seed, size: int, device_idx: int, repetition: int) -> bytes:
    """Plaintext deterministik; sama untuk semua algoritma pada (size, device, rep) yang sama."""
    rng = random.Random(f"{seed}|payload|{size}|{device_idx}|{repetition}")
    return generate_sensor_reading(size, rng, index=device_idx * 100_000 + repetition)


class IoTDevice:
    def __init__(self, device_id: str, cipher, key: bytes, channel, channel_type: str,
                 attack_rng: random.Random):
        if len(device_id.encode()) > HEADER_LEN:
            raise ValueError("device_id maksimum 16 byte")
        self.device_id = device_id
        self.cipher = cipher
        self.key = key
        self.channel = channel
        self.channel_type = channel_type
        self.attack_rng = attack_rng

    def send_packet(self, plaintext: bytes, scenario: str, payload_size: int, n_devices: int,
                    device_idx: int, repetition: int, block_pos: int,
                    condition: str = "normal", attack_variant: str = None) -> PacketRecord:
        ad = self.device_id.encode()

        # --- enkripsi (waktu kripto murni di sisi pengirim) ---
        nonce = self.cipher.generate_nonce()
        t = time.perf_counter_ns()
        ct_tag = self.cipher.encrypt(self.key, nonce, plaintext, ad)
        enc_ns = time.perf_counter_ns() - t

        used_nonce, used_ct = nonce, ct_tag
        if condition == "tampered":
            tp = attacker.generate_tampered_packet(
                self.cipher, self.key, nonce, ct_tag, attack_variant, plaintext, ad, self.attack_rng)
            used_nonce, used_ct = tp.nonce, tp.ciphertext_and_tag

        packet = ad.ljust(HEADER_LEN, b"\x00") + used_nonce + used_ct

        # --- kirim & tunggu balasan (RTT) ---
        t0 = time.perf_counter_ns()
        self.channel.send(packet)
        reply = self.channel.wait_reply(timeout=5.0)
        rtt_ns = time.perf_counter_ns() - t0
        dec_ns = self.channel.last_dec_ns      # diisi penerima sebelum membalas

        status = "ACK" if reply == ACK else ("NACK" if reply == NACK else "TIMEOUT")
        rtt_s = rtt_ns / 1e9
        e2e_s = (enc_ns + rtt_ns) / 1e9
        return PacketRecord(
            algorithm=self.cipher.name, scenario=scenario, channel=self.channel_type,
            condition=condition, attack_variant=attack_variant or "",
            payload_size=payload_size, n_devices=n_devices, device_idx=device_idx,
            repetition=repetition, block_pos=block_pos,
            plaintext_bytes=len(plaintext), packet_bytes=len(packet),
            overhead_bytes=len(packet) - len(plaintext),
            enc_ms=enc_ns / 1e6, dec_ms=dec_ns / 1e6, rtt_ms=rtt_ns / 1e6, e2e_ms=(enc_ns + rtt_ns) / 1e6,
            throughput_Bps=len(packet) / rtt_s if rtt_s > 0 else 0.0,
            goodput_Bps=len(plaintext) / e2e_s if e2e_s > 0 else 0.0,
            accepted=(status == "ACK"), reply_status=status)
