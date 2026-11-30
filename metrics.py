"""
metrics.py
===========
Struktur data hasil + pengukuran sumber daya.

Perbedaan penting dari versi lama:
  * Waktu KRIPTO diukur terpisah: enc_ms (pengirim) dan dec_ms (penerima), memakai
    time.perf_counter_ns() yang hanya membungkus pemanggilan cipher.encrypt()/decrypt().
  * rtt_ms  = dari paket dikirim sampai ACK/NACK diterima (TIDAK termasuk enkripsi).
    e2e_ms  = enc_ms + rtt_ms.  RTT sebagian besar adalah angka model kanal simulasi.
  * CPU dan RAM TIDAK lagi dicatat per paket (tidak bermakna pada simulasi satu-proses).
    Dicatat per BLOK (satu algoritma x satu konfigurasi):
       cpu_percent_proc = delta time.process_time() / delta waktu dinding x 100
                          (persen satu core, seluruh thread proses Python)
       rss_mean_mb / rss_peak_mb dari cuplikan RSS selama blok berjalan.
"""

import threading
import time
from dataclasses import dataclass, field

try:
    import psutil
except ImportError:      # pragma: no cover
    psutil = None


@dataclass
class PacketRecord:
    algorithm: str
    scenario: str
    channel: str
    condition: str            # normal | tampered
    attack_variant: str       # "" bila normal
    payload_size: int         # ukuran plaintext target (byte)
    n_devices: int
    device_idx: int
    repetition: int
    block_pos: int            # urutan blok algoritma pada konfigurasi ini (1 atau 2)
    plaintext_bytes: int
    packet_bytes: int         # header + nonce + ciphertext + tag
    overhead_bytes: int       # packet_bytes - plaintext_bytes
    enc_ms: float
    dec_ms: float
    rtt_ms: float
    e2e_ms: float
    throughput_Bps: float     # packet_bytes / rtt  (byte per detik)
    goodput_Bps: float        # plaintext_bytes / e2e (byte per detik)
    accepted: bool
    reply_status: str         # ACK | NACK | TIMEOUT
    timestamp: float = field(default_factory=time.time)


@dataclass
class BlockRecord:
    algorithm: str
    scenario: str
    channel: str
    condition: str
    attack_variant: str
    payload_size: int
    n_devices: int
    n_packets: int
    block_pos: int
    wall_s: float
    cpu_percent_proc: float
    rss_mean_mb: float
    rss_peak_mb: float


class ResourceMonitor:
    """Mencuplik RSS proses pada interval tetap di thread terpisah."""

    def __init__(self, interval_s: float = 0.05):
        self.interval_s = interval_s
        self._proc = psutil.Process() if psutil else None
        self._samples = []          # (t_perf, rss_mb)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None

    def rss_mb(self) -> float:
        return self._proc.memory_info().rss / (1024 * 1024) if self._proc else float("nan")

    def _run(self):
        while not self._stop.is_set():
            s = (time.perf_counter(), self.rss_mb())
            with self._lock:
                self._samples.append(s)
            self._stop.wait(self.interval_s)

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1.0)

    def window(self, t0: float, t1: float):
        """(rata-rata, puncak) RSS dalam jendela [t0, t1] (waktu perf_counter)."""
        with self._lock:
            vals = [v for (t, v) in self._samples if t0 <= t <= t1]
        if not vals:
            v = self.rss_mb()
            return v, v
        return sum(vals) / len(vals), max(vals)

    @property
    def available(self) -> bool:
        return self._proc is not None
