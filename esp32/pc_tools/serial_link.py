"""serial_link.py - transport baris-demi-baris ke firmware (dipakai esp32_logger.py dan kat_serial.py).

--port bisa berupa:
    COM5 | /dev/ttyUSB0 | /dev/ttyACM0 | /dev/cu.usbserial-xxxx    -> port serial nyata (butuh pyserial)
    mqtt:<host>:<port>[:<device>]                                  -> kanal MQTT lewat broker (mis. mqtt:127.0.0.1:18830:S3-N01);
                                                                      topik lwc/<device>/up (dari ESP32) dan lwc/<device>/down
    exec:<perintah>                                                -> menjalankan program lokal dan memakai
                                                                      stdin/stdout-nya (untuk uji firmware di PC
                                                                      lewat esp32/host_test/fw_host)
Hanya SATU program yang boleh membuka port serial pada satu waktu: tutup Serial Monitor PlatformIO dulu.
"""
import os
import queue
import shlex
import socket
import subprocess
import threading
import time


class LinkError(RuntimeError):
    pass


class Link:
    def __init__(self, port: str, baud: int = 115200):
        self.q: "queue.Queue[str|None]" = queue.Queue()
        self._stop = False
        self.proc = None
        self.ser = None
        self.mq = None
        if port.startswith("mqtt:"):
            self._open_mqtt(port)
            return
        if port.startswith("exec:"):
            self.proc = subprocess.Popen(shlex.split(port[5:]), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         bufsize=0)
            target = self._read_proc
        else:
            try:
                import serial  # pyserial
            except ImportError as e:
                raise LinkError("pyserial belum terpasang. Jalankan: pip install pyserial") from e
            try:
                self.ser = serial.Serial(port, baud, timeout=0.2)
            except Exception as e:  # noqa: BLE001
                raise LinkError(f"Tidak bisa membuka {port}: {e}\n"
                                "Penyebab umum: nama port salah, Serial Monitor PlatformIO masih terbuka, "
                                "atau driver USB-serial (CP210x/CH340) belum terpasang.") from e
            target = self._read_serial
        self.t = threading.Thread(target=target, daemon=True)
        self.t.start()

    # --- MQTT -----------------------------------------------------------------------
    def _open_mqtt(self, spec: str):
        try:
            import paho.mqtt.client as mqtt
        except ImportError as e:
            raise LinkError("paho-mqtt belum terpasang. Jalankan: pip install paho-mqtt") from e
        parts = spec.split(":")
        if len(parts) < 3:
            raise LinkError("Format --port MQTT: mqtt:<host>:<port>[:<device>]  contoh: mqtt:127.0.0.1:18830:S3-N01")
        host, port = parts[1], int(parts[2])
        device = parts[3] if len(parts) > 3 else "S3-N01"
        self.up, self.down = f"lwc/{device}/up", f"lwc/{device}/down"
        self._mqbuf = b""
        ready = threading.Event()
        cli = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"lwc-logger-{os.getpid()}")

        def on_connect(c, _u, _f, rc, _p=None):
            if getattr(rc, "is_failure", rc != 0):
                return
            try:                            # tanpa Nagle: ACK kecil tidak boleh tertahan ~40 ms (akan masuk ke RTT)
                c.socket().setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except Exception:  # noqa: BLE001
                pass
            c.subscribe(self.up, qos=int(os.environ.get("LWC_SUB_QOS", "1")))     # subscribe ulang otomatis bila sambungan putus lalu pulih
            ready.set()

        def on_message(_c, _u, msg):
            self._mqbuf += msg.payload      # aliran byte: satu baris boleh terbelah di dua pesan
            while b"\n" in self._mqbuf:
                line, self._mqbuf = self._mqbuf.split(b"\n", 1)
                self.q.put(line.decode("utf-8", "replace").strip("\r"))

        cli.on_connect, cli.on_message = on_connect, on_message
        try:
            cli.connect(host, port, keepalive=30)
        except Exception as e:  # noqa: BLE001
            raise LinkError(f"Tidak bisa terhubung ke broker {host}:{port}: {e}\n"
                            "Pastikan Mosquitto berjalan di laptop dan port/firewall benar.") from e
        cli.loop_start()
        if not ready.wait(10):
            cli.loop_stop()
            raise LinkError(f"Broker {host}:{port} tidak menjawab dalam 10 detik.")
        self.mq = cli

    # --- pembaca di thread terpisah -------------------------------------------------
    def _read_serial(self):
        buf = b""
        while not self._stop:
            try:
                chunk = self.ser.read(self.ser.in_waiting or 1)
            except Exception:  # noqa: BLE001
                break
            if not chunk:
                continue
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                self.q.put(line.decode("utf-8", "replace").strip("\r"))
        self.q.put(None)

    def _read_proc(self):
        for raw in iter(self.proc.stdout.readline, b""):
            self.q.put(raw.decode("utf-8", "replace").rstrip("\r\n"))
        self.q.put(None)

    # --- API ------------------------------------------------------------------------
    def write_line(self, line: str):
        data = (line + "\n").encode()
        if self.mq:
            self.mq.publish(self.down, data, qos=1)
        elif self.ser:
            self.ser.write(data)
            self.ser.flush()
        else:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()

    def read_line(self, timeout: float):
        """Satu baris, atau None bila timeout. Melempar LinkError bila koneksi tertutup."""
        try:
            item = self.q.get(timeout=timeout)
        except queue.Empty:
            return None
        if item is None:
            raise LinkError("koneksi ditutup (perangkat/program berhenti)")
        return item

    def drain(self, quiet_s: float = 0.3):
        while self.read_line(quiet_s) is not None:
            pass

    def command(self, line: str, is_end, idle_timeout: float = 30.0, on_line=None):
        """Kirim perintah, kumpulkan semua baris sampai is_end(baris) bernilai True.
        idle_timeout = batas diam (detik) antar-baris, bukan batas total."""
        self.write_line(line)
        out = []
        while True:
            ln = self.read_line(idle_timeout)
            if ln is None:
                raise LinkError(f"timeout {idle_timeout:.0f} s menunggu balasan '{line}'. "
                                "Firmware tidak merespons: cek port/baud, env firmware, dan reset papan.")
            if not ln.strip():
                continue
            out.append(ln)
            if on_line:
                on_line(ln)
            if is_end(ln):
                return out

    def wait_ready(self, boot_wait: float):
        """Tunggu banner '#READY' (papan reset saat port dibuka). Mengembalikan True bila terlihat."""
        import time
        end = time.time() + boot_wait
        while time.time() < end:
            ln = self.read_line(0.2)
            if ln and ln.startswith("#READY"):
                self.drain(0.3)
                return True
        return False

    def handshake(self, boot_wait: float):
        """Sapa firmware dengan HELLO dan baca kanal yang dipakainya: 'UART' atau 'MQTT'; None bila tidak menjawab
        (firmware lama). Serial: papan reset saat port dibuka, jadi tunggu #READY dulu. MQTT: papan tidak direset."""
        if not self.mq:
            self.wait_ready(boot_wait)
        end = time.time() + (max(boot_wait, 30.0) if self.mq else boot_wait + 10.0)
        next_send = 0.0
        while time.time() < end:
            if time.time() >= next_send:
                self.write_line("HELLO")
                next_send = time.time() + 2.0
            ln = self.read_line(0.2)
            if ln and ln.startswith("#HELLO"):
                self.drain(0.3)
                return "MQTT" if "mode=MQTT" in ln else "UART"
        return None

    def close(self):
        self._stop = True
        try:
            if self.mq:
                self.mq.loop_stop()
                self.mq.disconnect()
            if self.ser:
                self.ser.close()
            if self.proc:
                try:
                    self.proc.stdin.close()
                except Exception:  # noqa: BLE001
                    pass
                self.proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            pass
