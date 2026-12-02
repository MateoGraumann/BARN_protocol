# barn/transport.py — UDP / Wi-Fi adapters (BarnClient / BarnServer)
"""Thin I/O layer driving BarnSession Sans-I/O machines."""

import socket
import time

from barn.core import (
    UDP_PORT,
    HANDSHAKE_LEN,
    MODE_RESILIENT,
    MODE_THROUGHPUT,
    validate_mode,
)
from barn.session import BarnSession

try:
    import network
    _HAS_NETWORK = True
except ImportError:
    network = None
    _HAS_NETWORK = False

HANDSHAKE_RETRIES = 5
HANDSHAKE_TIMEOUT_S = 1.0
DEFAULT_INTER_PACKET_S = 0.025


def _now_ms():
    ticks_ms = getattr(time, "ticks_ms", None)
    if ticks_ms is not None:
        return ticks_ms()
    return time.perf_counter() * 1000.0


def _elapsed_ms(t0):
    ticks_diff = getattr(time, "ticks_diff", None)
    if ticks_diff is not None:
        return ticks_diff(_now_ms(), t0)
    return int(_now_ms() - t0)


def connect_wifi(ssid, password):
    if not _HAS_NETWORK:
        return None
    if not ssid:
        raise RuntimeError("Wi-Fi required: pass ssid/password (see examples/local_config.example.py)")

    wlan = network.WLAN(network.STA_IF)
    wlan.active(False)
    time.sleep(0.5)
    wlan.active(True)
    try:
        wlan.config(pm=0xa11140)
    except (ValueError, OSError, TypeError):
        pass
    wlan.connect(ssid, password)

    print("Conectando a Wi-Fi...", end="")
    max_wait = 15
    while max_wait > 0 and wlan.status() not in (3, -1, -2, -3):
        print(".", end="")
        max_wait -= 1
        time.sleep(1)

    if wlan.status() != 3:
        raise RuntimeError("Error Wi-Fi (código %s)" % (wlan.status(),))

    ip = wlan.ifconfig()[0]
    print("\n[WIFI] Conectado. IP local: %s" % (ip,))
    return ip


class BarnClient:
    """UDP sender: handshake + encode_bytes stream."""

    def __init__(self, target_ip, psk, port=UDP_PORT, mode=MODE_RESILIENT,
                 retries=HANDSHAKE_RETRIES, timeout_s=HANDSHAKE_TIMEOUT_S,
                 inter_packet_s=DEFAULT_INTER_PACKET_S):
        self.target_ip = target_ip
        self.port = port
        self.psk = psk
        self.mode = validate_mode(mode)
        self.retries = retries
        self.timeout_s = timeout_s
        self.inter_packet_s = inter_packet_s

    def _handshake(self, sock, session):
        dest = (self.target_ip, self.port)
        packet = session.handshake_packet()
        sock.settimeout(self.timeout_s)
        try:
            for attempt in range(1, self.retries + 1):
                print("[TX] Handshake intento %d/%d..." % (attempt, self.retries))
                sock.sendto(packet, dest)
                try:
                    data, _addr = sock.recvfrom(256)
                except OSError:
                    continue
                if len(data) != HANDSHAKE_LEN:
                    continue
                if session.handle_handshake_reply(data):
                    print("[TX] Handshake autenticado OK (mode=%s)." % (self.mode,))
                    return True
                print("[TX] AUTH_TAG del receptor inválido; reintentando...")
        finally:
            try:
                sock.settimeout(None)
            except OSError:
                pass
        return False

    def send(self, message, drop_seqs=None):
        payload = message.encode("utf-8") if isinstance(message, str) else bytes(message)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        session = BarnSession(self.psk, mode=self.mode)
        dest = (self.target_ip, self.port)

        print("[TX] BARN → %s:%d (%d bytes, mode=%s)..." % (
            self.target_ip, self.port, len(payload), self.mode))

        try:
            if not self._handshake(sock, session):
                print("[ERROR] Handshake fallido tras agotar reintentos.")
                return False

            packets = session.encode_bytes(payload)
            for seq, packet in enumerate(packets):
                if drop_seqs is not None and seq in drop_seqs:
                    print("[SIMULACIÓN] Descartando paquete seq=%d" % (seq,))
                    continue
                sock.sendto(packet, dest)
                time.sleep(self.inter_packet_s)

            sock.sendto(session.eot_packet(len(payload)), dest)
            print("[TX] Transmisión completada (%d datagramas de datos)." % (len(packets),))
            return True
        except OSError as e:
            print("[ERROR DE RED] %s" % (e,))
            return False
        finally:
            sock.close()


class BarnServer:
    """UDP receiver: handshake + receive_datagram loop."""

    def __init__(self, psk, bind_ip="0.0.0.0", port=UDP_PORT,
                 mode=MODE_RESILIENT, ssid=None, password=None):
        self.psk = psk
        self.bind_ip = bind_ip
        self.port = port
        self.mode = validate_mode(mode)
        self.ssid = ssid
        self.password = password

    def serve_once(self):
        local_ip = connect_wifi(self.ssid, self.password) if _HAS_NETWORK else None
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((self.bind_ip, self.port))

        session = BarnSession(self.psk, mode=self.mode)
        recovered = bytearray()
        healed_count = 0
        payload_len = None

        hint = local_ip if local_ip else self.bind_ip
        print("[RX] Esperando handshake BARN en %s:%d (mode=%s)..." % (
            hint, self.port, self.mode))

        try:
            while True:
                data, addr = sock.recvfrom(1024)
                t0 = _now_ms()
                result = session.receive_datagram(data)
                reply = result.get("reply")
                if reply is not None:
                    sock.sendto(reply, addr)

                ev = result["event"]
                if ev == "warn":
                    print("[RX] Handshake descartado: %s." % (result.get("details"),))
                elif ev == "ready":
                    recovered = bytearray()
                    healed_count = 0
                    payload_len = None
                    print("[RX] Handshake OK con %s; sesion lista." % (addr,))
                elif ev == "handshake_retry":
                    # UDP retransmit of the same HS — reply resent, seeds unchanged
                    pass
                elif ev == "data":
                    recovered.extend(result["payload"] or b"")
                elif ev == "healed":
                    recovered.extend(result["payload"] or b"")
                    healed_count += 1
                    dt = _elapsed_ms(t0)
                    print("[HEAL] seq=%s recuperado en %d ms" % (result.get("seq"), dt))
                elif ev == "eot":
                    payload_len = result.get("payload_len")
                    print("[RX] Fin de transmision (payload_len=%s)." % (payload_len,))
                    break
                elif ev in ("integrity_error", "packet_loss_unrecoverable", "error"):
                    print("[ERROR] %s: %s" % (ev, result.get("details", "")))
                    break
        finally:
            sock.close()

        if payload_len is not None:
            recovered = recovered[:payload_len]
        elif self.mode == MODE_THROUGHPUT and recovered:
            # Without EOT length, cannot safely strip padding
            pass

        if recovered:
            print("\n--- MENSAJE RECONSTRUIDO (heals=%d, mode=%s) ---" % (
                healed_count, self.mode))
            try:
                print(bytes(recovered).decode("utf-8"))
            except UnicodeError:
                print(bytes(recovered))
        return bytes(recovered)


def send_message(message, target_ip, port, psk, mode=MODE_RESILIENT,
                 drop_seqs=None, inter_packet_s=DEFAULT_INTER_PACKET_S):
    """Back-compat helper around BarnClient."""
    client = BarnClient(
        target_ip, psk, port=port, mode=mode, inter_packet_s=inter_packet_s,
    )
    # Default drop demo only in resilient (seq indices are byte-based there)
    if drop_seqs is None and mode == MODE_RESILIENT:
        drop_seqs = (15, 42)
    return client.send(message, drop_seqs=drop_seqs)


def run_receiver(psk, bind_ip="0.0.0.0", port=UDP_PORT, mode=MODE_RESILIENT,
                 ssid=None, password=None):
    """Back-compat helper around BarnServer."""
    return BarnServer(
        psk, bind_ip=bind_ip, port=port, mode=mode, ssid=ssid, password=password,
    ).serve_once()
