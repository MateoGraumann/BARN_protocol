# barn/transport.py — UDP / Wi-Fi adapters only (drives Sans-I/O sessions)
"""Thin I/O layer: sockets in, session machines for protocol logic."""

import socket
import time

from barn.core import UDP_PORT, HANDSHAKE_LEN
from barn.session import SenderSession, ReceiverSession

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
    """Join Wi-Fi on MicroPython when network is available."""
    if not _HAS_NETWORK:
        return None
    if not ssid:
        raise RuntimeError("Wi-Fi required: set SSID/PASSWORD in secrets.py")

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


def perform_sender_handshake(sock, session, target_ip, port,
                             retries=HANDSHAKE_RETRIES,
                             timeout_s=HANDSHAKE_TIMEOUT_S):
    """Drive SenderSession handshake over UDP. Returns True on success."""
    dest = (target_ip, port)
    packet = session.handshake_packet()
    sock.settimeout(timeout_s)
    try:
        for attempt in range(1, retries + 1):
            print("[TX] Handshake intento %d/%d..." % (attempt, retries))
            sock.sendto(packet, dest)
            try:
                data, _addr = sock.recvfrom(256)
            except OSError:
                continue
            if len(data) != HANDSHAKE_LEN:
                continue
            if session.handle_handshake_reply(data):
                print("[TX] Handshake autenticado OK; semillas de sesión derivadas.")
                return True
            print("[TX] AUTH_TAG del receptor inválido; reintentando...")
    finally:
        try:
            sock.settimeout(None)
        except OSError:
            pass
    return False


def send_message(message, target_ip, port, psk,
                 drop_seqs=None, inter_packet_s=DEFAULT_INTER_PACKET_S):
    """Full TX path: handshake + blinded UDP stream."""
    if drop_seqs is None:
        drop_seqs = (15, 42)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = message.encode("utf-8") if isinstance(message, str) else message
    session = SenderSession(psk)
    dest = (target_ip, port)

    print("[TX] Iniciando sesión BARN v1.1 hacia %s:%d (%d bytes)..." % (
        target_ip, port, len(payload)))

    try:
        if not perform_sender_handshake(sock, session, target_ip, port):
            print("[ERROR] Handshake fallido tras agotar reintentos.")
            return False

        for seq, byte_val in enumerate(payload):
            packet = session.data_packet(byte_val)
            if seq in drop_seqs:
                ch = chr(byte_val) if 32 <= byte_val < 127 else "?"
                print("[SIMULACIÓN] Descartando paquete seq=%d ('%s')" % (seq, ch))
                continue
            sock.sendto(packet, dest)
            time.sleep(inter_packet_s)

        sock.sendto(session.eot_packet(len(payload)), dest)
        print("[TX] Transmisión completada.")
        return True
    except OSError as e:
        print("[ERROR DE RED] %s" % (e,))
        return False
    finally:
        sock.close()


def run_receiver(psk, bind_ip="0.0.0.0", port=UDP_PORT,
                 ssid="", password=""):
    """Full RX path: optional Wi-Fi, handshake, heal, reconstruct message."""
    local_ip = connect_wifi(ssid, password) if _HAS_NETWORK else None

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((bind_ip, port))

    session = ReceiverSession(psk)
    recovered = bytearray()
    healed_count = 0

    hint = local_ip if local_ip else bind_ip
    print("[RX] Esperando handshake BARN v1.1 en %s:%d..." % (hint, port))

    try:
        while True:
            data, addr = sock.recvfrom(1024)
            t0 = _now_ms()
            events, reply = session.handle_datagram(data)
            if reply is not None:
                sock.sendto(reply, addr)

            stop = False
            for ev in events:
                kind = ev[0]
                if kind == "warn":
                    print("[RX] Handshake descartado: %s." % (ev[1],))
                elif kind == "ready":
                    recovered = bytearray()
                    healed_count = 0
                    print("[RX] Handshake autenticado con %s; sesión lista." % (addr,))
                    print("[RX] Esperando flujo de datos blindados...")
                elif kind == "byte":
                    recovered.append(ev[1])
                elif kind == "heal":
                    _lost_seq, lost_b, cur_b = ev[1], ev[2], ev[3]
                    recovered.append(lost_b)
                    recovered.append(cur_b)
                    healed_count += 1
                    dt = _elapsed_ms(t0)
                    ch = chr(lost_b) if 32 <= lost_b < 127 else "?"
                    print("[HEAL] Paquete seq=%d perdido -> deducido '%s' en %d ms" % (
                        _lost_seq, ch, dt))
                elif kind == "eot":
                    print("[RX] Fin de transmisión recibido.")
                    stop = True
                elif kind == "error":
                    print("[ERROR] %s" % (ev[1],))
                    stop = True
            if stop:
                break
    finally:
        sock.close()

    if recovered:
        print("\n--- MENSAJE RECONSTRUIDO (Paquetes autocurados: %d) ---" % (healed_count,))
        try:
            print(recovered.decode("utf-8"))
        except UnicodeError:
            print(recovered)
    return bytes(recovered)
