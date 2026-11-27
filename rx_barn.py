# rx_barn.py — portable BARN v1.1 receiver (CPython + MicroPython)
import socket
import struct
import time

from barn_config import (
    MOD, A, B, UDP_PORT, HANDSHAKE_LEN, DATA_PACKET_LEN,
    END_OF_TRANSMISSION, recover_state_x,
    x25519_generate_keypair, x25519_scalarmult,
    build_handshake_packet, verify_handshake_packet,
    derive_session_seeds,
)

try:
    import network
    _HAS_NETWORK = True
except ImportError:
    network = None
    _HAS_NETWORK = False

try:
    from secrets import SSID, PASSWORD, PSK
except ImportError:
    SSID = ""
    PASSWORD = ""
    PSK = b"CAMBIAR_ESTA_CLAVE_MAESTRA_32B!!"


def _now_ms():
    """Monotonic milliseconds (MicroPython ticks_ms or CPython perf_counter)."""
    ticks_ms = getattr(time, "ticks_ms", None)
    if ticks_ms is not None:
        return ticks_ms()
    return time.perf_counter() * 1000.0


def _elapsed_ms(t0):
    """Elapsed milliseconds since t0, portable across runtimes."""
    ticks_diff = getattr(time, "ticks_diff", None)
    if ticks_diff is not None:
        return ticks_diff(_now_ms(), t0)
    return int(_now_ms() - t0)


def conectar_wifi():
    """Join Wi-Fi when running on MicroPython with network support."""
    if not _HAS_NETWORK:
        return None
    if not SSID:
        raise RuntimeError(
            "Wi-Fi required on this platform: set SSID/PASSWORD in secrets.py"
        )

    wlan = network.WLAN(network.STA_IF)
    wlan.active(False)
    time.sleep(0.5)
    wlan.active(True)
    try:
        wlan.config(pm=0xa11140)
    except (ValueError, OSError, TypeError):
        pass
    wlan.connect(SSID, PASSWORD)

    print("Conectando a Wi-Fi...", end="")
    max_wait = 15
    while max_wait > 0 and wlan.status() not in (3, -1, -2, -3):
        print(".", end="")
        max_wait -= 1
        time.sleep(1)

    if wlan.status() != 3:
        raise RuntimeError(f"Error Wi-Fi (código {wlan.status()})")

    ip = wlan.ifconfig()[0]
    print(f"\n[WIFI] Conectado. IP local: {ip}")
    return ip


class ChaosReceiver:
    def __init__(self, x0: int, y0: int):
        self.x = x0 % MOD
        self.y = y0 % MOD

    def predict_next_state(self):
        """Predice (x_libre, next_y) del sistema sin perturbación."""
        expected_x = (1 - A * (self.x * self.x) + self.y) % MOD
        next_y = (B * self.x) % MOD
        return expected_x, next_y

    def synchronize(self, real_x: int, next_y: int):
        """Acopla el estado interno con el x real desenmascarado."""
        self.x = real_x
        self.y = next_y

    def heal_single_packet_loss(self, sinton_next: int):
        """
        Deduce un paquete perdido (n) usando el paquete siguiente (n+1)
        probando los 256 valores posibles del byte perdido.
        """
        x_n_libre, y_n = self.predict_next_state()

        for cand_lost in range(256):
            x_n_cand = (x_n_libre + cand_lost) % MOD
            y_next_cand = (B * x_n_cand) % MOD

            x_next_libre = (1 - A * (x_n_cand * x_n_cand) + y_n) % MOD

            real_x_next = recover_state_x(sinton_next, y_next_cand)
            delta_next = (real_x_next - x_next_libre) % MOD

            if delta_next <= 255:
                return cand_lost, delta_next, real_x_next, y_next_cand

        return None


def handle_handshake(sock, data: bytes, addr, psk: bytes):
    """
    Valida HMAC en O(1) antes de X25519 (mitigación DoS).
    Devuelve ChaosReceiver inicializado o None.
    """
    pub_a = verify_handshake_packet(data, psk)
    if pub_a is None:
        print("[RX] Handshake descartado: AUTH_TAG inválido.")
        return None

    priv_b, pub_b = x25519_generate_keypair()
    reply = build_handshake_packet(pub_b, psk)
    sock.sendto(reply, addr)

    shared = x25519_scalarmult(priv_b, pub_a)
    x0, y0 = derive_session_seeds(shared, pub_a, pub_b)
    print(f"[RX] Handshake autenticado con {addr}; sesión lista.")
    return ChaosReceiver(x0, y0)


def main():
    bind_ip = "0.0.0.0"
    local_ip = conectar_wifi() if _HAS_NETWORK else None

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((bind_ip, UDP_PORT))

    rx = None
    expected_seq = 0
    recovered_bytes = bytearray()
    healed_count = 0
    session_active = False

    listen_hint = local_ip if local_ip else bind_ip
    print(f"[RX] Esperando handshake BARN v1.1 en {listen_hint}:{UDP_PORT}...")

    while True:
        data, addr = sock.recvfrom(1024)

        # --- Handshake autenticado (44 bytes) ---
        if len(data) == HANDSHAKE_LEN:
            new_rx = handle_handshake(sock, data, addr, PSK)
            if new_rx is not None:
                rx = new_rx
                expected_seq = 0
                recovered_bytes = bytearray()
                healed_count = 0
                session_active = True
                print("[RX] Esperando flujo de datos blindados...")
            continue

        if len(data) != DATA_PACKET_LEN:
            continue

        if not session_active or rx is None:
            continue

        seq, sinton_publico = struct.unpack("!IQ", data)

        if sinton_publico == END_OF_TRANSMISSION:
            print("[RX] Fin de transmisión recibido.")
            break

        # Caso 1: Llegada normal en orden
        if seq == expected_seq:
            expected_x, next_y = rx.predict_next_state()
            real_x = recover_state_x(sinton_publico, next_y)
            delta_byte = (real_x - expected_x) % MOD

            if delta_byte > 255:
                print("[ERROR] Desincronización de semilla o paquete manipulado.")
                break

            recovered_bytes.append(delta_byte)
            rx.synchronize(real_x, next_y)
            expected_seq += 1

        # Caso 2: Se perdió exactamente 1 paquete en el aire
        elif seq == expected_seq + 1:
            t0 = _now_ms()
            resultado = rx.heal_single_packet_loss(sinton_publico)
            dt = _elapsed_ms(t0)

            if resultado is None:
                print(f"[ERROR] Autocuración fallida en seq {expected_seq}: paquete manipulado.")
                break

            byte_perdido, byte_actual, real_x_next, y_next_next = resultado
            recovered_bytes.append(byte_perdido)
            recovered_bytes.append(byte_actual)
            rx.synchronize(real_x_next, y_next_next)

            healed_count += 1
            print(f"[HEAL] Paquete seq={expected_seq} perdido -> deducido '{chr(byte_perdido)}' en {dt} ms")
            expected_seq += 2

        # Caso 3: Pérdida de 2 o más paquetes consecutivos o paquete duplicado
        else:
            print(f"[ERROR] Salto irrecuperable: esperado {expected_seq}, recibido {seq}")
            break

    sock.close()
    if recovered_bytes:
        print(f"\n--- MENSAJE RECONSTRUIDO (Paquetes autocurados: {healed_count}) ---")
        print(recovered_bytes.decode("utf-8"))


if __name__ == "__main__":
    main()
