# tx_barn.py — portable BARN v1.1 transmitter (CPython + MicroPython)
import socket
import struct
import time

from barn_config import (
    MOD, A, B, UDP_PORT, HANDSHAKE_LEN,
    END_OF_TRANSMISSION, project_sinton,
    x25519_generate_keypair, x25519_scalarmult,
    build_handshake_packet, verify_handshake_packet,
    derive_session_seeds,
)

try:
    from secrets import TARGET_IP, PSK
except ImportError:
    TARGET_IP = "127.0.0.1"
    PSK = b"CAMBIAR_ESTA_CLAVE_MAESTRA_32B!!"

HANDSHAKE_RETRIES = 5
HANDSHAKE_TIMEOUT_S = 1.0


class ChaosTransmitter:
    def __init__(self, x0: int, y0: int):
        self.x = x0 % MOD
        self.y = y0 % MOD

    def step(self, perturbation: int) -> int:
        """Evoluciona el estado interno privado y devuelve el sintón proyectado."""
        x_next = (1 - A * (self.x * self.x) + self.y + perturbation) % MOD
        y_next = (B * self.x) % MOD
        self.x = x_next
        self.y = y_next
        return project_sinton(self.x, self.y)


def perform_handshake(sock, target_ip: str, port: int, psk: bytes):
    """
    Negociación efímera X25519 + PSK/HMAC-SHA256.
    Devuelve (x0, y0) de sesión o None si falla.
    """
    priv_a, pub_a = x25519_generate_keypair()
    packet = build_handshake_packet(pub_a, psk)
    dest = (target_ip, port)

    sock.settimeout(HANDSHAKE_TIMEOUT_S)
    try:
        for attempt in range(1, HANDSHAKE_RETRIES + 1):
            print(f"[TX] Handshake intento {attempt}/{HANDSHAKE_RETRIES}...")
            sock.sendto(packet, dest)
            try:
                data, addr = sock.recvfrom(256)
            except OSError:
                continue

            if len(data) != HANDSHAKE_LEN:
                continue

            pub_b = verify_handshake_packet(data, psk)
            if pub_b is None:
                print("[TX] AUTH_TAG del receptor inválido; reintentando...")
                continue

            shared = x25519_scalarmult(priv_a, pub_b)
            x0, y0 = derive_session_seeds(shared, pub_a, pub_b)
            print("[TX] Handshake autenticado OK; semillas de sesión derivadas.")
            return x0, y0
    finally:
        try:
            sock.settimeout(None)
        except OSError:
            pass

    return None


def send_message(message: str, target_ip: str, port: int):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload_bytes = message.encode("utf-8")

    print(f"[TX] Iniciando sesión BARN v1.1 hacia {target_ip}:{port} ({len(payload_bytes)} bytes)...")

    try:
        seeds = perform_handshake(sock, target_ip, port, PSK)
        if seeds is None:
            print("[ERROR] Handshake fallido tras agotar reintentos.")
            return

        x0, y0 = seeds
        tx = ChaosTransmitter(x0, y0)

        for seq, byte_val in enumerate(payload_bytes):
            sinton_publico = tx.step(byte_val)

            # Simular pérdida aislada de paquetes (no consecutivos)
            if seq in (15, 42):
                print(f"[SIMULACIÓN] Descartando paquete seq={seq} ('{chr(byte_val)}')")
                continue

            packet = struct.pack("!IQ", seq, sinton_publico)
            sock.sendto(packet, (target_ip, port))
            time.sleep(0.025)

        end_packet = struct.pack("!IQ", len(payload_bytes), END_OF_TRANSMISSION)
        sock.sendto(end_packet, (target_ip, port))
        print("[TX] Transmisión completada.")

    except OSError as e:
        print(f"[ERROR DE RED] {e}")
    finally:
        sock.close()


if __name__ == "__main__":
    texto_prueba = (
        "Canal BARN blindado contra despeje algebraico. "
        "Incluso capturando paquetes consecutivos, el estado interno permanece oculto."
    )
    send_message(texto_prueba, TARGET_IP, UDP_PORT)
