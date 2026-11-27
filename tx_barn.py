# tx_barn.py — portable BARN transmitter (CPython + MicroPython)
import socket
import struct
import time

from barn_config import (
    MOD, A, B, SEED_X0, SEED_Y0, UDP_PORT,
    END_OF_TRANSMISSION, project_sinton
)

try:
    from secrets import TARGET_IP
except ImportError:
    TARGET_IP = "127.0.0.1"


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
        # Nunca exponemos self.x directamente en la red
        return project_sinton(self.x, self.y)


def send_message(message: str, target_ip: str, port: int):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tx = ChaosTransmitter(SEED_X0, SEED_Y0)
    payload_bytes = message.encode("utf-8")

    print(f"[TX] Iniciando transmisión blindada hacia {target_ip}:{port} ({len(payload_bytes)} bytes)...")

    try:
        # Preámbulo despertador (ARP / radio / listeners dormidos)
        warmup_packet = struct.pack("!IQ", 0xFFFFFFFF, 0)
        sock.sendto(warmup_packet, (target_ip, port))
        time.sleep(0.5)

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
