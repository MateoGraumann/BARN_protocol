# rx_pico.py
import network
import socket
import struct
import time
from barn_config import (
    MOD, A, B, SEED_X0, SEED_Y0, UDP_PORT,
    END_OF_TRANSMISSION, recover_state_x
)
from secrets import SSID, PASSWORD

def conectar_wifi():
    wlan = network.WLAN(network.STA_IF)
    wlan.active(False)
    time.sleep(0.5)
    wlan.active(True)
    wlan.config(pm=0xa11140)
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
    print(f"\n[WIFI] Conectado. IP de la Pico W: {ip}")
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
        # x_n_libre es x_15 sin byte; y_n es y_15 = (B * x_14) % MOD
        x_n_libre, y_n = self.predict_next_state()

        for cand_lost in range(256):
            # Hipótesis para x_15 y y_16
            x_n_cand = (x_n_libre + cand_lost) % MOD
            y_next_cand = (B * x_n_cand) % MOD  # Este es y_16

            # x_16 libre usa x_15 y y_15 (y_n)
            x_next_libre = (1 - A * (x_n_cand * x_n_cand) + y_n) % MOD

            # Desenmascarar x_16 real usando y_16 (y_next_cand)
            real_x_next = recover_state_x(sinton_next, y_next_cand)
            delta_next = (real_x_next - x_next_libre) % MOD

            if delta_next <= 255:
                return cand_lost, delta_next, real_x_next, y_next_cand

        return None

def main():
    ip_pico = conectar_wifi()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", UDP_PORT))

    rx = ChaosReceiver(SEED_X0, SEED_Y0)
    expected_seq = 0
    recovered_bytes = bytearray()
    healed_count = 0

    print(f"[RX] Esperando flujo blindado con autocuración en {ip_pico}:{UDP_PORT}...")

    while True:
        data, addr = sock.recvfrom(1024)
        if len(data) != 12:
            continue

        seq, sinton_publico = struct.unpack("!IQ", data)

        # Descartar preámbulo despertador hasta ver el inicio (seq 0)
        if expected_seq == 0 and seq != 0:
            continue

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
            t0 = time.ticks_ms()
            resultado = rx.heal_single_packet_loss(sinton_publico)
            dt = time.ticks_diff(time.ticks_ms(), t0)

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

main()