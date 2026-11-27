# audit_barn.py — BARN v1.1 offline cryptographic checks
import math
from collections import Counter

from barn_config import (
    MOD, A, B, project_sinton,
    x25519_generate_keypair, x25519_scalarmult,
    build_handshake_packet, verify_handshake_packet,
    derive_session_seeds, hmac_sha256, HANDSHAKE_SEQ,
)
import struct


def generar_traza_observada(mensaje: str, x0: int, y0: int):
    """Simula lo que ve un observador externo en el canal UDP."""
    x = x0 % MOD
    y = y0 % MOD
    traza_cruda = []
    traza_blindada = []

    for byte_val in mensaje.encode("utf-8"):
        x_next = (1 - A * (x * x) + y + byte_val) % MOD
        y_next = (B * x) % MOD
        x, y = x_next, y_next

        traza_cruda.append(x)
        traza_blindada.append(project_sinton(x, y))

    return traza_cruda, traza_blindada


def intentar_despeje_algebraico(sintones):
    """
    Intenta recuperar los bytes asumiendo que el sintón revela el estado x.
    Fórmula: byte_n = (x_{n+1} - 1 + A * x_n^2 - B * x_{n-1}) mod 2^64
    """
    recuperado = bytearray()
    for i in range(1, len(sintones) - 1):
        x_prev = sintones[i - 1]
        x_curr = sintones[i]
        x_next = sintones[i + 1]

        candidato = (x_next - 1 + A * (x_curr * x_curr) - B * x_prev) % MOD
        if 0 <= candidato <= 255:
            recuperado.append(candidato)
        else:
            recuperado.append(ord("?"))
    return recuperado


def medir_entropia_bytes(sintones) -> float:
    """Calcula la entropía de Shannon (0.0 a 8.0 bits/byte) de la carga útil."""
    raw_bytes = b"".join(s.to_bytes(8, "big") for s in sintones)
    total = len(raw_bytes)
    conteo = Counter(raw_bytes)
    entropia = -sum((c / total) * math.log2(c / total) for c in conteo.values())
    return entropia


def test_handshake_x25519_hmac():
    """Unit test: semillas coincidentes + rechazo ante bit-flip."""
    psk = b"CAMBIAR_ESTA_CLAVE_MAESTRA_32B!!"
    priv_a, pub_a = x25519_generate_keypair()
    priv_b, pub_b = x25519_generate_keypair()

    pkt_a = build_handshake_packet(pub_a, psk)
    pkt_b = build_handshake_packet(pub_b, psk)

    assert verify_handshake_packet(pkt_a, psk) == pub_a
    assert verify_handshake_packet(pkt_b, psk) == pub_b

    shared_a = x25519_scalarmult(priv_a, pub_b)
    shared_b = x25519_scalarmult(priv_b, pub_a)
    assert shared_a == shared_b

    seeds_a = derive_session_seeds(shared_a, pub_a, pub_b)
    seeds_b = derive_session_seeds(shared_b, pub_a, pub_b)
    assert seeds_a == seeds_b

    # Flip 1 bit in AUTH_TAG
    bad_tag = bytearray(pkt_a)
    bad_tag[-1] ^= 0x01
    assert verify_handshake_packet(bytes(bad_tag), psk) is None

    # Flip 1 bit in PUBLIC_KEY
    bad_pub = bytearray(pkt_a)
    bad_pub[4] ^= 0x01
    assert verify_handshake_packet(bytes(bad_pub), psk) is None

    # Wrong PSK
    assert verify_handshake_packet(pkt_a, b"CLAVE_INCORRECTA________________") is None

    # HMAC self-check vs truncated tag construction
    seq_bytes = struct.pack("!I", HANDSHAKE_SEQ)
    tag = hmac_sha256(psk, seq_bytes + pub_a)[:8]
    assert pkt_a[-8:] == tag

    return seeds_a


if __name__ == "__main__":
    print("=== 0. HANDSHAKE X25519 + HMAC-SHA256 ===")
    x0, y0 = test_handshake_x25519_hmac()
    print(f"OK — semillas de sesión coincidentes: x0={x0:016x} y0={y0:016x}")
    print("OK — rechazo ante AUTH_TAG / PUBLIC_KEY / PSK alterados")

    mensaje_prueba = "ATAQUE_DE_PRUEBA_" * 20
    cruda, blindada = generar_traza_observada(mensaje_prueba, x0, y0)

    print("\n=== 1. PRUEBA DE DESPEJE ALGEBRAICO (3 PAQUETES CONSECUTIVOS) ===")
    res_crudo = intentar_despeje_algebraico(cruda)
    res_blindado = intentar_despeje_algebraico(blindada)

    print(f"Sin blindaje (muestra): {res_crudo[:40].decode('ascii', errors='replace')}")
    print(f"Con blindaje (muestra): {res_blindado[:40].decode('ascii', errors='replace')}")

    print("\n=== 2. ANÁLISIS DE ENTROPÍA DE SHANNON (MÁXIMO TEÓRICO = 8.0) ===")
    entropia = medir_entropia_bytes(blindada)
    print(f"Entropía observada en sintones blindados: {entropia:.4f} bits/byte")
