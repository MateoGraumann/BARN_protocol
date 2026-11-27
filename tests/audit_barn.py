#!/usr/bin/env python3
"""Offline cryptographic audit for BARN v1.1 (handshake, algebra, entropy)."""

import math
import struct
import sys
from collections import Counter
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from barn.core import (
    MOD,
    A,
    B,
    HANDSHAKE_SEQ,
    project_sinton,
    hmac_sha256,
    x25519_generate_keypair,
    x25519_scalarmult,
    derive_session_seeds,
)
from barn.wire import build_handshake_packet, verify_handshake_packet


def generar_traza_observada(mensaje, x0, y0):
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


def medir_entropia_bytes(sintones):
    raw_bytes = b"".join(s.to_bytes(8, "big") for s in sintones)
    total = len(raw_bytes)
    conteo = Counter(raw_bytes)
    return -sum((c / total) * math.log2(c / total) for c in conteo.values())


def test_handshake_x25519_hmac():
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

    bad_tag = bytearray(pkt_a)
    bad_tag[-1] ^= 0x01
    assert verify_handshake_packet(bytes(bad_tag), psk) is None

    bad_pub = bytearray(pkt_a)
    bad_pub[4] ^= 0x01
    assert verify_handshake_packet(bytes(bad_pub), psk) is None

    assert verify_handshake_packet(pkt_a, b"CLAVE_INCORRECTA________________") is None

    seq_bytes = struct.pack("!I", HANDSHAKE_SEQ)
    tag = hmac_sha256(psk, seq_bytes + pub_a)[:8]
    assert pkt_a[-8:] == tag

    return seeds_a


def test_sans_io_roundtrip_heal():
    """Session machines exchange handshake + data with one gap, no sockets."""
    from barn.session import SenderSession, ReceiverSession

    psk = b"CAMBIAR_ESTA_CLAVE_MAESTRA_32B!!"
    tx = SenderSession(psk)
    rx = ReceiverSession(psk)

    events, reply = rx.handle_datagram(tx.handshake_packet())
    assert ("ready",) in events and reply is not None
    assert tx.handle_handshake_reply(reply)

    payload = b"HELLO_BARN_HEAL_TEST_!!"
    drop_seq = 5
    recovered = bytearray()

    for seq, b in enumerate(payload):
        pkt = tx.data_packet(b)
        if seq == drop_seq:
            continue
        events, _ = rx.handle_datagram(pkt)
        for ev in events:
            if ev[0] == "byte":
                recovered.append(ev[1])
            elif ev[0] == "heal":
                recovered.append(ev[2])
                recovered.append(ev[3])
            elif ev[0] == "error":
                raise AssertionError(ev[1])

    events, _ = rx.handle_datagram(tx.eot_packet(len(payload)))
    assert ("eot",) in events
    assert bytes(recovered) == payload


if __name__ == "__main__":
    print("=== 0. HANDSHAKE X25519 + HMAC-SHA256 ===")
    x0, y0 = test_handshake_x25519_hmac()
    print("OK — semillas de sesión coincidentes: x0=%016x y0=%016x" % (x0, y0))
    print("OK — rechazo ante AUTH_TAG / PUBLIC_KEY / PSK alterados")

    print("\n=== 0b. SANS-I/O SESSION ROUNDTRIP + HEAL ===")
    test_sans_io_roundtrip_heal()
    print("OK — SenderSession/ReceiverSession reconstruyen payload con 1 pérdida")

    mensaje_prueba = "ATAQUE_DE_PRUEBA_" * 20
    cruda, blindada = generar_traza_observada(mensaje_prueba, x0, y0)

    print("\n=== 1. PRUEBA DE DESPEJE ALGEBRAICO (3 PAQUETES CONSECUTIVOS) ===")
    res_crudo = intentar_despeje_algebraico(cruda)
    res_blindado = intentar_despeje_algebraico(blindada)
    print("Sin blindaje (muestra): %s" % (res_crudo[:40].decode("ascii", errors="replace"),))
    print("Con blindaje (muestra): %s" % (res_blindado[:40].decode("ascii", errors="replace"),))

    print("\n=== 2. ANÁLISIS DE ENTROPÍA DE SHANNON (MÁXIMO TEÓRICO = 8.0) ===")
    entropia = medir_entropia_bytes(blindada)
    print("Entropía observada en sintones blindados: %.4f bits/byte" % (entropia,))
