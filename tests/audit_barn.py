#!/usr/bin/env python3
"""Offline functional checks for BARN v1.1 (handshake, heal, throughput).

These are regression checks, NOT a security audit. The cryptanalysis lives in research/phase4/."""

from __future__ import annotations

import math
import struct
import sys
from collections import Counter
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

# Public throwaway PSK used only by these checks; it protects nothing.
TEST_PSK = b"barn-audit-test-psk-not-secret-00"

import time

from barn.core import (
    MOD,
    A,
    B,
    MASK56,
    MODE_RESILIENT,
    MODE_THROUGHPUT,
    CHUNK56_LEN,
    HANDSHAKE_SEQ,
    NATIVE_ACCEL_ENABLED,
    project_sinton,
    recover_state_x,
    step_henon,
    heal_single_packet_loss,
    get_backend_info,
    hmac_sha256,
    x25519_generate_keypair,
    x25519_scalarmult,
    derive_session_seeds,
    _py_project_sinton,
    _py_recover_state_x,
    _py_step_henon,
    _py_heal_single_packet_loss,
    _py_rotl64,
    rotl64,
)
from barn.wire import (
    build_handshake_packet,
    verify_handshake_packet,
    unpack_handshake,
    pack_chunk_56,
    unpack_chunk_56,
    pack_data,
)
from barn.session import BarnSession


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


def generar_traza_throughput(mensaje_bytes, x0, y0):
    x = x0 % MOD
    y = y0 % MOD
    blindada = []
    for i in range(0, len(mensaje_bytes), CHUNK56_LEN):
        chunk = mensaje_bytes[i:i + CHUNK56_LEN]
        payload_int = pack_chunk_56(chunk)
        x_next = (1 - A * (x * x) + y + payload_int) % MOD
        y_next = (B * x) % MOD
        x, y = x_next, y_next
        blindada.append(project_sinton(x, y))
    return blindada


def intentar_despeje_algebraico(sintones):
    recuperado = bytearray()
    for i in range(1, len(sintones) - 1):
        x_prev, x_curr, x_next = sintones[i - 1], sintones[i], sintones[i + 1]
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


def _handshake_pair(mode):
    psk = TEST_PSK
    tx = BarnSession(psk, mode=mode)
    rx = BarnSession(psk, mode=mode)
    hs = tx.handshake_packet()
    result = rx.receive_datagram(hs)
    assert result["event"] == "ready" and result["reply"]
    assert tx.handle_handshake_reply(result["reply"])
    return tx, rx


def test_handshake_x25519_hmac():
    psk = TEST_PSK
    priv_a, pub_a = x25519_generate_keypair()
    priv_b, pub_b = x25519_generate_keypair()
    pkt_a = build_handshake_packet(pub_a, psk)
    assert verify_handshake_packet(pkt_a, psk) == pub_a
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

    seq_bytes = struct.pack("!I", HANDSHAKE_SEQ)
    assert pkt_a[-8:] == hmac_sha256(psk, seq_bytes + pub_a)[:8]
    return seeds_a


def test_handshake_retransmit_keeps_seeds():
    """UDP HS retry must not mint a new RX ephemeral key (seed desync)."""
    psk = TEST_PSK
    tx = BarnSession(psk, mode=MODE_RESILIENT)
    rx = BarnSession(psk, mode=MODE_RESILIENT)
    hs = tx.handshake_packet()
    r1 = rx.receive_datagram(hs)
    assert r1["event"] == "ready"
    assert tx.handle_handshake_reply(r1["reply"])
    x_before = rx._rx.x
    y_before = rx._rx.y
    r2 = rx.receive_datagram(hs)  # same pub_a retransmit
    assert r2["event"] == "handshake_retry"
    assert r2["reply"] == r1["reply"]
    assert rx._rx.x == x_before and rx._rx.y == y_before
    # TX can still decode the cached reply
    assert unpack_handshake(r2["reply"], psk) is not None


def test_resilient_heal():
    tx, rx = _handshake_pair(MODE_RESILIENT)
    payload = b"HELLO_BARN_HEAL_TEST_!!"
    packets = tx.encode_bytes(payload)
    assert len(packets) == len(payload)

    drop_seq = 5
    recovered = bytearray()
    for seq, pkt in enumerate(packets):
        if seq == drop_seq:
            continue
        result = rx.receive_datagram(pkt)
        if result["event"] == "data":
            recovered.extend(result["payload"])
        elif result["event"] == "healed":
            recovered.extend(result["payload"])
        elif result["event"] in ("integrity_error", "error", "packet_loss_unrecoverable"):
            raise AssertionError(result)

    result = rx.receive_datagram(tx.eot_packet(len(payload)))
    assert result["event"] == "eot"
    assert result["payload_len"] == len(payload)
    recovered = recovered[: result["payload_len"]]
    assert bytes(recovered) == payload


def test_throughput_packet_reduction_and_roundtrip():
    samples = [
        b"ABC",  # 3 bytes → 1 chunk
        b"1234567",  # exact 7
        b"12345678",  # 8 → 2 chunks
        b"ends_with_nul\x00",  # trailing NUL must survive
        b"\x00\x00leading",
        b"ATAQUE_DE_PRUEBA_" * 3,
    ]
    for payload in samples:
        tx, rx = _handshake_pair(MODE_THROUGHPUT)
        packets = tx.encode_bytes(payload)
        expected_pkts = math.ceil(len(payload) / CHUNK56_LEN) if payload else 0
        assert len(packets) == expected_pkts, (len(payload), len(packets), expected_pkts)
        # vs resilient
        assert expected_pkts == math.ceil(len(payload) / 7) if payload else True
        if payload:
            assert len(packets) < len(payload) or len(payload) <= 7

        recovered = bytearray()
        for pkt in packets:
            result = rx.receive_datagram(pkt)
            assert result["event"] == "data", result
            recovered.extend(result["payload"])

        result = rx.receive_datagram(tx.eot_packet(len(payload)))
        assert result["event"] == "eot"
        assert result["payload_len"] == len(payload)
        recovered = recovered[: result["payload_len"]]
        assert bytes(recovered) == payload, (payload, bytes(recovered))


def test_throughput_loss_unrecoverable():
    tx, rx = _handshake_pair(MODE_THROUGHPUT)
    payload = b"ABCDEFGHIJKLMNO"  # > 7 bytes → multiple packets
    packets = tx.encode_bytes(payload)
    assert len(packets) >= 2
    # deliver first, skip second, deliver third if any
    result = rx.receive_datagram(packets[0])
    assert result["event"] == "data"
    result = rx.receive_datagram(packets[2] if len(packets) > 2 else packets[1])
    # gap of 1 → unrecoverable in throughput
    assert result["event"] == "packet_loss_unrecoverable"


def test_throughput_integrity_bitflip():
    tx, rx = _handshake_pair(MODE_THROUGHPUT)
    payload = b"INTEGRITY"
    packets = tx.encode_bytes(payload)
    # Flip high bit in sinton (avalanche / domain escape)
    seq, sinton = struct.unpack("!IQ", packets[0])
    tampered = pack_data(seq, sinton ^ (1 << 60))
    result = rx.receive_datagram(tampered)
    assert result["event"] == "integrity_error", result


def test_chunk56_helpers():
    assert pack_chunk_56(b"A") == int.from_bytes(b"A" + b"\x00" * 6, "big")
    assert unpack_chunk_56(pack_chunk_56(b"ABCDEFG")) == b"ABCDEFG"
    try:
        unpack_chunk_56(MASK56 + 1)
        raise AssertionError("expected ValueError")
    except ValueError:
        pass


def test_throughput_entropy():
    seeds = test_handshake_x25519_hmac()
    x0, y0 = seeds
    msg = (b"ATAQUE_DE_PRUEBA_" * 200)
    blindada = generar_traza_throughput(msg, x0, y0)
    ent = medir_entropia_bytes(blindada)
    assert ent > 7.7, ent
    return ent


def test_native_bit_exact_and_heal_benchmark():
    """
    Compare pure-Python vs active backend over 10k steps.
    If native is loaded, also benchmark heal O(256) in µs.
    """
    print("Backend activo: %s (NATIVE_ACCEL_ENABLED=%s)" % (
        get_backend_info(), NATIVE_ACCEL_ENABLED))

    x0 = 0x5A8279996ED9EBA1
    y0 = 0x8F1BBCDCCA62C1D6
    x_py, y_py = x0, y0
    x_ac, y_ac = x0, y0
    for i in range(10000):
        payload = (i * 131) & 0xFF
        x_py, y_py, s_py = _py_step_henon(x_py, y_py, payload)
        x_ac, y_ac, s_ac = step_henon(x_ac, y_ac, payload)
        assert x_py == x_ac and y_py == y_ac and s_py == s_ac, i
        assert _py_project_sinton(x_py, y_py) == project_sinton(x_ac, y_ac)
        assert _py_recover_state_x(s_py, y_py) == recover_state_x(s_ac, y_ac)
        mixed = (y_py * 0x9E3779B97F4A7C15) & ((1 << 64) - 1)
        assert _py_rotl64(mixed, 17) == rotl64(mixed, 17)

    # Craft a one-byte gap heal scenario with known lost byte
    x, y = x0, y0
    lost_byte = 0x41
    x1, y1, _s1 = _py_step_henon(x, y, lost_byte)
    curr_byte = 0x42
    x2, y2, s2 = _py_step_henon(x1, y1, curr_byte)

    py_heal = _py_heal_single_packet_loss(x, y, s2)
    ac_heal = heal_single_packet_loss(x, y, s2)
    assert py_heal is not None and ac_heal is not None
    assert py_heal[0] == lost_byte and ac_heal[0] == lost_byte
    assert py_heal[1] == curr_byte and ac_heal[1] == curr_byte
    assert py_heal[4] == x2 and py_heal[5] == y2
    assert ac_heal[4] == x2 and ac_heal[5] == y2
    assert py_heal == ac_heal

    # Benchmark heal (µs): pure Python vs dispatched backend
    rounds = 500
    t0 = time.perf_counter()
    for _ in range(rounds):
        _py_heal_single_packet_loss(x, y, s2)
    py_us = (time.perf_counter() - t0) * 1e6 / rounds

    t0 = time.perf_counter()
    for _ in range(rounds):
        heal_single_packet_loss(x, y, s2)
    ac_us = (time.perf_counter() - t0) * 1e6 / rounds

    print("Heal O(256): pure-Python %.2f µs/call | active backend %.2f µs/call" % (
        py_us, ac_us))
    if NATIVE_ACCEL_ENABLED and ac_us > 0:
        print("Speedup vs Python: %.2fx" % (py_us / ac_us))
    elif not NATIVE_ACCEL_ENABLED:
        print("(Native library not loaded — build with: python -m barn._native.build)")


if __name__ == "__main__":
    print("=== 0. HANDSHAKE X25519 + HMAC-SHA256 ===")
    x0, y0 = test_handshake_x25519_hmac()
    print("OK — semillas coincidentes: x0=%016x y0=%016x" % (x0, y0))

    print("\n=== 0b. CHUNK56 HELPERS ===")
    test_chunk56_helpers()
    print("OK — pack/unpack_chunk_56")

    print("\n=== 0b2. HANDSHAKE RETRANSMIT STABILITY ===")
    test_handshake_retransmit_keeps_seeds()
    print("OK — retry no cambia semillas RX")

    print("\n=== 0c. NATIVE ↔ PYTHON BIT-EXACT + HEAL BENCH ===")
    test_native_bit_exact_and_heal_benchmark()
    print("OK — 10k steps + heal bit-exact")

    print("\n=== 1. RESILIENT ROUNDTRIP + O(256) HEAL ===")
    test_resilient_heal()
    print("OK — resilient heal reconstruye payload")

    print("\n=== 2. THROUGHPUT 56-BIT (7x) ===")
    test_throughput_packet_reduction_and_roundtrip()
    print("OK — ceil(len/7) datagramas + trim exacto (incl. \\x00 final)")
    test_throughput_loss_unrecoverable()
    print("OK — packet_loss_unrecoverable en modo throughput")
    test_throughput_integrity_bitflip()
    print("OK — integrity_error ante bit-flip (margen 8 bits superiores)")

    print("\n=== 3. DESPEJE ALGEBRAICO (resilient stream) ===")
    mensaje_prueba = "ATAQUE_DE_PRUEBA_" * 20
    cruda, blindada = generar_traza_observada(mensaje_prueba, x0, y0)
    res_crudo = intentar_despeje_algebraico(cruda)
    res_blindado = intentar_despeje_algebraico(blindada)
    print("Sin blindaje (muestra): %s" % (res_crudo[:40].decode("ascii", errors="replace"),))
    print("Con blindaje (muestra): %s" % (res_blindado[:40].decode("ascii", errors="replace"),))

    print("\n=== 4. ENTROPÍA SHANNON ===")
    ent_r = medir_entropia_bytes(blindada)
    print("Resilient blinded: %.4f bits/byte" % (ent_r,))
    ent_t = test_throughput_entropy()
    print("Throughput blinded: %.4f bits/byte" % (ent_t,))
    print("\nALL TESTS PASSED")
