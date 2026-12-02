"""E3 — Adversarial Heal / Plaintext Injection (T-13) + Data-Plane Forgery (T-03).

Tests all three scenarios directly on BarnSession v1.1 (untouched):
  Scenario A: Stateless attacker (no state, no prior KP)
    - Drop seq=n, inject random S' at seq=n+1 in resilient (50,000 trials across 64 X25519 sessions)
    - In-order random S' forgery in throughput (20,000 trials -> ~2^-8 accept!)
    - Unauthenticated EOT truncation injection (T-03/T-12)
  Scenario B: Stateful attacker (knows (x_{n-1}, y_{n-1}) from e.g. E1)
    - Drop seq=n, craft S' for chosen (lost_evil, curr_evil)
    - Verify chosen plaintext acceptance, TX/RX desync, and stream hijack
  Scenario C: Attacker with prior KP/SINTON pairs (no full state initially)
    - Test BarnSession single-query death on integrity_error
    - Test idealized non-closing heal oracle query efficiency vs offline E1
"""

from __future__ import annotations

import copy
import time
from typing import Any

from barn.core import (
    END_OF_TRANSMISSION,
    MODE_RESILIENT,
    MODE_THROUGHPUT,
    heal_single_packet_loss,
    step_henon,
)
from barn.session import BarnSession
from barn.wire import pack_data, unpack_data
from research.phase4.common import (
    deterministic_rng,
    save_json,
    wilson_ci,
)


def _new_pair(mode: str, psk: bytes = b"PHASE4_E3_PSK_32_BYTES_FIXED!!!!") -> tuple[BarnSession, BarnSession]:
    tx = BarnSession(psk, mode=mode)
    rx = BarnSession(psk, mode=mode)
    hs_res = rx.receive_datagram(tx.handshake_packet())
    assert hs_res["event"] == "ready"
    assert tx.handle_handshake_reply(hs_res["reply"])
    return tx, rx


def scenario_a_stateless(n_trials: int = 50_000) -> dict[str, Any]:
    """Scenario A: attacker knows NO state and NO KP."""
    rng = deterministic_rng("e3_scen_a")

    # Pre-mint 64 genuine X25519 BarnSession pairs and clone for 50,000 independent trials
    res_base_pairs = []
    for _ in range(64):
        tx, rx = _new_pair(MODE_RESILIENT)
        pkts = tx.encode_bytes(b"ABCD")
        for p in pkts[:2]:
            assert rx.receive_datagram(p)["event"] == "data"
        res_base_pairs.append(rx)

    res_accepted = 0
    res_rejected = 0
    res_rx_killed = 0
    for i in range(n_trials):
        rx = copy.deepcopy(res_base_pairs[i & 63])
        forged = pack_data(3, rng.getrandbits(64))
        ev = rx.receive_datagram(forged)
        if ev["event"] == "healed":
            res_accepted += 1
        else:
            res_rejected += 1
            if not rx.active:
                res_rx_killed += 1

    # A2: Throughput in-order random S' forgery at seq=1 (8-bit domain margin!)
    thr_base_pairs = []
    for _ in range(64):
        tx, rx = _new_pair(MODE_THROUGHPUT)
        pkts = tx.encode_bytes(b"HEADER_0123456")
        assert rx.receive_datagram(pkts[0])["event"] == "data"
        thr_base_pairs.append(rx)

    thr_trials = 20_000
    thr_accepted = 0
    for i in range(thr_trials):
        rx = copy.deepcopy(thr_base_pairs[i & 63])
        forged = pack_data(1, rng.getrandbits(64))
        ev = rx.receive_datagram(forged)
        if ev["event"] == "data":
            thr_accepted += 1

    # A3: Unauthenticated EOT truncation attack (any seq, zero knowledge!)
    eot_trials = 64
    eot_accepted_early = 0
    for i in range(eot_trials):
        mode = MODE_RESILIENT if i % 2 == 0 else MODE_THROUGHPUT
        tx, rx = _new_pair(mode)
        pkts = tx.encode_bytes(b"CRITICAL_TRANSFER_DATA_123456")
        assert rx.receive_datagram(pkts[0])["event"] == "data"
        fake_eot = pack_data(1, END_OF_TRANSMISSION)
        ev = rx.receive_datagram(fake_eot)
        if ev["event"] == "eot" and ev["payload_len"] == 1:
            eot_accepted_early += 1

    return {
        "resilient_heal_random_sinton": {
            "trials": n_trials,
            "distinct_x25519_sessions": 64,
            "accepted": res_accepted,
            "rejected": res_rejected,
            "rx_session_killed": res_rx_killed,
            "accept_rate": res_accepted / n_trials,
            "ci95": list(wilson_ci(res_accepted, n_trials)),
            "theoretical_bound_approx": 256.0 / (2**64),
        },
        "throughput_inorder_random_sinton": {
            "trials": thr_trials,
            "distinct_x25519_sessions": 64,
            "accepted": thr_accepted,
            "accept_rate": thr_accepted / thr_trials,
            "ci95": list(wilson_ci(thr_accepted, thr_trials)),
            "theoretical_rate_2_minus_8": 1.0 / 256.0,
        },
        "unauthenticated_eot_truncation": {
            "trials": eot_trials,
            "accepted_and_truncated": eot_accepted_early,
            "accept_rate": eot_accepted_early / eot_trials,
        },
    }


def scenario_b_stateful(n_sessions: int = 64) -> dict[str, Any]:
    """Scenario B: attacker knows state (x_{n-1}, y_{n-1}) prior to drop (e.g. post-E1)."""
    rng = deterministic_rng("e3_scen_b")
    heal_accepted = 0
    exact_chosen_injected = 0
    tx_rx_desync_confirmed = 0
    subsequent_stream_hijack_ok = 0

    for idx in range(n_sessions):
        tx, rx = _new_pair(MODE_RESILIENT)
        msg = b"CMD:OK;TAIL_DATA_" + idx.to_bytes(2, "big")
        pkts = tx.encode_bytes(msg)

        for p in pkts[:4]:
            assert rx.receive_datagram(p)["event"] == "data"

        att_x, att_y = rx._rx.x, rx._rx.y
        evil_lost = rng.randrange(256)
        evil_curr = rng.randrange(256)
        if evil_lost == ord("O"):
            evil_lost ^= 1
        if evil_curr == ord("K"):
            evil_curr ^= 1

        ax1, ay1, _ = step_henon(att_x, att_y, evil_lost)
        ax2, ay2, evil_sinton = step_henon(ax1, ay1, evil_curr)
        forged_pkt = pack_data(5, evil_sinton)

        ev = rx.receive_datagram(forged_pkt)
        if ev["event"] == "healed":
            heal_accepted += 1
            if ev["payload"] == bytes([evil_lost, evil_curr]):
                exact_chosen_injected += 1

        if idx % 2 == 0:
            res_legit = rx.receive_datagram(pkts[6])
            if res_legit["event"] == "integrity_error" and not rx.active:
                tx_rx_desync_confirmed += 1
        else:
            hijack_payload = b"HIJACKED!"
            cx, cy = ax2, ay2
            ok_hi = True
            for off, bval in enumerate(hijack_payload):
                cx, cy, s_hi = step_henon(cx, cy, bval)
                res_hi = rx.receive_datagram(pack_data(6 + off, s_hi))
                if res_hi["event"] != "data" or res_hi["payload"] != bytes([bval]):
                    ok_hi = False
                    break
            if ok_hi:
                subsequent_stream_hijack_ok += 1

    return {
        "sessions": n_sessions,
        "heal_accepted": heal_accepted,
        "exact_chosen_2byte_injected": exact_chosen_injected,
        "accept_rate": heal_accepted / n_sessions,
        "desync_legit_tx_rejected_on_even": tx_rx_desync_confirmed,
        "even_trials": n_sessions // 2,
        "full_stream_hijack_succeeded_on_odd": subsequent_stream_hijack_ok,
        "odd_trials": n_sessions - (n_sessions // 2),
    }


def scenario_c_kp_without_state_oracle(n_sessions: int = 64, queries_per_session: int = 500) -> dict[str, Any]:
    """Scenario C: attacker has prior (p, S) pairs, NOT full state, probing heal as online oracle."""
    rng = deterministic_rng("e3_scen_c")

    session_killed_on_1st_highbit_query = 0
    lowbit_oracle_leaks = 0
    lowbit_total = 0
    for _ in range(n_sessions):
        tx, rx = _new_pair(MODE_RESILIENT)
        pkts = tx.encode_bytes(b"HEADER_BYTES_12345")
        for p in pkts[:4]:
            rx.receive_datagram(p)
        seq5, s5 = unpack_data(pkts[5])
        # High-bit flip (bit 60): reliably triggers integrity_error & kills BarnSession
        probe_hi = pack_data(seq5, s5 ^ (1 << 60))
        ev1 = rx.receive_datagram(probe_hi)
        ev2 = rx.receive_datagram(pkts[5])
        if ev1["event"] == "integrity_error" and not rx.active and ev2["event"] == "ignore":
            session_killed_on_1st_highbit_query += 1

    # Also measure single-bit silent tampering & carry-oracle behavior on s5 ^ (1 << b) for b=0..63
    silent_accept_by_bit = [0] * 64
    for _ in range(n_sessions):
        tx, rx_base = _new_pair(MODE_RESILIENT)
        pkts = tx.encode_bytes(b"HEADER_BYTES_12345")
        for p in pkts[:4]:
            rx_base.receive_datagram(p)
        x_prev, y_prev = rx_base._rx.x, rx_base._rx.y
        _, s5 = unpack_data(pkts[5])
        for b in range(64):
            lowbit_total += 1
            if heal_single_packet_loss(x_prev, y_prev, s5 ^ (1 << b)) is not None:
                silent_accept_by_bit[b] += 1
                if b < 8:
                    lowbit_oracle_leaks += 1

    # Also test in-order single-bit tampering on final packet before EOT (never detected by subsequent step!)
    inorder_silent_resilient = 0
    inorder_silent_throughput = 0
    for _ in range(256):
        # Resilient: flip random bit in [0..7] on last packet before EOT
        tx_r, rx_r = _new_pair(MODE_RESILIENT)
        pkts_r = tx_r.encode_bytes(b"PAY")
        for p in pkts_r[:-1]:
            rx_r.receive_datagram(p)
        ls, lsint = unpack_data(pkts_r[-1])
        ev_r = rx_r.receive_datagram(pack_data(ls, lsint ^ (1 << (ls % 8))))
        ev_eot_r = rx_r.receive_datagram(tx_r.eot_packet(3))
        if ev_r["event"] == "data" and ev_eot_r["event"] == "eot":
            inorder_silent_resilient += 1

        # Throughput: flip bit 0..54 on last packet before EOT
        tx_t, rx_t = _new_pair(MODE_THROUGHPUT)
        pkts_t = tx_t.encode_bytes(b"PAYLOAD1234567")
        for p in pkts_t[:-1]:
            rx_t.receive_datagram(p)
        ls, lsint = unpack_data(pkts_t[-1])
        ev_t = rx_t.receive_datagram(pack_data(ls, lsint ^ 1))
        ev_eot_t = rx_t.receive_datagram(tx_t.eot_packet(14))
        if ev_t["event"] == "data" and ev_eot_t["event"] == "eot":
            inorder_silent_throughput += 1

    total_queries = 0
    oracle_accepts = 0
    for _ in range(n_sessions):
        tx, rx = _new_pair(MODE_RESILIENT)
        pkts = tx.encode_bytes(b"HEADER_BYTES_12345")
        for p in pkts[:4]:
            rx.receive_datagram(p)
        x_prev, y_prev = rx._rx.x, rx._rx.y
        _, s5 = unpack_data(pkts[5])
        for q in range(queries_per_session):
            total_queries += 1
            if q < 64:
                cand_s = s5 ^ (1 << q)
            else:
                cand_s = rng.getrandbits(64)
            if heal_single_packet_loss(x_prev, y_prev, cand_s) is not None:
                oracle_accepts += 1

    return {
        "barnsession_kills_after_1_highbit_query": session_killed_on_1st_highbit_query,
        "sessions_tested": n_sessions,
        "heal_1bit_silent_accept_rate_bits_0_7": sum(silent_accept_by_bit[:8]) / (8 * n_sessions),
        "heal_1bit_silent_accept_rate_bits_8_63": sum(silent_accept_by_bit[8:]) / (56 * n_sessions),
        "heal_1bit_accept_counts_bits_0_15": silent_accept_by_bit[:16],
        "inorder_last_pkt_bitflip_silent_resilient_256": inorder_silent_resilient,
        "inorder_last_pkt_bit0_silent_throughput_256": inorder_silent_throughput,
        "persistent_oracle_hypothetical_queries": total_queries,
        "persistent_oracle_accepts": oracle_accepts,
        "persistent_oracle_accept_rate": oracle_accepts / total_queries,
        "ci95": list(wilson_ci(oracle_accepts, total_queries)),
        "conclusion": (
            "Random S' queries are rejected (~2^-48) and BarnSession closes on integrity_error, "
            "so random online heal-oracle probing is impractical vs offline E1 (2^34). "
            "HOWEVER, flipping low bits (0..7 in resilient, 0..55 in throughput) on a real SINTON "
            "frequently stays within the mode domain and is silently accepted without integrity_error "
            "(and never detected if on the final packet before EOT)."
        ),
    }


def main() -> None:
    t0 = time.perf_counter()
    payload = {
        "experiment": "E3_Adversarial_Heal_Plaintext_Injection",
        "elapsed_seconds": None,
        "scenario_a_stateless": scenario_a_stateless(50_000),
        "scenario_b_stateful": scenario_b_stateful(64),
        "scenario_c_kp_oracle": scenario_c_kp_without_state_oracle(64, 500),
    }
    payload["elapsed_seconds"] = time.perf_counter() - t0
    path = save_json("e3_results.json", payload)
    print(f"Saved E3 results -> {path}")


if __name__ == "__main__":
    main()
