"""E2 — Chosen-Plaintext Distinguishers & Statistical Tests.

Investigates 7 sub-experiments against uniform random 64-bit controls:
  1. Constant plaintext (0x00, 0xFF, 0xAA in resilient; constant 7B in throughput)
  2. Sequential consecutive plaintexts (0, 1, 2, ... mod 256 / sequential 56-bit)
  3. Single-bit flip differential:
     (a) Same-seed primitive CPA test (Barn core step_henon without fresh HS)
     (b) Fresh X25519 session CPA test (BarnSession protocol level)
  4. Special inputs (0, 1, powers of 2, repeating patterns)
  5. Consecutive SINTON correlations within a session
  6. Cross-session correlations across independent handshakes
  7. Resilient vs Throughput structural comparison

Applies Holm-Bonferroni correction, 95% Wilson CIs, and effect sizes
(empirical distinguishing advantage).
"""

from __future__ import annotations

import math
import os
import time
from collections import Counter
from typing import Any

import numpy as np
from scipy import stats

from barn.core import (
    CHUNK56_LEN,
    MASK64,
    MODE_RESILIENT,
    MODE_THROUGHPUT,
    step_henon,
)
from barn.session import BarnSession
from barn.wire import pack_chunk_56, unpack_data
from research.phase4.common import (
    deterministic_rng,
    deterministic_seeds,
    holm_bonferroni,
    save_json,
    wilson_ci,
)


def _sintones_to_array(sintones: list[int]) -> np.ndarray:
    return np.array(sintones, dtype=np.uint64)


def _byte_stats(sintones: list[int]) -> dict[str, Any]:
    raw = b"".join(s.to_bytes(8, "big") for s in sintones)
    arr = np.frombuffer(raw, dtype=np.uint8)
    counts = np.bincount(arr, minlength=256)
    expected = len(arr) / 256.0
    chi2, p_chi = stats.chisquare(counts, f_exp=np.full(256, expected))
    # Shannon entropy
    probs = counts[counts > 0] / len(arr)
    ent = float(-np.sum(probs * np.log2(probs)))
    # Monobit bit proportion
    bits = np.unpackbits(arr)
    ones = int(np.sum(bits))
    n_bits = int(len(bits))
    z_mono = (ones - 0.5 * n_bits) / math.sqrt(0.25 * n_bits)
    p_mono = float(2.0 * (1.0 - stats.norm.cdf(abs(z_mono))))
    # Lag-1 byte correlation
    x = arr[:-1].astype(np.float64)
    y = arr[1:].astype(np.float64)
    r_byte, p_byte_corr = stats.pearsonr(x, y)
    return {
        "n_bytes": int(len(arr)),
        "shannon_entropy_bits_per_byte": ent,
        "byte_chi2": float(chi2),
        "byte_chi2_p": float(p_chi),
        "monobit_ones_frac": ones / n_bits,
        "monobit_p": p_mono,
        "lag1_byte_pearson_r": float(r_byte),
        "lag1_byte_p": float(p_byte_corr),
    }


def _sinton_transition_stats(sintones: list[int]) -> dict[str, Any]:
    arr = _sintones_to_array(sintones)
    xors = arr[:-1] ^ arr[1:]
    # Hamming weight of S_n ^ S_{n+1} (expected mean = 32.0, var = 16.0)
    raw_xor = xors.view(np.uint8)
    hw = np.unpackbits(raw_xor).reshape(-1, 64).sum(axis=1).astype(np.float64)
    t_hw, p_hw = stats.ttest_1samp(hw, 32.0)
    # LSB transition parity: S_{n+1}[0] ^ S_n[0]
    lsb_diff = ((arr[1:] ^ arr[:-1]) & np.uint64(1))
    ones_lsb = int(np.sum(lsb_diff))
    n_tr = int(len(lsb_diff))
    p_lsb = float(stats.binomtest(ones_lsb, n_tr, 0.5).pvalue)
    # High-64 float normalized lag-1 correlation
    f = arr.astype(np.float64) / float(1 << 64)
    r_s, p_s = stats.pearsonr(f[:-1], f[1:])
    return {
        "n_transitions": n_tr,
        "xor_hamming_mean": float(np.mean(hw)),
        "xor_hamming_std": float(np.std(hw)),
        "xor_hamming_p": float(p_hw),
        "lsb_flip_rate": ones_lsb / n_tr,
        "lsb_flip_p": p_lsb,
        "sinton_lag1_pearson_r": float(r_s),
        "sinton_lag1_p": float(p_s),
    }


def _gen_trace(x0: int, y0: int, payloads: list[int]) -> list[int]:
    x, y = x0, y0
    out = []
    for p in payloads:
        x, y, s = step_henon(x, y, p)
        out.append(s)
    return out


def subexp_single_trace_patterns(n_steps: int = 16384) -> tuple[dict[str, Any], list[tuple[str, float]]]:
    """Tests 1, 2, 4, 5, 7 across multiple payload families + random 64-bit control."""
    seeds = deterministic_seeds(4, b"E2-TRACE-SEEDS")
    rng = deterministic_rng("e2_ctrl")
    p_records: list[tuple[str, float]] = []
    results: dict[str, Any] = {}

    # Uniform control trace (from os.urandom / SHA-256 CTR)
    ctrl_sintones = []
    for i in range(n_steps):
        ctrl_sintones.append(rng.getrandbits(64))
    results["control_uniform"] = {
        "byte": _byte_stats(ctrl_sintones),
        "transition": _sinton_transition_stats(ctrl_sintones),
    }

    cases = {
        "resilient_const_0x00": [0] * n_steps,
        "resilient_const_0x01": [1] * n_steps,
        "resilient_const_0xFF": [255] * n_steps,
        "resilient_const_0xAA": [0xAA] * n_steps,
        "resilient_sequential": [i & 0xFF for i in range(n_steps)],
        "resilient_powers_of_2": [1 << (i % 8) for i in range(n_steps)],
        "resilient_repeating_pattern": [b for i in range(n_steps) for b in (b"ATAQUE_DE_PRUEBA_"[i % 17],)],
        "throughput_const_zeros": [0] * n_steps,
        "throughput_const_ones": [1] * n_steps,
        "throughput_powers_of_2": [1 << (i % 56) for i in range(n_steps)],
        "throughput_sequential": [i & ((1 << 56) - 1) for i in range(n_steps)],
        "throughput_repeating": [pack_chunk_56(b"ATAQUE_" if i % 2 == 0 else b"PRUEBA_") for i in range(n_steps)],
    }

    for idx_case, (name, payloads) in enumerate(cases.items()):
        x0, y0 = seeds[idx_case % len(seeds)]
        sintones = _gen_trace(x0, y0, payloads)
        bstat = _byte_stats(sintones)
        tstat = _sinton_transition_stats(sintones)
        results[name] = {"byte": bstat, "transition": tstat}
        p_records.append((f"{name}.byte_chi2", bstat["byte_chi2_p"]))
        p_records.append((f"{name}.monobit", bstat["monobit_p"]))
        p_records.append((f"{name}.xor_hw", tstat["xor_hamming_p"]))
        p_records.append((f"{name}.lsb_flip", tstat["lsb_flip_p"]))
        p_records.append((f"{name}.lag1_sinton", tstat["sinton_lag1_p"]))

    return results, p_records


def subexp_single_bit_flip_cpa(n_trials: int = 2000) -> tuple[dict[str, Any], list[tuple[str, float]]]:
    """Test 3: Single-bit flip differential under (a) same-seed primitive vs (b) fresh X25519 BarnSession."""
    seeds = deterministic_seeds(n_trials, b"E2-BITFLIP")
    p_records: list[tuple[str, float]] = []

    # (a) Primitive same-seed CPA: compare p_0 vs p_0 ^ (1<<bit) from identical (x0,y0)
    # Measure S_1' ^ S_1 bit-by-bit and over subsequent steps t=1..4
    rng = deterministic_rng("e2_bitflip_a")
    bit_positions = [0, 1, 4, 7, 17, 31, 55]
    same_seed_summary: dict[str, Any] = {}

    for bit_k in bit_positions:
        max_p = 255 if bit_k < 8 else (1 << 56) - 1
        delta = 1 << bit_k
        lsb_xor_matches_delta_lsb = 0
        bit_k_always_1 = 0
        low_k_all_zero = 0
        step2_lsb_matches = 0

        for x0, y0 in seeds:
            p_base = rng.randrange(max_p + 1) & ~delta  # ensure +delta flips bit_k cleanly from 0->1
            p_alt = p_base ^ delta
            x1a, y1a, s1a = step_henon(x0, y0, p_base)
            x1b, y1b, s1b = step_henon(x0, y0, p_alt)
            diff1 = s1a ^ s1b

            if (diff1 & ((1 << bit_k) - 1)) == 0:
                low_k_all_zero += 1
            if ((diff1 >> bit_k) & 1) == 1:
                bit_k_always_1 += 1
            if (diff1 & 1) == (delta & 1):
                lsb_xor_matches_delta_lsb += 1

            # Step 2 (p2 = 0 for both):
            _, _, s2a = step_henon(x1a, y1a, 0)
            _, _, s2b = step_henon(x1b, y1b, 0)
            if ((s2a ^ s2b) & 1) == 0:
                step2_lsb_matches += 1

        # Distinguisher classification rate on step 1:
        # Under uniform random 64-bit pair, P(low bit_k bits of diff == 0 AND bit_k == 1) = 2^{-(bit_k+1)}
        # For bit_k == 0, uniform P = 0.5; BARN P = 1.0 -> empirical advantage = 0.50 (or 1.0 in bit-0 predictor)!
        p_rand = 2.0 ** (-(bit_k + 1))
        obs_rate = (bit_k_always_1 if bit_k == 0 else min(low_k_all_zero, bit_k_always_1)) / n_trials
        # Exact joint match count:
        joint_hits = 0
        rng2 = deterministic_rng(f"e2_joint_{bit_k}")
        for x0, y0 in seeds:
            p_base = rng2.randrange(max_p + 1) & ~delta
            _, _, s1a = step_henon(x0, y0, p_base)
            _, _, s1b = step_henon(x0, y0, p_base ^ delta)
            d = s1a ^ s1b
            if (d & ((1 << (bit_k + 1)) - 1)) == delta:
                joint_hits += 1
        joint_rate = joint_hits / n_trials
        emp_adv = abs(joint_rate - p_rand)
        ci = wilson_ci(joint_hits, n_trials)
        pval = float(stats.binomtest(joint_hits, n_trials, p_rand).pvalue)
        p_records.append((f"same_seed_bit_{bit_k}", pval))

        same_seed_summary[f"bit_{bit_k}"] = {
            "n_trials": n_trials,
            "joint_pattern_hits": joint_hits,
            "joint_rate": joint_rate,
            "uniform_expected_rate": p_rand,
            "empirical_advantage": emp_adv,
            "ci95": list(ci),
            "p_value": pval,
            "step2_lsb_zero_rate": step2_lsb_matches / n_trials,
        }

    # (b) Fresh X25519 BarnSession CPA: two sessions with plaintexts differing in 1 bit
    psk = b"PHASE4_E2_CPA_SESSION_PSK_32B!!!"
    n_sess = 256
    fresh_diffs = []
    for i in range(n_sess):
        m0 = b"TELEMETRY_MSG_" + i.to_bytes(2, "big") + b"\x00"
        m1 = b"TELEMETRY_MSG_" + i.to_bytes(2, "big") + b"\x01"
        for mode in (MODE_RESILIENT, MODE_THROUGHPUT):
            tx0, rx0 = BarnSession(psk, mode=mode), BarnSession(psk, mode=mode)
            r0 = rx0.receive_datagram(tx0.handshake_packet())
            tx0.handle_handshake_reply(r0["reply"])

            tx1, rx1 = BarnSession(psk, mode=mode), BarnSession(psk, mode=mode)
            r1 = rx1.receive_datagram(tx1.handshake_packet())
            tx1.handle_handshake_reply(r1["reply"])

            p0 = tx0.encode_bytes(m0)
            p1 = tx1.encode_bytes(m1)
            s0 = [unpack_data(pkt)[1] for pkt in p0]
            s1 = [unpack_data(pkt)[1] for pkt in p1]
            # Compare last SINTON (where the 1-bit flip lives)
            fresh_diffs.append((mode, s0[-1] ^ s1[-1]))

    fresh_summary: dict[str, Any] = {}
    for mode in (MODE_RESILIENT, MODE_THROUGHPUT):
        vals = [d for m, d in fresh_diffs if m == mode]
        lsb_ones = sum(v & 1 for v in vals)
        hw = [bin(v).count("1") for v in vals]
        p_lsb = float(stats.binomtest(lsb_ones, len(vals), 0.5).pvalue)
        t_hw, p_hw = stats.ttest_1samp(hw, 32.0)
        p_records.append((f"fresh_x25519_{mode}_lsb", p_lsb))
        p_records.append((f"fresh_x25519_{mode}_hw", float(p_hw)))
        fresh_summary[mode] = {
            "sessions_pairs": len(vals),
            "lsb_diff_one_rate": lsb_ones / len(vals),
            "lsb_ci95": list(wilson_ci(lsb_ones, len(vals))),
            "lsb_p": p_lsb,
            "xor_hamming_mean": float(np.mean(hw)),
            "xor_hamming_p": float(p_hw),
        }

    return {"same_seed_primitive": same_seed_summary, "fresh_x25519_session": fresh_summary}, p_records


def subexp_cross_session_correlations(n_sessions: int = 256) -> tuple[dict[str, Any], list[tuple[str, float]]]:
    """Test 6: Correlations across independent X25519 sessions on identical plaintext."""
    psk = b"PHASE4_E2_CROSS_SESS_PSK_32B!!!!"
    msg = b"IDENTICAL_CHOSEN_PLAINTEXT_BLOCK"
    out: dict[str, Any] = {}
    p_records: list[tuple[str, float]] = []

    for mode in (MODE_RESILIENT, MODE_THROUGHPUT):
        first_sintones = []
        last_sintones = []
        for _ in range(n_sessions):
            tx = BarnSession(psk, mode=mode)
            rx = BarnSession(psk, mode=mode)
            r = rx.receive_datagram(tx.handshake_packet())
            tx.handle_handshake_reply(r["reply"])
            pkts = tx.encode_bytes(msg)
            first_sintones.append(unpack_data(pkts[0])[1])
            last_sintones.append(unpack_data(pkts[-1])[1])

        b_first = _byte_stats(first_sintones)
        arr_f = np.array(first_sintones, dtype=np.uint64)
        arr_l = np.array(last_sintones, dtype=np.uint64)
        r_fl, p_fl = stats.pearsonr(arr_f.astype(np.float64) / float(1 << 64), arr_l.astype(np.float64) / float(1 << 64))
        p_records.append((f"cross_{mode}_chi2", b_first["byte_chi2_p"]))
        p_records.append((f"cross_{mode}_first_last_r", float(p_fl)))
        out[mode] = {
            "n_sessions": n_sessions,
            "first_sinton_bytes": b_first,
            "first_vs_last_pearson_r": float(r_fl),
            "first_vs_last_p": float(p_fl),
        }
    return out, p_records


def main() -> None:
    t0 = time.perf_counter()
    trace_res, p1 = subexp_single_trace_patterns(16384)
    flip_res, p2 = subexp_single_bit_flip_cpa(2000)
    cross_res, p3 = subexp_cross_session_correlations(256)

    all_p = p1 + p2 + p3
    names = [n for n, _ in all_p]
    raw_p = [p for _, p in all_p]
    adj_p = holm_bonferroni(raw_p)

    significant = [
        {"test": n, "raw_p": rp, "holm_bonferroni_p": ap}
        for n, rp, ap in zip(names, raw_p, adj_p)
        if ap < 0.05
    ]

    payload = {
        "experiment": "E2_Chosen_Plaintext_Distinguishers",
        "elapsed_seconds": time.perf_counter() - t0,
        "total_hypothesis_tests": len(all_p),
        "significant_after_holm_bonferroni_alpha05": significant,
        "single_trace_patterns_and_correlations": trace_res,
        "single_bit_flip_cpa": flip_res,
        "cross_session_correlations": cross_res,
    }
    path = save_json("e2_results.json", payload)
    print(f"Saved E2 results -> {path} ({len(significant)}/{len(all_p)} significant after Holm-Bonferroni)")


if __name__ == "__main__":
    main()
