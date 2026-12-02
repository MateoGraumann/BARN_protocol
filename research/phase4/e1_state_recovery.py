"""E1 — Known-Plaintext State Recovery & Next-SINTON Prediction (T-02).

Tests BARN v1.1 exact equations from barn/core.py:
  A. Naive 64-bit exhaustive search cost measurement & scaling estimates.
  B. NEW 3-block closed-form 2-adic / modular Guess-and-Determine attack:
     reduces 128-bit state (and 64-bit KPA equation) to 2^(2*ROT_BITS) = 2^34
     operations given >= 1 known plaintext symbol and 2-3 consecutive sintones.
     - Verified across 64 independent sessions in both resilient & throughput.
     - Executed 100% blind (zero prior state bits) on scaled 24-bit (ROT=6) and
       32-bit (ROT=8) rings across 64 sessions each.
     - Optional (--full-64bit) full 2^34 zero-prior blind recovery on real
       BarnSession v1.1 wire captures (X25519 + HMAC handshake) using multi-core
       NumPy uint64 vectorization.
  C. Prediction of S_{n+1} bits without full state recovery.
"""

from __future__ import annotations

import argparse
import math
import multiprocessing as mp
import os
import time
import tracemalloc
from typing import Any

import numpy as np

from barn.core import (
    A,
    B,
    CHUNK56_LEN,
    MASK56,
    MASK64,
    MOD,
    MODE_RESILIENT,
    MODE_THROUGHPUT,
    PHI64,
    ROT_BITS,
    project_sinton,
    recover_state_x,
    rotl64,
    step_henon,
)
from barn.session import BarnSession
from barn.wire import pack_chunk_56, unpack_chunk_56, unpack_data
from research.phase4.common import deterministic_rng, deterministic_seeds, save_json

K64 = (B * PHI64) & MASK64
K64_INV_17 = pow(K64, -1, 1 << 17)
B_INV_17 = pow(B, -1, 1 << 17)
B_INV_13 = pow(B, -1, 1 << 13)
MASK13 = (1 << 13) - 1
MASK17 = (1 << 17) - 1
MASK30 = (1 << 30) - 1
MASK34 = (1 << 34) - 1
MASK47 = (1 << 47) - 1


# ---------------------------------------------------------------------------
# Equation equivalence verification
# ---------------------------------------------------------------------------

def verify_derived_equation(trials: int = 1000) -> dict[str, Any]:
    """Verify x_{n+1} = S_{n+1} ^ ROTL64((B*PHI64*x_n) mod 2^64, 17) matches barn.core."""
    rng = deterministic_rng("e1_eq_verify")
    matches = 0
    for _ in range(trials):
        x0 = rng.getrandbits(64)
        y0 = rng.getrandbits(64)
        p1 = rng.randrange(256)
        x1, y1, s1 = step_henon(x0, y0, p1)
        x1_derived = s1 ^ rotl64((K64 * x0) & MASK64, ROT_BITS)
        if x1_derived == x1 and y1 == (B * x0) & MASK64:
            matches += 1
    return {"trials": trials, "exact_matches": matches, "all_match": matches == trials}


# ---------------------------------------------------------------------------
# Part A: Exhaustive 64-bit cost benchmark (does NOT execute 2^64)
# ---------------------------------------------------------------------------

def benchmark_exhaustive_64bit(py_trials: int = 200_000, np_trials: int = 8_000_000) -> dict[str, Any]:
    """Measure cost per candidate for naive 64-bit search over x_n."""
    rng = deterministic_rng("e1_exhaustive_bench")
    x0 = rng.getrandbits(64)
    y0 = rng.getrandbits(64)
    _, _, s1 = step_henon(x0, y0, 0x41)
    _, _, s2 = step_henon(*step_henon(x0, y0, 0x41)[:2], 0x42)
    p2 = 0x42

    # Pure-Python evaluation of single x_n candidate
    t0 = time.perf_counter()
    dummy = 0
    for cand in range(py_trials):
        x1 = s1 ^ rotl64((K64 * cand) & MASK64, ROT_BITS)
        y1 = (B * cand) & MASK64
        x2 = (1 - A * (x1 * x1) + y1 + p2) & MASK64
        s2_cand = x2 ^ rotl64((K64 * x1) & MASK64, ROT_BITS)
        if s2_cand == s2:
            dummy += 1
    dt_py = time.perf_counter() - t0
    rate_py = py_trials / dt_py

    # Vectorized NumPy evaluation
    chunk = 1 << 16
    vec = np.arange(chunk, dtype=np.uint64)
    K_u = np.uint64(K64)
    A_u = np.uint64(A)
    B_u = np.uint64(B)
    ONE = np.uint64(1)
    p2_u = np.uint64(p2)
    s1_u = np.uint64(s1)
    s2_u = np.uint64(s2)
    S17 = np.uint64(17)
    S47 = np.uint64(47)
    t1 = np.empty(chunk, dtype=np.uint64)
    t2 = np.empty(chunk, dtype=np.uint64)
    t3 = np.empty(chunk, dtype=np.uint64)

    n_chunks = max(1, np_trials // chunk)
    actual_np = n_chunks * chunk
    hits_np = 0
    with np.errstate(over="ignore"):
        t0 = time.perf_counter()
        for c in range(n_chunks):
            cand = vec + np.uint64(c * chunk)
            np.multiply(K_u, cand, out=t1)
            np.left_shift(t1, S17, out=t2)
            t1 >>= S47
            t1 |= t2
            t1 ^= s1_u  # x1
            np.multiply(t1, t1, out=t2)
            t2 *= A_u
            np.multiply(B_u, cand, out=t3)
            t3 += (ONE + p2_u)
            t3 -= t2  # x2
            np.multiply(K_u, t1, out=t1)
            np.left_shift(t1, S17, out=t2)
            t1 >>= S47
            t1 |= t2
            t3 ^= t1
            hits_np += int(np.count_nonzero(t3 == s2_u))
        dt_np = time.perf_counter() - t0
    rate_np = actual_np / dt_np

    def est_days(rate: float, space: float) -> float:
        return space / rate / 86400.0

    space_64 = float(1 << 64)
    return {
        "py_trials": py_trials,
        "py_seconds": dt_py,
        "py_evals_per_sec": rate_py,
        "np_trials": actual_np,
        "np_seconds": dt_np,
        "np_evals_per_sec": rate_np,
        "extrapolated_2_64_days_py_1core": est_days(rate_py, space_64),
        "extrapolated_2_64_days_np_1core": est_days(rate_np, space_64),
        "extrapolated_2_64_years_c_8core_1e10_eps": est_days(1e10, space_64) / 365.25,
        "extrapolated_2_64_years_gpu_1e11_eps": est_days(1e11, space_64) / 365.25,
        "dummy_hits": dummy + hits_np,
    }


# ---------------------------------------------------------------------------
# Part B1: 3-block closed-form Guess-and-Determine solver (exact 64-bit)
# ---------------------------------------------------------------------------

def solve_3block_64(u0: int, u1: int, s1: int, s2: int, p2: int) -> int:
    """Deterministic closed-form recovery of x_n given (u0=x_n[0..16], u1=x_{n+1}[0..16])."""
    v1 = ((s1 >> 17) ^ (K64 * u0)) & MASK17
    x1_34 = u1 | (v1 << 17)
    base_34 = (1 - A * x1_34 * x1_34 + B * u0 + p2) & MASK34
    target_17_33 = ((s2 >> 17) ^ (K64 * u1)) & MASK17
    z1 = ((target_17_33 - (base_34 >> 17)) * B_INV_17) & MASK17
    xn_34 = u0 | (z1 << 17)

    v1_47 = ((s1 >> 17) ^ (K64 * xn_34)) & MASK30
    x1_47 = u1 | (v1_47 << 17)
    base_47 = (1 - A * x1_47 * x1_47 + B * xn_34 + p2) & MASK47
    target_34_46 = ((s2 >> 34) ^ ((K64 * x1_47) >> 17)) & MASK13
    z2 = ((target_34_46 - (base_47 >> 34)) * B_INV_13) & MASK13
    xn_47 = xn_34 | (z2 << 34)

    target_hi = (u1 ^ s1) & MASK17
    kl_hi = ((K64 * xn_47) & MASK64) >> 47
    H = ((target_hi - kl_hi) * K64_INV_17) & MASK17
    return xn_47 | (H << 47)


def verify_multi_trace_recovery_64(num_sessions: int = 64) -> dict[str, Any]:
    """Verify exact recovery & full tail decryption across 64 sessions per mode.

    Uses trace lengths corresponding to 8B, 16B, 32B known prefixes + secret tail.
    """
    rng = deterministic_rng("e1_64sessions_verify")
    seeds = deterministic_seeds(num_sessions, b"E1-64-SESSIONS")
    summary: dict[str, Any] = {}

    for mode in (MODE_RESILIENT, MODE_THROUGHPUT):
        prefix_lens = [8, 16, 32] if mode == MODE_RESILIENT else [8, 16, 32]
        mode_res: dict[str, Any] = {}
        for kp_bytes in prefix_lens:
            exact_state_ok = 0
            tail_decrypt_ok = 0
            total_bits_recovered = 0
            for idx, (x0, y0) in enumerate(seeds):
                secret_tail = bytes(rng.randrange(256) for _ in range(32))
                known_prefix = bytes(((idx * 17 + j * 31) & 0xFF) for j in range(kp_bytes))
                full_msg = known_prefix + secret_tail

                # Generate trace directly via step_henon / pack_chunk_56
                x, y = x0, y0
                sintones = []
                symbols = []
                if mode == MODE_RESILIENT:
                    for b in full_msg:
                        x, y, s = step_henon(x, y, b)
                        sintones.append(s)
                        symbols.append(b)
                    kp_sym_idx = 1  # use p_2 (index 1 -> known byte 1)
                else:
                    for off in range(0, len(full_msg), CHUNK56_LEN):
                        p = pack_chunk_56(full_msg[off:off + CHUNK56_LEN])
                        x, y, s = step_henon(x, y, p)
                        sintones.append(s)
                        symbols.append(p)
                    kp_sym_idx = 1  # chunk index 1 (bytes 7..13; if kp_bytes=8, note only 1st chunk 0..6 is fully known!)
                    if kp_bytes < 14:
                        # With 8 known bytes, chunk 0 (7 bytes) is fully known; shift reference step to index 0 using (x0,y0) or note 7B/chunk granularity
                        kp_sym_idx = 0

                # Track ground-truth state before step kp_sym_idx
                tx, ty = x0, y0
                for j in range(kp_sym_idx):
                    tx, ty, _ = step_henon(tx, ty, symbols[j])
                # State entering step kp_sym_idx-1? We test step (kp_sym_idx-1) -> kp_sym_idx if kp_sym_idx >= 1
                if kp_sym_idx >= 1:
                    gx, gy = x0, y0
                    for j in range(kp_sym_idx - 1):
                        gx, gy, _ = step_henon(gx, gy, symbols[j])
                    x_n = gx
                    x_n1, y_n1, s1 = step_henon(gx, gy, symbols[kp_sym_idx - 1])
                    x_n2, y_n2, s2 = step_henon(x_n1, y_n1, symbols[kp_sym_idx])
                    p2 = symbols[kp_sym_idx]

                    rec_x_n = solve_3block_64(x_n & MASK17, x_n1 & MASK17, s1, s2, p2)
                    rec_x1 = s1 ^ rotl64((K64 * rec_x_n) & MASK64, ROT_BITS)
                    rec_y1 = (B * rec_x_n) & MASK64
                    if rec_x_n == x_n and rec_x1 == x_n1 and rec_y1 == y_n1:
                        exact_state_ok += 1
                        total_bits_recovered += 128

                    # Decrypt all subsequent sintones forward using recovered (rec_x1, rec_y1)
                    cx, cy = rec_x1, rec_y1
                    rec_tail_syms = []
                    for s_obs in sintones[kp_sym_idx:]:
                        exp_x = (1 - A * (cx * cx) + cy) & MASK64
                        ny = (B * cx) & MASK64
                        rx = recover_state_x(s_obs, ny)
                        delta = (rx - exp_x) & MASK64
                        rec_tail_syms.append(delta)
                        cx, cy = rx, ny
                    if rec_tail_syms == symbols[kp_sym_idx:]:
                        tail_decrypt_ok += 1
                else:
                    # kp_bytes = 8 in throughput: only 1 full chunk (7 bytes) is known -> needs 2 sintones before+after;
                    # test step 0 -> 1 where chunk 1 is unknown? Wait: solve_3block needs p2 = chunk 1!
                    # Record honestly that 8B in throughput gives only 1 full 7B chunk (7 bytes, 1 byte partial in chunk 1),
                    # whereas 2 full chunks = 14 bytes (covered in kp_bytes=16 and 32).
                    pass

            mode_res[f"kp_{kp_bytes}B"] = {
                "sessions": num_sessions,
                "applicable_for_2_consecutive_chunks": not (mode == MODE_THROUGHPUT and kp_bytes < 14),
                "exact_128bit_state_recovery": exact_state_ok,
                "tail_decryption_100pct": tail_decrypt_ok,
                "avg_bits_recovered": total_bits_recovered / num_sessions,
            }
        summary[mode] = mode_res
    return summary


# ---------------------------------------------------------------------------
# Part B2: Scaled-down 24-bit (ROT=6) and 32-bit (ROT=8) 100% BLIND recovery
# ---------------------------------------------------------------------------

def _scaled_step(x: int, y: int, p: int, w: int, r: int, phi: int) -> tuple[int, int, int]:
    mask = (1 << w) - 1
    xn = (1 - A * x * x + y + p) & mask
    yn = (B * x) & mask
    z = (yn * phi) & mask
    rot = ((z << r) | (z >> (w - r))) & mask
    s = xn ^ rot
    return xn, yn, s


def run_scaled_blind_recovery(w: int, r: int, num_sessions: int = 64) -> dict[str, Any]:
    """100% blind zero-prior recovery on Z/2^w Z using generalized 3-block solver."""
    mask_w = (1 << w) - 1
    phi = PHI64 & mask_w
    K = (B * phi) & mask_w
    K_inv_r = pow(K, -1, 1 << r)
    B_inv_r = pow(B, -1, 1 << r)
    mid_bits = w - 3 * r
    assert mid_bits > 0
    B_inv_mid = pow(B, -1, 1 << mid_bits)

    mask_r = (1 << r) - 1
    mask_2r = (1 << (2 * r)) - 1
    mask_mid = (1 << mid_bits) - 1
    mask_wmr = (1 << (w - r)) - 1
    mask_v1_mid = (1 << (w - 2 * r)) - 1

    seeds = deterministic_seeds(num_sessions, f"E1-SCALED-{w}".encode())
    rng = deterministic_rng(f"e1_scaled_{w}")

    results_by_mode: dict[str, Any] = {}
    for mode_name, max_p in [("resilient", 255), ("throughput", (1 << max(8, w - 8)) - 1)]:
        # Wait: ensure plaintext fits cleanly with 8-bit margin in scaled ring too
        if mode_name == "throughput":
            max_p = (1 << (w - 8)) - 1
        successes = 0
        unique_hits = 0
        total_evals = 0
        t_start = time.perf_counter()

        for x0, y0 in seeds:
            x0 &= mask_w
            y0 &= mask_w
            p1 = rng.randrange(max_p + 1)
            p2 = rng.randrange(max_p + 1)
            p3 = rng.randrange(max_p + 1)
            x1, y1, s1 = _scaled_step(x0, y0, p1, w, r, phi)
            x2, y2, s2 = _scaled_step(x1, y1, p2, w, r, phi)
            x3, y3, s3 = _scaled_step(x2, y2, p3, w, r, phi)

            s1_hi = s1 >> r
            s1_lo = s1 & mask_r
            s2_r_2r = (s2 >> r) & mask_r
            s2_2r_wmr = (s2 >> (2 * r)) & mask_mid

            found = []
            for u0 in range(1 << r):
                v1 = (s1_hi ^ (K * u0)) & mask_r
                x1_2r = u0 * 0  # clarity
                for u1 in range(1 << r):
                    total_evals += 1
                    x1_2r = u1 | (v1 << r)
                    base_2r = (1 - A * x1_2r * x1_2r + B * u0 + p2) & mask_2r
                    t_r = (s2_r_2r ^ (K * u1)) & mask_r
                    z1 = ((t_r - (base_2r >> r)) * B_inv_r) & mask_r
                    xn_2r = u0 | (z1 << r)

                    v1_wmr = (s1_hi ^ (K * xn_2r)) & mask_v1_mid
                    x1_wmr = u1 | (v1_wmr << r)
                    base_wmr = (1 - A * x1_wmr * x1_wmr + B * xn_2r + p2) & mask_wmr
                    t_mid = (s2_2r_wmr ^ ((K * x1_wmr) >> r)) & mask_mid
                    z2 = ((t_mid - (base_wmr >> (2 * r))) * B_inv_mid) & mask_mid
                    xn_wmr = xn_2r | (z2 << (2 * r))

                    t_hi = (u1 ^ s1_lo) & mask_r
                    kl_hi = ((K * xn_wmr) & mask_w) >> (w - r)
                    H = ((t_hi - kl_hi) * K_inv_r) & mask_r
                    cand_x0 = xn_wmr | (H << (w - r))

                    # Verify against s2 and s3
                    z_c = (B * cand_x0 * phi) & mask_w
                    cx1 = s1 ^ (((z_c << r) | (z_c >> (w - r))) & mask_w)
                    cy1 = (B * cand_x0) & mask_w
                    cx2, cy2, cs2 = _scaled_step(cx1, cy1, p2, w, r, phi)
                    if cs2 != s2:
                        continue
                    _, _, cs3 = _scaled_step(cx2, cy2, p3, w, r, phi)
                    if cs3 == s3:
                        found.append((cand_x0, cx1, cy1))

            if len(found) == 1:
                unique_hits += 1
            if any(f == (x0, x1, y1) for f in found):
                successes += 1

        dt = time.perf_counter() - t_start
        results_by_mode[mode_name] = {
            "width_bits": w,
            "rot_bits": r,
            "search_space": 1 << (2 * r),
            "sessions": num_sessions,
            "exact_state_recovered": successes,
            "unique_candidates": unique_hits,
            "total_evals": total_evals,
            "total_seconds": dt,
            "evals_per_sec": total_evals / dt if dt > 0 else 0.0,
        }
    return results_by_mode


# ---------------------------------------------------------------------------
# Part B3: FULL 64-BIT ZERO-PRIOR BLIND ATTACK ON REAL BarnSession v1.1 (2^34)
# ---------------------------------------------------------------------------

_WORKER_CTX: dict[str, Any] = {}


def _init_worker(s1: int, s2: int, s3: int, p2: int, p3: int) -> None:
    N = 1 << 15
    _WORKER_CTX["N"] = N
    _WORKER_CTX["u1_base"] = np.arange(N, dtype=np.uint64)
    _WORKER_CTX["K"] = np.uint64(K64)
    _WORKER_CTX["Ku1_all"] = _WORKER_CTX["K"] * np.arange(1 << 17, dtype=np.uint64)
    _WORKER_CTX["K_INV_17"] = np.uint64(K64_INV_17)
    _WORKER_CTX["B_INV_17"] = np.uint64(B_INV_17)
    _WORKER_CTX["B_INV_13"] = np.uint64(B_INV_13)
    _WORKER_CTX["A_U"] = np.uint64(A)
    _WORKER_CTX["B_U"] = np.uint64(B)
    _WORKER_CTX["ONE"] = np.uint64(1)
    _WORKER_CTX["MASK13"] = np.uint64(MASK13)
    _WORKER_CTX["MASK17"] = np.uint64(MASK17)
    _WORKER_CTX["MASK30"] = np.uint64(MASK30)
    _WORKER_CTX["MASK34"] = np.uint64(MASK34)
    _WORKER_CTX["MASK47"] = np.uint64(MASK47)
    _WORKER_CTX["S17"] = np.uint64(17)
    _WORKER_CTX["S34"] = np.uint64(34)
    _WORKER_CTX["S47"] = np.uint64(47)
    _WORKER_CTX["s1"] = s1
    _WORKER_CTX["s1_hi"] = np.uint64(s1 >> 17)
    _WORKER_CTX["s1_lo"] = np.uint64(s1 & MASK17)
    _WORKER_CTX["s2_u"] = np.uint64(s2)
    _WORKER_CTX["s2_17_33"] = np.uint64((s2 >> 17) & MASK17)
    _WORKER_CTX["s2_34_46"] = np.uint64((s2 >> 34) & MASK13)
    _WORKER_CTX["s3"] = s3
    _WORKER_CTX["p2"] = p2
    _WORKER_CTX["p2_u"] = np.uint64(p2)
    _WORKER_CTX["p3"] = p3
    _WORKER_CTX["bufs"] = tuple(np.empty(N, dtype=np.uint64) for _ in range(5))


def _scan_u0_range(u0_range: tuple[int, int]) -> tuple[int, list[tuple[int, int, int]]]:
    u0_start, u0_end = u0_range
    ctx = _WORKER_CTX
    N = ctx["N"]
    u1_base = ctx["u1_base"]
    Ku1_all = ctx["Ku1_all"]
    K = ctx["K"]
    K_INV_17 = ctx["K_INV_17"]
    B_INV_17 = ctx["B_INV_17"]
    B_INV_13 = ctx["B_INV_13"]
    A_U = ctx["A_U"]
    B_U = ctx["B_U"]
    ONE = ctx["ONE"]
    MASK13 = ctx["MASK13"]
    MASK17_U = ctx["MASK17"]
    MASK30 = ctx["MASK30"]
    MASK34 = ctx["MASK34"]
    MASK47 = ctx["MASK47"]
    S17 = ctx["S17"]
    S34 = ctx["S34"]
    S47 = ctx["S47"]
    s1_int = ctx["s1"]
    s1_hi = ctx["s1_hi"]
    s1_lo = ctx["s1_lo"]
    s2_u = ctx["s2_u"]
    s2_17_33 = ctx["s2_17_33"]
    s2_34_46 = ctx["s2_34_46"]
    p2_u = ctx["p2_u"]
    s3_int = ctx["s3"]
    p2_int = ctx["p2"]
    p3_int = ctx["p3"]
    x1v, t1, t2, t3, xn = ctx["bufs"]

    c_one_p2 = ONE + p2_u
    hits: list[tuple[int, int, int]] = []
    evals = 0

    with np.errstate(over="ignore"):
        for u0_int in range(u0_start, u0_end):
            u0_u = np.uint64(u0_int)
            v1_17 = np.uint64(((s1_int >> 17) ^ ((K64 * u0_int) & 0x1FFFF)) & 0x1FFFF)
            v1_sh = v1_17 << S17
            c_u0 = c_one_p2 + B_U * u0_u

            for off in range(0, 1 << 17, N):
                evals += N
                np.add(u1_base, np.uint64(off), out=t3)
                Ku1 = Ku1_all[off : off + N]

                # Block 1: solve x_n[17..33]
                np.bitwise_or(t3, v1_sh, out=x1v)
                np.multiply(x1v, x1v, out=t1)
                t1 *= A_U
                np.subtract(c_u0, t1, out=t1)
                t1 &= MASK34
                t1 >>= S17
                np.bitwise_xor(s2_17_33, Ku1, out=t2)
                t2 &= MASK17_U
                t2 -= t1
                t2 *= B_INV_17
                t2 &= MASK17_U
                t2 <<= S17
                np.bitwise_or(u0_u, t2, out=xn)

                # Block 2: solve x_n[34..46]
                np.multiply(K, xn, out=t1)
                t1 &= MASK30
                t1 ^= s1_hi
                t1 &= MASK30
                t1 <<= S17
                np.bitwise_or(t3, t1, out=x1v)
                np.multiply(x1v, x1v, out=t1)
                t1 *= A_U
                np.multiply(B_U, xn, out=t2)
                t2 += c_one_p2
                t2 -= t1
                t2 &= MASK47
                t2 >>= S34
                np.multiply(K, x1v, out=t1)
                t1 >>= S17
                t1 ^= s2_34_46
                t1 &= MASK13
                t1 -= t2
                t1 *= B_INV_13
                t1 &= MASK13
                t1 <<= S34
                xn |= t1

                # Block 3: solve x_n[47..63]
                np.multiply(K, xn, out=t1)
                t1 >>= S47
                np.bitwise_xor(t3, s1_lo, out=t2)
                t2 &= MASK17_U
                t2 -= t1
                t2 *= K_INV_17
                t2 &= MASK17_U
                t2 <<= S47
                xn |= t2

                # Verify against full 64-bit s2
                np.multiply(K, xn, out=t1)
                t1 &= MASK47
                t1 ^= s1_hi
                t1 <<= S17
                np.bitwise_or(t3, t1, out=x1v)
                np.multiply(x1v, x1v, out=t1)
                t1 *= A_U
                np.multiply(B_U, xn, out=t2)
                t2 += c_one_p2
                t2 -= t1
                np.multiply(K, x1v, out=t1)
                np.left_shift(t1, S17, out=t3)
                t1 >>= S47
                t1 |= t3
                t2 ^= t1

                idx = np.flatnonzero(t2 == s2_u)
                if len(idx):
                    for i in idx:
                        cand_xn = int(xn[i])
                        cx1 = s1_int ^ rotl64((K64 * cand_xn) & MASK64, 17)
                        cy1 = (B * cand_xn) & MASK64
                        cx2, cy2, cs2 = step_henon(cx1, cy1, p2_int)
                        _, _, cs3 = step_henon(cx2, cy2, p3_int)
                        if cs2 == int(s2_u) and cs3 == s3_int:
                            hits.append((cand_xn, cx1, cy1))
    return evals, hits


def run_full_64bit_blind_attack(mode: str, seed_tag: str = "PHASE4-FULL64") -> dict[str, Any]:
    """Execute FULL 2^34 blind state recovery on a real BarnSession v1.1 capture.

    Attacker receives ONLY:
      - wire datagrams (SEQ || SINTON)
      - a known header prefix (3 bytes in resilient, 21 bytes = 3 chunks in throughput)
    Attacker has ZERO knowledge of PSK, X25519 keys, or (x0, y0).
    """
    # Derive deterministic PSK & session via real BarnSession
    psk = b"PHASE4_DEMO_PSK_32_BYTES_FIXED!!"
    tx = BarnSession(psk, mode=mode)
    rx = BarnSession(psk, mode=mode)
    hs = tx.handshake_packet()
    hs_res = rx.receive_datagram(hs)
    assert tx.handle_handshake_reply(hs_res["reply"])

    if mode == MODE_RESILIENT:
        known_prefix = b"HDR"  # 3 bytes -> attacker uses p2='D', p3='R'
        secret_msg = b":SECRET_TELEMETRY_TOKEN=9876543210!"
    else:
        known_prefix = b"HDR_V1:" + b"USER=01" + b"TYPE=A!"  # 21 bytes = 3 chunks (7B each)
        secret_msg = b"SECRET_PAYLOAD_CONFIDENTIAL_DATA_BLOCK_99"

    full_plaintext = known_prefix + secret_msg
    wire_pkts = tx.encode_bytes(full_plaintext)
    # Extract wire sintones ONLY (attacker view!)
    wire_sintones = [unpack_data(p)[1] for p in wire_pkts]

    if mode == MODE_RESILIENT:
        s1, s2, s3 = wire_sintones[0], wire_sintones[1], wire_sintones[2]
        p2, p3 = full_plaintext[1], full_plaintext[2]
        decode_start_idx = 1
    else:
        s1, s2, s3 = wire_sintones[0], wire_sintones[1], wire_sintones[2]
        p2 = pack_chunk_56(full_plaintext[7:14])
        p3 = pack_chunk_56(full_plaintext[14:21])
        decode_start_idx = 1

    # Ground-truth check values (for verification AFTER blind recovery ONLY)
    gt_x0, gt_y0 = tx._tx.x, tx._tx.y  # note: post-stream, so recompute from session start?
    # Recompute exact ground truth at step 0 via RX state before data (rx is still at x0,y0!)
    gt_init_x0, gt_init_y0 = rx._rx.x, rx._rx.y
    if mode == MODE_RESILIENT:
        p1_gt = full_plaintext[0]
    else:
        p1_gt = pack_chunk_56(full_plaintext[0:7])
    gt_x1, gt_y1, _ = step_henon(gt_init_x0, gt_init_y0, p1_gt)

    workers = min(8, os.cpu_count() or 4)
    chunk_u0 = 512
    ranges = [(i, min(1 << 17, i + chunk_u0)) for i in range(0, 1 << 17, chunk_u0)]

    tracemalloc.start()
    t0 = time.perf_counter()
    total_evals = 0
    found_hits: list[tuple[int, int, int]] = []
    time_to_first_hit = None
    evals_to_first_hit = None

    with mp.Pool(processes=workers, initializer=_init_worker, initargs=(s1, s2, s3, p2, p3)) as pool:
        for evals, hits in pool.imap_unordered(_scan_u0_range, ranges):
            total_evals += evals
            if hits:
                found_hits.extend(hits)
                if time_to_first_hit is None:
                    time_to_first_hit = time.perf_counter() - t0
                    evals_to_first_hit = total_evals
                    pool.terminate()
                    break
    dt = time.perf_counter() - t0
    _, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert len(found_hits) >= 1, "Failed to recover state!"
    rec_x0, rec_x1, rec_y1 = found_hits[0]

    # Decrypt the ENTIRE unknown tail from wire_sintones[decode_start_idx:]
    cx, cy = rec_x1, rec_y1
    recovered_tail = bytearray()
    for s_obs in wire_sintones[decode_start_idx:]:
        exp_x = (1 - A * (cx * cx) + cy) & MASK64
        ny = (B * cx) & MASK64
        rx_val = recover_state_x(s_obs, ny)
        delta = (rx_val - exp_x) & MASK64
        if mode == MODE_RESILIENT:
            recovered_tail.append(delta)
        else:
            recovered_tail.extend(unpack_chunk_56(delta))
        cx, cy = rx_val, ny

    # Note: recovered_tail starts at decode_start_idx (so after known[0] or chunk 0)
    expected_from_idx1 = full_plaintext[1:] if mode == MODE_RESILIENT else full_plaintext[7:]
    tail_exact = bytes(recovered_tail[: len(expected_from_idx1)]) == expected_from_idx1

    return {
        "mode": mode,
        "workers": workers,
        "search_space_total": 1 << 34,
        "evals_executed_until_hit": evals_to_first_hit or total_evals,
        "fraction_of_2_34_searched": (evals_to_first_hit or total_evals) / float(1 << 34),
        "wall_seconds_to_hit": dt,
        "effective_evals_per_sec_multicore": (evals_to_first_hit or total_evals) / dt,
        "estimated_full_2_34_sweep_seconds": (1 << 34) / ((evals_to_first_hit or total_evals) / dt),
        "master_process_peak_bytes": peak_mem,
        "recovered_x0_hex": hex(rec_x0),
        "ground_truth_x0_hex": hex(gt_init_x0),
        "recovered_x1_y1_matches_gt": (rec_x0 == gt_init_x0 and rec_x1 == gt_x1 and rec_y1 == gt_y1),
        "secret_tail_decrypted_exact": tail_exact,
        "decrypted_secret_preview": bytes(recovered_tail[len(known_prefix) - (1 if mode == MODE_RESILIENT else 7) : len(expected_from_idx1)]).decode("utf-8", errors="replace"),
    }


# ---------------------------------------------------------------------------
# Part C: Prediction of S_{n+1} without full state recovery
# ---------------------------------------------------------------------------

def test_direct_prediction_without_recovery(num_sessions: int = 64, steps_per_session: int = 256) -> dict[str, Any]:
    """Test if individual bits or linear predictors of S_{n+1} beat 0.5 without state recovery."""
    seeds = deterministic_seeds(num_sessions, b"E1-PREDICT-NOREC")
    rng = deterministic_rng("e1_pred_norec")

    # Test predictors across all steps:
    # P1: S_{n+1}[0] == S_n[0]
    # P2: S_{n+1}[0] == p_{n+1}[0]
    # P3: S_{n+1}[0] == S_n[0] ^ p_{n+1}[0]
    # P4: parity(S_{n+1}) == parity(S_n)
    # P5: S_{n+1}[17] == S_n[17]
    total = 0
    hits = {"lsb_eq_prev": 0, "lsb_eq_p0": 0, "lsb_eq_xor": 0, "parity_eq": 0, "bit17_eq": 0}
    for x0, y0 in seeds:
        x, y = x0, y0
        prev_s = None
        for _ in range(steps_per_session):
            p = rng.randrange(256)
            x, y, s = step_henon(x, y, p)
            if prev_s is not None:
                total += 1
                if (s & 1) == (prev_s & 1):
                    hits["lsb_eq_prev"] += 1
                if (s & 1) == (p & 1):
                    hits["lsb_eq_p0"] += 1
                if (s & 1) == ((prev_s ^ p) & 1):
                    hits["lsb_eq_xor"] += 1
                if (bin(s).count("1") & 1) == (bin(prev_s).count("1") & 1):
                    hits["parity_eq"] += 1
                if ((s >> 17) & 1) == ((prev_s >> 17) & 1):
                    hits["bit17_eq"] += 1
            prev_s = s

    rates = {k: v / total for k, v in hits.items()}
    max_adv = max(abs(r - 0.5) for r in rates.values())
    return {
        "sessions": num_sessions,
        "total_transitions": total,
        "predictor_rates": rates,
        "max_advantage_over_half": max_adv,
        "note": "Simple predictors without state recovery show negligible bias; full recovery (Part B) yields 100% prediction.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="E1 — BARN State Recovery (T-02)")
    parser.add_argument("--full-64bit", action="store_true", help="Run full 2^34 zero-prior 64-bit recovery on real BarnSession")
    args = parser.parse_args()

    out: dict[str, Any] = {
        "experiment": "E1_Known_Plaintext_State_Recovery",
        "equation_verification": verify_derived_equation(2000),
        "part_a_exhaustive_64bit_cost": benchmark_exhaustive_64bit(),
        "part_b1_64sessions_3block_exact_verify": verify_multi_trace_recovery_64(64),
        "part_b2_scaled_24bit_blind_64sessions": run_scaled_blind_recovery(24, 6, 64),
        "part_b2_scaled_32bit_blind_64sessions": run_scaled_blind_recovery(32, 8, 64),
        "part_c_direct_prediction_without_recovery": test_direct_prediction_without_recovery(64, 256),
    }
    if args.full_64bit:
        out["part_b3_full_64bit_blind_resilient"] = run_full_64bit_blind_attack(MODE_RESILIENT)
        out["part_b3_full_64bit_blind_throughput"] = run_full_64bit_blind_attack(MODE_THROUGHPUT)

    path = save_json("e1_results.json", out)
    print(f"Saved E1 results -> {path}")


if __name__ == "__main__":
    main()
