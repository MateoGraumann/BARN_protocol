"""E4 — Empirical Validation of Heal False-Positive Model (2^-56 vs 2^-48).

Validates:
  1. Bit-exact equivalence between barn.core.heal_single_packet_loss and
     vectorized NumPy heal evaluator over 10,000 triples.
  2. Large-scale random sampling (N_outer = 1,000,000 triples = 256,000,000
     candidate checks) measuring:
     - 56-bit resilient hits (delta <= 255) & Clopper-Pearson 95% upper bound
     - 24-bit hits (delta < 2^40), 16-bit hits (delta < 2^48), 8-bit throughput
       margin hits (delta < 2^56) to empirically verify the uniform-residue model
       where event rates are large enough for tight confidence intervals!
  3. Structural / non-uniform edge cases (x_prev=0, 1-bit flip on real sinton_next,
     2-packet-drop misframed as 1-packet-drop).
"""

from __future__ import annotations

import math
import time
from typing import Any

import numpy as np

from barn.core import (
    A,
    B,
    MASK64,
    PHI64,
    ROT_BITS,
    heal_single_packet_loss,
    step_henon,
)
from research.phase4.common import (
    clopper_pearson_upper_zero,
    deterministic_rng,
    save_json,
    wilson_ci,
)


def verify_vectorized_equivalence(n_trials: int = 5_000) -> dict[str, Any]:
    """Ensure NumPy vectorized delta evaluation matches barn.core bit-for-bit."""
    rng = deterministic_rng("e4_equiv")
    cands = np.arange(256, dtype=np.uint64)
    A_U = np.uint64(A)
    B_U = np.uint64(B)
    PHI_U = np.uint64(PHI64)
    ONE = np.uint64(1)
    S17 = np.uint64(17)
    S47 = np.uint64(47)

    exact = 0
    with np.errstate(over="ignore"):
        for i in range(n_trials):
            x_prev = rng.getrandbits(64)
            y_prev = rng.getrandbits(64)
            if i % 2 == 0:
                # Real healable triple
                x1, y1, _ = step_henon(x_prev, y_prev, rng.randrange(256))
                _, _, s_next = step_henon(x1, y1, rng.randrange(256))
            else:
                s_next = rng.getrandbits(64)

            py_res = heal_single_packet_loss(x_prev, y_prev, s_next)

            xp = np.uint64(x_prev)
            yp = np.uint64(y_prev)
            sn = np.uint64(s_next)
            x_n_lib = ONE - A_U * xp * xp + yp
            y_n = B_U * xp
            x_c = x_n_lib + cands
            y_nc = B_U * x_c
            x_nl = ONE - A_U * x_c * x_c + y_n
            z = y_nc * PHI_U
            mask = (z << S17) | (z >> S47)
            rx = sn ^ mask
            delta = rx - x_nl
            hits = np.flatnonzero(delta <= np.uint64(255))
            if len(hits) == 1:
                idx = int(hits[0])
                np_res = (idx, int(delta[idx]))
                py_pair = (py_res[0], py_res[1]) if py_res is not None else None
            else:
                np_res = None
                py_pair = py_res
            if np_res == py_pair:
                exact += 1
    return {"trials": n_trials, "exact_matches": exact, "all_match": exact == n_trials}


def run_large_random_sampling(n_outer: int = 1_000_000, batch_outer: int = 4096) -> dict[str, Any]:
    """Run N_outer * 256 = 256,000,000 random candidate evaluations."""
    rng_np = np.random.default_rng(20261201)
    cands = np.arange(256, dtype=np.uint64)[None, :]  # (1, 256)
    A_U = np.uint64(A)
    B_U = np.uint64(B)
    PHI_U = np.uint64(PHI64)
    ONE = np.uint64(1)
    S17 = np.uint64(17)
    S47 = np.uint64(47)

    hits_56 = 0  # delta <= 255 (56-bit filter)
    hits_40 = 0  # delta < 2^24 (40-bit filter -> p = 2^-40)
    hits_32 = 0  # delta < 2^32 (32-bit filter -> p = 2^-32)
    hits_24 = 0  # delta < 2^40 (24-bit filter -> p = 2^-24)
    hits_16 = 0  # delta < 2^48 (16-bit filter -> p = 2^-16)
    hits_8 = 0   # delta < 2^56 (8-bit throughput margin -> p = 2^-8)
    outer_accept_56 = 0
    outer_collision_56 = 0

    t0 = time.perf_counter()
    with np.errstate(over="ignore"):
        done = 0
        while done < n_outer:
            b = min(batch_outer, n_outer - done)
            xp = rng_np.integers(0, 1 << 64, size=(b, 1), dtype=np.uint64)
            yp = rng_np.integers(0, 1 << 64, size=(b, 1), dtype=np.uint64)
            sn = rng_np.integers(0, 1 << 64, size=(b, 1), dtype=np.uint64)

            x_n_lib = ONE - A_U * xp * xp + yp
            y_n = B_U * xp
            x_c = x_n_lib + cands
            y_nc = B_U * x_c
            x_nl = ONE - A_U * x_c * x_c + y_n
            z = y_nc * PHI_U
            mask = (z << S17) | (z >> S47)
            rx = sn ^ mask
            delta = rx - x_nl

            h56_mat = delta <= np.uint64(255)
            row_sums = h56_mat.sum(axis=1)
            hits_56 += int(row_sums.sum())
            outer_accept_56 += int(np.count_nonzero(row_sums == 1))
            outer_collision_56 += int(np.count_nonzero(row_sums >= 2))

            hits_40 += int(np.count_nonzero(delta < np.uint64(1 << 24)))
            hits_32 += int(np.count_nonzero(delta < np.uint64(1 << 32)))
            hits_24 += int(np.count_nonzero(delta < np.uint64(1 << 40)))
            hits_16 += int(np.count_nonzero(delta < np.uint64(1 << 48)))
            hits_8 += int(np.count_nonzero(delta < np.uint64(1 << 56)))
            done += b

    dt = time.perf_counter() - t0
    total_cands = n_outer * 256

    def _summarize_level(bits_filtered: int, hits: int) -> dict[str, Any]:
        expected_p = 2.0 ** (-bits_filtered)
        ci = wilson_ci(hits, total_cands) if hits > 0 else (0.0, clopper_pearson_upper_zero(total_cands))
        return {
            "filter_bits": bits_filtered,
            "expected_p": expected_p,
            "expected_hits": total_cands * expected_p,
            "observed_hits": hits,
            "observed_rate": hits / total_cands,
            "ci95_or_upper": list(ci),
            "consistent_with_uniform": ci[0] <= expected_p <= ci[1],
        }

    return {
        "n_outer_trials": n_outer,
        "total_candidate_evaluations": total_cands,
        "elapsed_seconds": dt,
        "candidates_per_sec": total_cands / dt,
        "outer_heal_accept_count": outer_accept_56,
        "outer_heal_collision_count": outer_collision_56,
        "outer_cp95_upper_bound_if_zero": clopper_pearson_upper_zero(n_outer) if outer_accept_56 == 0 else None,
        "candidate_cp95_upper_bound_if_zero": clopper_pearson_upper_zero(total_cands) if hits_56 == 0 else None,
        "levels": {
            "56bit_resilient_target": _summarize_level(56, hits_56),
            "40bit_threshold": _summarize_level(40, hits_40),
            "32bit_threshold": _summarize_level(32, hits_32),
            "24bit_threshold": _summarize_level(24, hits_24),
            "16bit_threshold": _summarize_level(16, hits_16),
            "8bit_throughput_margin": _summarize_level(8, hits_8),
        },
        "statistical_power_note": (
            f"With {total_cands:,} candidate checks, events at p=2^-56 (~1.39e-17) have expected count "
            f"{total_cands * (2**-56):.3e} and CANNOT be directly observed. Observing 0 hits sets a 95% upper bound "
            f"p <= {clopper_pearson_upper_zero(total_cands):.3e} (~2^{math.log2(clopper_pearson_upper_zero(total_cands)):.2f}), "
            "while 8/16/24-bit marginal checks directly verify uniformity of the residual distribution."
        ),
    }


def test_structural_edge_cases(trials_per_case: int = 50_000) -> dict[str, Any]:
    """Test non-random / structural conditions for unexpected false-accepts or collisions."""
    rng = deterministic_rng("e4_edge_cases")

    # 1. Valid packet stream -> 1-bit flip in sinton_next
    flip_accepts = 0
    for _ in range(trials_per_case):
        x0, y0 = rng.getrandbits(64), rng.getrandbits(64)
        x1, y1, _ = step_henon(x0, y0, rng.randrange(256))
        _, _, s2 = step_henon(x1, y1, rng.randrange(256))
        s2_bad = s2 ^ (1 << rng.randrange(64))
        if heal_single_packet_loss(x0, y0, s2_bad) is not None:
            flip_accepts += 1

    # 2. 2-packet drop spoofed as seq=n+1 (s3 fed instead of s2)
    drop2_accepts = 0
    for _ in range(trials_per_case):
        x0, y0 = rng.getrandbits(64), rng.getrandbits(64)
        x1, y1, _ = step_henon(x0, y0, rng.randrange(256))
        x2, y2, _ = step_henon(x1, y1, rng.randrange(256))
        _, _, s3 = step_henon(x2, y2, rng.randrange(256))
        if heal_single_packet_loss(x0, y0, s3) is not None:
            drop2_accepts += 1

    # 3. Legitimate 1-packet drops: check if genuine collisions ever suppress valid heal
    legit_success = 0
    legit_collision = 0
    for _ in range(trials_per_case):
        x0, y0 = rng.getrandbits(64), rng.getrandbits(64)
        b1, b2 = rng.randrange(256), rng.randrange(256)
        x1, y1, _ = step_henon(x0, y0, b1)
        _, _, s2 = step_henon(x1, y1, b2)
        res = heal_single_packet_loss(x0, y0, s2)
        if res is not None and res[0] == b1 and res[1] == b2:
            legit_success += 1
        elif res is None:
            legit_collision += 1

    return {
        "trials_per_case": trials_per_case,
        "bitflip_on_s2_accepts": flip_accepts,
        "two_drop_s3_spoofed_accepts": drop2_accepts,
        "legit_1drop_exact_heal": legit_success,
        "legit_1drop_collision_rejected": legit_collision,
    }


def main() -> None:
    payload = {
        "experiment": "E4_False_Positive_Heal",
        "vectorized_equivalence": verify_vectorized_equivalence(5000),
        "random_sampling": run_large_random_sampling(1_000_000),
        "structural_edge_cases": test_structural_edge_cases(50_000),
    }
    path = save_json("e4_results.json", payload)
    print(f"Saved E4 results -> {path}")


if __name__ == "__main__":
    main()
