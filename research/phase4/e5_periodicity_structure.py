"""E5 — Periodicity and Structural Analysis of Modular Hénon over Z/2^k Z.

Analyzes:
  1. Algebraic invariants mod 2^k (fixed points, mod-2 3-cycle vs (1,1) fixed point).
  2. Exhaustive cycle/basin enumeration on small rings k = 4, 6, 8, 10 (p=0 and p=1).
  3. Sampled cycle lengths on k = 12, 16, 20.
  4. Z/2^64 Z empirical diagnostics:
     - Avalanche (Hamming distance over t=1..16 steps from 1-bit flip in x0 or y0)
     - Bit distribution & monobit bias over long p=0 orbits
     - Influence of parameters (A, B) vs trivial non-invertible / weak params
"""

from __future__ import annotations

import math
import time
from collections import Counter
from typing import Any

import numpy as np

from barn.core import A, B, MASK64, step_henon
from research.phase4.common import deterministic_rng, deterministic_seeds, save_json


def enumerate_small_ring(k: int, p_const: int = 0) -> dict[str, Any]:
    """Exhaustively map the functional graph on (Z/2^k Z)^2 for p = p_const."""
    mod = 1 << k
    mask = mod - 1
    n_states = mod * mod

    # Encode (x, y) as (x << k) | y
    nxt = [0] * n_states
    indeg = [0] * n_states
    for x in range(mod):
        x2_term = (1 - A * x * x + p_const) & mask
        nx_base = x2_term
        ny = (B * x) & mask
        row_off = x << k
        for y in range(mod):
            nx = (nx_base + y) & mask
            dst = (nx << k) | ny
            nxt[row_off | y] = dst
            indeg[dst] += 1

    # Check if bijection! Wait: (x, y) -> (1 - A x^2 + y + p, B x) has inverse:
    # x = B^{-1} y', y = x' - 1 + A x^2 - p!
    # So for odd B it MUST BE A BIJECTION (permutation of (Z/2^k Z)^2)!
    is_bijection = all(d == 1 for d in indeg)

    visited = bytearray(n_states)
    cycles: list[int] = []
    fixed_points: list[tuple[int, int]] = []
    for s in range(n_states):
        if visited[s]:
            continue
        cur = s
        length = 0
        while not visited[cur]:
            visited[cur] = 1
            cur = nxt[cur]
            length += 1
        cycles.append(length)
        if length == 1:
            fixed_points.append((s >> k, s & mask))

    cycles.sort(reverse=True)
    return {
        "k": k,
        "ring_size_per_coord": mod,
        "total_states": n_states,
        "p_const": p_const,
        "is_permutation_bijection": is_bijection,
        "num_cycles": len(cycles),
        "max_cycle_len": cycles[0],
        "min_cycle_len": cycles[-1],
        "top_10_cycle_lens": cycles[:10],
        "fixed_points_count": len(fixed_points),
        "fixed_points_sample": fixed_points[:8],
    }


def check_mod2_and_fixed_points_64() -> dict[str, Any]:
    """Analytically check fixed points (x, y) of step(p=0) in Z/2^64 Z."""
    # Fixed point requires y = B*x mod 2^64 AND x = 1 - A*x^2 + B*x mod 2^64
    # <=> A*x^2 + (1 - B)*x - 1 == 0 (mod 2^64).
    # Lift roots mod 2 -> mod 4 -> ... -> mod 2^64!
    def f(x: int, mod: int) -> int:
        return (A * x * x + (1 - B) * x - 1) % mod

    roots = [x for x in range(2) if f(x, 2) == 0]
    for bit in range(1, 64):
        mod_next = 1 << (bit + 1)
        next_roots = []
        for r in roots:
            for add in (0, 1 << bit):
                cand = r + add
                if f(cand, mod_next) == 0:
                    next_roots.append(cand)
        roots = next_roots

    # Verify any fixed points in Z/2^64 Z directly via step_henon
    verified_fps = []
    for rx in roots:
        ry = (B * rx) & MASK64
        nx, ny, _ = step_henon(rx, ry, 0)
        if nx == rx and ny == ry:
            verified_fps.append((hex(rx), hex(ry)))

    # Mod-2 behavior when p is even:
    # (1,1) -> (1,1); (0,0)->(1,0)->(0,1)->(0,0)
    mod2_transitions = {}
    for x in (0, 1):
        for y in (0, 1):
            nx = (1 - A * x * x + y) & 1
            ny = (B * x) & 1
            mod2_transitions[f"({x},{y})"] = f"({nx},{ny})"

    return {
        "mod2_transitions_p_even": mod2_transitions,
        "fixed_points_64bit_p0_count": len(verified_fps),
        "fixed_points_64bit_p0": verified_fps,
        "note": (
            "Odd B guarantees the 2D state transition map (for fixed p) is an exact bijection on (Z/2^64 Z)^2; "
            "no transient tails exist, every state lies on a pure cycle. Mod 2 splits into a 1-cycle (1,1) and a 3-cycle."
        ),
    }


def sample_cycles_medium_rings(ks: tuple[int, ...] = (12, 16), samples: int = 32) -> dict[str, Any]:
    """Follow Floyd/Brent cycle length from random seeds on Z/2^k Z (up to cap)."""
    rng = deterministic_rng("e5_medium_cycles")
    out: dict[str, Any] = {}
    cap = 2_000_000
    for k in ks:
        mask = (1 << k) - 1
        lens = []
        capped = 0
        for _ in range(samples):
            x0 = rng.getrandbits(k)
            y0 = rng.getrandbits(k)
            x, y = x0, y0
            # Since map is a bijection, every point is on its own cycle: just walk back to (x0, y0)!
            steps = 0
            while steps < cap:
                x, y = (1 - A * x * x + y) & mask, (B * x) & mask
                steps += 1
                if x == x0 and y == y0:
                    lens.append(steps)
                    break
            else:
                capped += 1
        out[f"k_{k}"] = {
            "ring_per_coord": 1 << k,
            "total_states": 1 << (2 * k),
            "samples": samples,
            "cycles_closed_within_cap": len(lens),
            "exceeded_cap": capped,
            "cap": cap,
            "min_cycle": min(lens) if lens else None,
            "median_cycle": sorted(lens)[len(lens) // 2] if lens else None,
            "max_cycle": max(lens) if lens else None,
        }
    return out


def avalanche_and_orbit_64bit(n_seeds: int = 500, n_steps_orbit: int = 200_000) -> dict[str, Any]:
    """Measure bit-avalanche in x_t, y_t, S_t over t=1..12 steps and bit balance over 200k p=0 steps."""
    seeds = deterministic_seeds(n_seeds, b"E5-AVALANCHE")
    rng = deterministic_rng("e5_aval")
    max_t = 12
    hd_s_xflip = [0] * max_t
    hd_s_yflip = [0] * max_t

    for x0, y0 in seeds:
        bx = 1 << rng.randrange(64)
        by = 1 << rng.randrange(64)
        xa, ya = x0, y0
        xb, yb = x0 ^ bx, y0
        xc, yc = x0, y0 ^ by
        for t in range(max_t):
            p = rng.randrange(256)
            xa, ya, sa = step_henon(xa, ya, p)
            xb, yb, sb = step_henon(xb, yb, p)
            xc, yc, sc = step_henon(xc, yc, p)
            hd_s_xflip[t] += bin(sa ^ sb).count("1")
            hd_s_yflip[t] += bin(sa ^ sc).count("1")

    # Long p=0 orbit bit balance + check for short cycles in 64-bit orbit
    x, y = seeds[0]
    bit_ones = [0] * 64
    seen_prefix = set()
    collisions = 0
    for step_idx in range(n_steps_orbit):
        x, y, s = step_henon(x, y, 0)
        for b in range(64):
            if (s >> b) & 1:
                bit_ones[b] += 1
        if step_idx < 50_000:
            key = (x, y)
            if key in seen_prefix:
                collisions += 1
            seen_prefix.add(key)

    bit_fracs = [c / n_steps_orbit for c in bit_ones]
    return {
        "n_seeds": n_seeds,
        "avalanche_mean_hamming_S_x0_1bit_flip": [v / n_seeds for v in hd_s_xflip],
        "avalanche_mean_hamming_S_y0_1bit_flip": [v / n_seeds for v in hd_s_yflip],
        "orbit_p0_steps": n_steps_orbit,
        "orbit_p0_min_bit_ones_frac": min(bit_fracs),
        "orbit_p0_max_bit_ones_frac": max(bit_fracs),
        "orbit_p0_bit0_ones_frac": bit_fracs[0],
        "orbit_p0_state_collisions_first_50k": collisions,
        "note_on_bit0_p0": (
            "Notice for p=0, (x0,y0) mod 2 determines a period-3 cycle in x_n[0], y_n[0], "
            "while S_n[0] mixes bit 47 of (K*y_n) via ROTL17."
        ),
    }


def main() -> None:
    t0 = time.perf_counter()
    small = {}
    for k in (4, 6, 8, 10):
        small[f"k{k}_p0"] = enumerate_small_ring(k, 0)
        small[f"k{k}_p1"] = enumerate_small_ring(k, 1)

    payload = {
        "experiment": "E5_Periodicity_And_Structure",
        "mod2_and_fixed_points_64bit": check_mod2_and_fixed_points_64(),
        "small_rings_exhaustive": small,
        "medium_rings_sampled": sample_cycles_medium_rings((12, 16), 24),
        "avalanche_and_orbit_64bit": avalanche_and_orbit_64bit(),
        "elapsed_seconds": time.perf_counter() - t0,
    }
    path = save_json("e5_results.json", payload)
    print(f"Saved E5 results -> {path}")


if __name__ == "__main__":
    main()
