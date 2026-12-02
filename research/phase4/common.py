"""Common utilities for BARN Phase 4 isolated research experiments.

Read-only consumer of barn.core / barn.session / barn.wire.
Does not modify any production BARN v1.1 files.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import random
import tracemalloc
from pathlib import Path

from barn.core import (
    A,
    B,
    CHUNK56_LEN,
    DATA_PACKET_LEN,
    END_OF_TRANSMISSION,
    HANDSHAKE_LEN,
    MASK56,
    MASK64,
    MOD,
    MODE_RESILIENT,
    MODE_THROUGHPUT,
    PHI64,
    ROT_BITS,
    derive_session_seeds,
    heal_single_packet_loss,
    hmac_sha256,
    project_sinton,
    recover_state_x,
    rotl64,
    step_henon,
    x25519_generate_keypair,
    x25519_scalarmult,
)
from barn.session import BarnSession
from barn.wire import (
    is_eot,
    pack_chunk_56,
    pack_data,
    pack_handshake,
    unpack_chunk_56,
    unpack_data,
    unpack_handshake,
)

PHASE4_DIR = Path(__file__).resolve().parent
RESULTS_DIR = PHASE4_DIR / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


def deterministic_seeds(count: int, domain_tag: bytes) -> list[tuple[int, int]]:
    """Generate reproducible (x0, y0) 64-bit seed pairs via SHA-256."""
    seeds = []
    for idx in range(count):
        h = hashlib.sha256(domain_tag + idx.to_bytes(4, "big")).digest()
        x0 = int.from_bytes(h[0:8], "big")
        y0 = int.from_bytes(h[8:16], "big")
        seeds.append((x0, y0))
    return seeds


def deterministic_rng(tag: str) -> random.Random:
    seed_int = int.from_bytes(hashlib.sha256(tag.encode("utf-8")).digest()[:8], "big")
    return random.Random(seed_int)


def wilson_ci(successes: int, trials: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """95% Wilson score confidence interval for a binomial proportion."""
    if trials <= 0:
        return (0.0, 1.0)
    p = successes / trials
    z2 = z * z
    denom = 1.0 + z2 / trials
    center = (p + z2 / (2.0 * trials)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * trials)) / trials)) / denom
    return (max(0.0, center - margin), min(1.0, center + margin))


def clopper_pearson_upper_zero(trials: int, alpha: float = 0.05) -> float:
    """Exact 1-sided (1-alpha) upper confidence bound when 0 successes observed."""
    if trials <= 0:
        return 1.0
    return 1.0 - (alpha ** (1.0 / trials))


def holm_bonferroni(p_values: list[float]) -> list[float]:
    """Return Holm-Bonferroni adjusted p-values preserving original order."""
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda t: t[1])
    adjusted = [0.0] * m
    running_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        val = min(1.0, p * (m - rank))
        if val > running_max:
            running_max = val
        adjusted[orig_idx] = running_max
    return adjusted


def measure_peak_memory(fn, *args, **kwargs):
    """Run fn and return (result, current_bytes, peak_bytes) via tracemalloc."""
    was_tracing = tracemalloc.is_tracing()
    if not was_tracing:
        tracemalloc.start()
    else:
        tracemalloc.reset_peak()
    try:
        res = fn(*args, **kwargs)
        cur, peak = tracemalloc.get_traced_memory()
    finally:
        if not was_tracing:
            tracemalloc.stop()
    return res, cur, peak


def save_json(filename: str, payload: dict) -> Path:
    path = RESULTS_DIR / filename
    with path.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=False)
    return path
