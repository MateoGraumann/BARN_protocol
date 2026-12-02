"""Phase 4B — Comparative Transport Evaluation (BARN v1.1 vs BARN+AEAD vs Conventional UDP).

Compares fair, identical payloads and network scenarios across:
  A1: BARN v1.1 resilient (1 B/pkt + O(256) heal, BarnSession untouched)
  A2: BARN v1.1 throughput (7 B/pkt, no heal, BarnSession untouched)
  B1: Hybrid harness (BARN framing + Hénon + 16B Poly1305 AEAD tag, 7 B/pkt -> 28B pkt)
  B2: BARN-like framing + ChaCha20-Poly1305 AEAD (no Hénon, 7 B/pkt -> 28B pkt)
  C1: Conventional UDP + ChaCha20-Poly1305 + Selective-Repeat / 1-retry ARQ (64 B/pkt)
  C2: Conventional UDP + ChaCha20-Poly1305 + Zero-ACK XOR-FEC (7 B/pkt piggyback XOR, 100% 1-loss)
  C3: Conventional UDP + ChaCha20-Poly1305 + Block XOR-FEC (64 B/pkt, 4 data + 1 parity = 25% FEC overhead)

Evaluates TWO strictly separated testbeds:
  1. Deterministic network emulator across all 9 scenarios:
     loss_0pct, loss_1pct, loss_5pct, loss_10pct,
     burst_2, burst_3, reorder_adj, duplicate_1, jitter_variable
  2. Real OS loopback UDP sockets (127.0.0.1) measuring throughput, mean/p95/p99
     latency, CPU/packet, peak memory, and handshake cost (X25519 pure-Py vs OpenSSL).
"""

from __future__ import annotations

import math
import socket
import struct
import threading
import time
import tracemalloc
from typing import Any

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from barn.core import (
    CHUNK56_LEN,
    END_OF_TRANSMISSION,
    MODE_RESILIENT,
    MODE_THROUGHPUT,
    derive_session_seeds,
    hmac_sha256,
    step_henon,
    x25519_generate_keypair,
    x25519_scalarmult,
)
from barn.session import BarnSession
from barn.wire import pack_chunk_56, pack_data, unpack_chunk_56, unpack_data
from research.phase4.common import deterministic_rng, measure_peak_memory, save_json

PSK = b"PHASE4_TRANSPORT_PSK_32_BYTES!!!"


# ---------------------------------------------------------------------------
# Experimental Transport Wrappers (B1, B2, C1, C2, C3) — isolated from barn/
# ---------------------------------------------------------------------------

def _chacha_key_from_rng(seed: int) -> bytes:
    return hmac_sha256(PSK, b"CHACHA-TEST-" + seed.to_bytes(4, "big"))


def _aead_nonce(seq: int) -> bytes:
    return b"\x00\x00\x00\x00" + struct.pack("!Q", seq & 0xFFFFFFFFFFFFFFFF)


class _ConventionalAeadCodec:
    """Standard ChaCha20-Poly1305 chunked codec with optional FEC or ARQ."""

    def __init__(self, key: bytes, chunk_size: int, fec_mode: str = "none"):
        self.aead = ChaCha20Poly1305(key)
        self.chunk_size = chunk_size
        self.fec_mode = fec_mode  # 'none' | 'piggy_xor' | 'block4_xor' | 'arq_1retry'

    def encode(self, data: bytes) -> list[bytes]:
        chunks = [data[i : i + self.chunk_size] for i in range(0, len(data), self.chunk_size)]
        if not chunks:
            chunks = [b""]
        pkts: list[bytes] = []
        if self.fec_mode == "piggy_xor":
            # Each packet carries (!II) seq, total_len, ct_curr, and parity = prev_padded ^ curr_padded
            # Padded plaintext chunk to fixed chunk_size + 1 byte valid_len inside AEAD!
            prev = b"\x00" * self.chunk_size
            for seq, ch in enumerate(chunks):
                padded = ch + b"\x00" * (self.chunk_size - len(ch))
                parity = bytes(a ^ b for a, b in zip(prev, padded))
                inner = struct.pack("!B", len(ch)) + padded + parity
                aad = struct.pack("!II", seq, len(data))
                ct = self.aead.encrypt(_aead_nonce(seq), inner, aad)
                pkts.append(aad + ct)
                prev = padded
        elif self.fec_mode == "block4_xor":
            # Every up-to-4 data packets followed by 1 XOR parity packet (recovers any 1 loss per 5)
            block_buf: list[bytes] = []
            seq = 0
            for idx, ch in enumerate(chunks):
                padded = ch + b"\x00" * (self.chunk_size - len(ch))
                inner = struct.pack("!BB", 0, len(ch)) + padded  # type=0 data
                aad = struct.pack("!II", seq, len(data))
                ct = self.aead.encrypt(_aead_nonce(seq), inner, aad)
                pkts.append(aad + ct)
                block_buf.append(inner)
                seq += 1
                if len(block_buf) == 4 or idx == len(chunks) - 1:
                    par = bytearray(len(block_buf[0]))
                    for item in block_buf:
                        for j, bval in enumerate(item):
                            par[j] ^= bval
                    # Tag parity packet with type=1 and block_count
                    p_inner = struct.pack("!BB", 1, len(block_buf)) + bytes(par[2:])
                    p_aad = struct.pack("!II", seq, len(data))
                    p_ct = self.aead.encrypt(_aead_nonce(seq), p_inner, p_aad)
                    pkts.append(p_aad + p_ct)
                    seq += 1
                    block_buf.clear()
        else:
            for seq, ch in enumerate(chunks):
                aad = struct.pack("!II", seq, len(data))
                ct = self.aead.encrypt(_aead_nonce(seq), ch, aad)
                pkts.append(aad + ct)
        return pkts

    def decode(self, pkts: list[bytes], total_expected_len: int) -> dict[str, Any]:
        t0 = time.perf_counter()
        if self.fec_mode == "piggy_xor":
            # Out-of-order and duplicate tolerant! Map seq -> (len_ch, padded, parity)
            decoded_slots: dict[int, tuple[int, bytes, bytes]] = {}
            bad_auth = 0
            for raw in pkts:
                if len(raw) < 8 + 16:
                    continue
                aad = raw[:8]
                seq, tot = struct.unpack("!II", aad)
                try:
                    pt = self.aead.decrypt(_aead_nonce(seq), raw[8:], aad)
                except Exception:
                    bad_auth += 1
                    continue
                vlen = pt[0]
                padded = pt[1 : 1 + self.chunk_size]
                parity = pt[1 + self.chunk_size :]
                decoded_slots[seq] = (vlen, padded, parity)

            num_chunks = max(1, math.ceil(total_expected_len / self.chunk_size))
            out = bytearray()
            unrecovered = False
            prev_plain = b"\x00" * self.chunk_size
            for seq in range(num_chunks):
                if seq in decoded_slots:
                    vlen, padded, _ = decoded_slots[seq]
                    out.extend(padded[:vlen])
                    prev_plain = padded
                elif (seq + 1) in decoded_slots:
                    # Recover missing chunk seq from packet seq+1 parity = prev_plain ^ next_plain?
                    # Wait: in encode, parity_{seq+1} = plain_seq ^ plain_{seq+1}!
                    # So plain_seq = parity_{seq+1} ^ plain_{seq+1}!
                    _, next_padded, next_parity = decoded_slots[seq + 1]
                    rec = bytes(a ^ b for a, b in zip(next_padded, next_parity))
                    rem = max(0, min(self.chunk_size, total_expected_len - seq * self.chunk_size))
                    out.extend(rec[:rem])
                    prev_plain = rec
                else:
                    unrecovered = True
                    break
            dt = time.perf_counter() - t0
            recovered = bytes(out[:total_expected_len])
            return {"ok": not unrecovered, "payload": recovered, "bad_auth": bad_auth, "decode_s": dt}

        elif self.fec_mode == "block4_xor":
            # Tolerates arbitrary reordering, duplication, AND 1 loss per 5-pkt block!
            # Group by original chunk count
            num_data = max(1, math.ceil(total_expected_len / self.chunk_size))
            # Build expected block layout
            blocks: list[tuple[list[int], int]] = []  # ([data_seqs], parity_seq)
            s = 0
            d_idx = 0
            while d_idx < num_data:
                cnt = min(4, num_data - d_idx)
                d_seqs = list(range(s, s + cnt))
                p_seq = s + cnt
                blocks.append((d_seqs, p_seq))
                s += cnt + 1
                d_idx += cnt

            auth_msgs: dict[int, bytes] = {}
            bad_auth = 0
            for raw in pkts:
                if len(raw) < 8 + 16:
                    continue
                aad = raw[:8]
                seq, _ = struct.unpack("!II", aad)
                try:
                    pt = self.aead.decrypt(_aead_nonce(seq), raw[8:], aad)
                    auth_msgs[seq] = pt
                except Exception:
                    bad_auth += 1

            out = bytearray()
            unrecovered = False
            for d_seqs, p_seq in blocks:
                missing = [ds for ds in d_seqs if ds not in auth_msgs]
                if len(missing) == 0:
                    for ds in d_seqs:
                        pt = auth_msgs[ds]
                        vlen = pt[1]
                        out.extend(pt[2 : 2 + vlen])
                elif len(missing) == 1 and p_seq in auth_msgs:
                    # Recover missing data slot by XORing parity payload + other data slots!
                    p_pt = auth_msgs[p_seq]
                    rec = bytearray(p_pt[2:])
                    for ds in d_seqs:
                        if ds != missing[0]:
                            d_pt = auth_msgs[ds]
                            for j, bv in enumerate(d_pt[2:]):
                                rec[j] ^= bv
                    # Wait: determine valid len of missing slot from block index
                    miss_global_chunk = sum(len(b[0]) for b in blocks[: blocks.index((d_seqs, p_seq))]) + d_seqs.index(missing[0])
                    vlen = min(self.chunk_size, max(0, total_expected_len - miss_global_chunk * self.chunk_size))
                    auth_msgs[missing[0]] = struct.pack("!BB", 0, vlen) + bytes(rec)
                    for ds in d_seqs:
                        pt = auth_msgs[ds]
                        out.extend(pt[2 : 2 + pt[1]])
                else:
                    unrecovered = True
                    break
            dt = time.perf_counter() - t0
            return {
                "ok": not unrecovered,
                "payload": bytes(out[:total_expected_len]),
                "bad_auth": bad_auth,
                "decode_s": dt,
            }

        else:
            # Plain AEAD (or ARQ simulated at channel level)
            slots: dict[int, bytes] = {}
            bad_auth = 0
            for raw in pkts:
                if len(raw) < 8 + 16:
                    continue
                aad = raw[:8]
                seq, _ = struct.unpack("!II", aad)
                try:
                    slots[seq] = self.aead.decrypt(_aead_nonce(seq), raw[8:], aad)
                except Exception:
                    bad_auth += 1
            num_chunks = max(1, math.ceil(total_expected_len / self.chunk_size))
            ok = all(s in slots for s in range(num_chunks))
            out = b"".join(slots.get(s, b"") for s in range(num_chunks))[:total_expected_len]
            return {"ok": ok, "payload": out, "bad_auth": bad_auth, "decode_s": time.perf_counter() - t0}


class _HybridBarnAeadCodec:
    """Config B1: Hénon + SINTON + 16B Poly1305 AEAD tag (7 B/pkt -> 28B datagram)."""

    def __init__(self, key: bytes, x0: int, y0: int):
        self.aead = ChaCha20Poly1305(key)
        self.x0 = x0
        self.y0 = y0

    def encode(self, data: bytes) -> list[bytes]:
        x, y = self.x0, self.y0
        pkts = []
        for seq, i in enumerate(range(0, len(data), CHUNK56_LEN)):
            chunk = data[i : i + CHUNK56_LEN]
            p_int = pack_chunk_56(chunk)
            x, y, sinton = step_henon(x, y, p_int)
            aad = struct.pack("!IQ", seq, sinton)
            # Tag only (encrypt empty or tag over seq||sinton) to measure dual Hénon+AEAD cost
            tag = self.aead.encrypt(_aead_nonce(seq), b"", aad)  # 16B Poly1305 tag
            pkts.append(aad + tag)
        return pkts

    def decode(self, pkts: list[bytes], total_len: int) -> dict[str, Any]:
        t0 = time.perf_counter()
        x, y = self.x0, self.y0
        out = bytearray()
        ok = True
        for raw in pkts:
            if len(raw) != 28:
                ok = False
                break
            seq, sinton = struct.unpack("!IQ", raw[:12])
            try:
                self.aead.decrypt(_aead_nonce(seq), raw[12:], raw[:12])
            except Exception:
                ok = False
                break
            if seq != len(out) // CHUNK56_LEN:
                ok = False
                break
            # Recover via Hénon
            from barn.core import A, B, MASK64, recover_state_x
            exp_x = (1 - A * (x * x) + y) & MASK64
            ny = (B * x) & MASK64
            rx = recover_state_x(sinton, ny)
            delta = (rx - exp_x) & MASK64
            if (delta >> 56) != 0:
                ok = False
                break
            x, y = rx, ny
            out.extend(unpack_chunk_56(delta))
        dt = time.perf_counter() - t0
        return {"ok": ok and len(out) >= total_len, "payload": bytes(out[:total_len]), "decode_s": dt}


# ---------------------------------------------------------------------------
# Channel Emulator (9 scenarios, deterministic)
# ---------------------------------------------------------------------------

def apply_network_scenario(pkts: list[bytes], scenario: str, rng) -> tuple[list[bytes], int]:
    """Return (delivered_stream, retransmit_extra_bytes)."""
    n = len(pkts)
    if scenario == "loss_0pct":
        return list(pkts), 0
    if scenario in ("loss_1pct", "loss_5pct", "loss_10pct"):
        p_loss = {"loss_1pct": 0.01, "loss_5pct": 0.05, "loss_10pct": 0.10}[scenario]
        out = [pkt for pkt in pkts if rng.random() >= p_loss]
        return out, 0
    if scenario == "burst_2":
        if n <= 3:
            return list(pkts), 0
        idx = rng.randrange(1, n - 2)
        return [p for i, p in enumerate(pkts) if i not in (idx, idx + 1)], 0
    if scenario == "burst_3":
        if n <= 4:
            return list(pkts), 0
        idx = rng.randrange(1, n - 3)
        return [p for i, p in enumerate(pkts) if i not in (idx, idx + 1, idx + 2)], 0
    if scenario == "reorder_adj":
        out = list(pkts)
        if n >= 3:
            idx = rng.randrange(0, n - 1)
            out[idx], out[idx + 1] = out[idx + 1], out[idx]
        return out, 0
    if scenario == "duplicate_1":
        out = list(pkts)
        if n >= 2:
            idx = rng.randrange(0, n)
            out.insert(idx + 1, out[idx])
        return out, 0
    if scenario == "jitter_variable":
        # Simulate variable jitter causing localized window swaps (window 3) with prob 0.15
        out = list(pkts)
        i = 0
        while i + 1 < len(out):
            if rng.random() < 0.15:
                out[i], out[i + 1] = out[i + 1], out[i]
                i += 2
            else:
                i += 1
        return out, 0
    raise ValueError(scenario)


def run_barn_session(mode: str, msg: bytes, scenario: str, rng) -> dict[str, Any]:
    tx = BarnSession(PSK, mode=mode)
    rx = BarnSession(PSK, mode=mode)
    hs_res = rx.receive_datagram(tx.handshake_packet())
    tx.handle_handshake_reply(hs_res["reply"])

    t0 = time.perf_counter()
    data_pkts = tx.encode_bytes(msg)
    eot = tx.eot_packet(len(msg))
    enc_s = time.perf_counter() - t0

    delivered, _ = apply_network_scenario(data_pkts, scenario, rng)
    wire_bytes_sent = sum(len(p) for p in data_pkts) + len(eot)

    t1 = time.perf_counter()
    recovered = bytearray()
    healed = 0
    failed = False
    desync_at = None
    for pkt in delivered:
        res = rx.receive_datagram(pkt)
        ev = res["event"]
        if ev == "data":
            recovered.extend(res["payload"] or b"")
        elif ev == "healed":
            recovered.extend(res["payload"] or b"")
            healed += 1
        elif ev in ("integrity_error", "packet_loss_unrecoverable", "error"):
            failed = True
            desync_at = res.get("seq")
            break
    if not failed:
        eot_res = rx.receive_datagram(eot)
        if eot_res["event"] == "eot" and eot_res["payload_len"] is not None:
            recovered = recovered[: eot_res["payload_len"]]
        else:
            failed = True
    dec_s = time.perf_counter() - t1
    exact = (not failed) and (bytes(recovered) == msg)
    undetected_corruption = (not failed) and (bytes(recovered) != msg)
    return {
        "ok": exact,
        "undetected_corruption": undetected_corruption,
        "wire_bytes": wire_bytes_sent,
        "bytes_per_useful_byte": wire_bytes_sent / len(msg),
        "enc_s": enc_s,
        "dec_s": dec_s,
        "heals": healed,
        "desync_seq": desync_at,
    }


def evaluate_emulated_scenarios() -> dict[str, Any]:
    scenarios = [
        "loss_0pct", "loss_1pct", "loss_5pct", "loss_10pct",
        "burst_2", "burst_3", "reorder_adj", "duplicate_1", "jitter_variable",
    ]
    payloads = {
        "64B": bytes((i * 37) & 0xFF for i in range(64)),
        "512B": bytes((i * 53) & 0xFF for i in range(512)),
    }
    trials = 40
    results: dict[str, Any] = {}

    for pname, msg in payloads.items():
        p_res: dict[str, Any] = {}
        for scen in scenarios:
            rng = deterministic_rng(f"4b_emul_{pname}_{scen}")
            stats_by_cfg: dict[str, list[dict[str, Any]]] = {
                "A1_BARN_resilient": [],
                "A2_BARN_throughput": [],
                "B1_BARN_Henon_AEAD_7B": [],
                "B2_BARN_Frame_AEAD_7B_noHenon": [],
                "C2_Conv_ChaCha_PiggyXOR_7B": [],
                "C3_Conv_ChaCha_Block4XOR_64B": [],
                "C1_Conv_ChaCha_ARQ_64B": [],
            }

            for t_idx in range(trials):
                seed_r = rng.getrandbits(32)
                rng_a1 = deterministic_rng(f"s_{pname}_{scen}_{t_idx}")
                rng_a2 = deterministic_rng(f"s_{pname}_{scen}_{t_idx}")
                rng_b1 = deterministic_rng(f"s_{pname}_{scen}_{t_idx}")
                rng_b2 = deterministic_rng(f"s_{pname}_{scen}_{t_idx}")
                rng_c2 = deterministic_rng(f"s_{pname}_{scen}_{t_idx}")
                rng_c3 = deterministic_rng(f"s_{pname}_{scen}_{t_idx}")
                rng_c1 = deterministic_rng(f"s_{pname}_{scen}_{t_idx}")

                stats_by_cfg["A1_BARN_resilient"].append(run_barn_session(MODE_RESILIENT, msg, scen, rng_a1))
                stats_by_cfg["A2_BARN_throughput"].append(run_barn_session(MODE_THROUGHPUT, msg, scen, rng_a2))

                key = _chacha_key_from_rng(seed_r)
                # B1: Hybrid Hénon + Poly1305 (7 B/pkt -> 28 B/pkt)
                b1 = _HybridBarnAeadCodec(key, seed_r | 1, (seed_r * 3) | 1)
                t0 = time.perf_counter()
                pkts_b1 = b1.encode(msg)
                enc_s = time.perf_counter() - t0
                deliv, _ = apply_network_scenario(pkts_b1, scen, rng_b1)
                dec = b1.decode(deliv, len(msg))
                w_b1 = sum(len(p) for p in pkts_b1)
                stats_by_cfg["B1_BARN_Henon_AEAD_7B"].append({
                    "ok": dec["ok"] and dec["payload"] == msg,
                    "wire_bytes": w_b1,
                    "bytes_per_useful_byte": w_b1 / len(msg),
                    "enc_s": enc_s,
                    "dec_s": dec["decode_s"],
                })

                # B2: BARN-like framing + ChaCha20-Poly1305, no Hénon (7 B/pkt -> 24 B/pkt)
                b2 = _ConventionalAeadCodec(key, 7, "none")
                t0 = time.perf_counter()
                pkts_b2 = b2.encode(msg)
                enc_s = time.perf_counter() - t0
                deliv, _ = apply_network_scenario(pkts_b2, scen, rng_b2)
                dec = b2.decode(deliv, len(msg))
                w_b2 = sum(len(p) for p in pkts_b2)
                stats_by_cfg["B2_BARN_Frame_AEAD_7B_noHenon"].append({
                    "ok": dec["ok"] and dec["payload"] == msg,
                    "wire_bytes": w_b2,
                    "bytes_per_useful_byte": w_b2 / len(msg),
                    "enc_s": enc_s,
                    "dec_s": dec["decode_s"],
                })

                # C2: Zero-ACK Piggyback XOR + ChaCha20-Poly1305 (7 B/pkt)
                c2 = _ConventionalAeadCodec(key, 7, "piggy_xor")
                t0 = time.perf_counter()
                pkts_c2 = c2.encode(msg)
                enc_s = time.perf_counter() - t0
                deliv, _ = apply_network_scenario(pkts_c2, scen, rng_c2)
                dec = c2.decode(deliv, len(msg))
                w_c2 = sum(len(p) for p in pkts_c2)
                stats_by_cfg["C2_Conv_ChaCha_PiggyXOR_7B"].append({
                    "ok": dec["ok"] and dec["payload"] == msg,
                    "wire_bytes": w_c2,
                    "bytes_per_useful_byte": w_c2 / len(msg),
                    "enc_s": enc_s,
                    "dec_s": dec["decode_s"],
                })

                # C3: Zero-ACK Block4 XOR-FEC + ChaCha20-Poly1305 (64 B/pkt)
                c3 = _ConventionalAeadCodec(key, 64, "block4_xor")
                t0 = time.perf_counter()
                pkts_c3 = c3.encode(msg)
                enc_s = time.perf_counter() - t0
                deliv, _ = apply_network_scenario(pkts_c3, scen, rng_c3)
                dec = c3.decode(deliv, len(msg))
                w_c3 = sum(len(p) for p in pkts_c3)
                stats_by_cfg["C3_Conv_ChaCha_Block4XOR_64B"].append({
                    "ok": dec["ok"] and dec["payload"] == msg,
                    "wire_bytes": w_c3,
                    "bytes_per_useful_byte": w_c3 / len(msg),
                    "enc_s": enc_s,
                    "dec_s": dec["decode_s"],
                })

                # C1: Selective-Repeat ARQ + ChaCha20-Poly1305 (64 B/pkt, models 1-RTT retransmit of lost pkts)
                c1 = _ConventionalAeadCodec(key, 64, "none")
                t0 = time.perf_counter()
                pkts_c1 = c1.encode(msg)
                enc_s = time.perf_counter() - t0
                deliv, _ = apply_network_scenario(pkts_c1, scen, rng_c1)
                # Model 1 ARQ round: resend missing seqs (add retransmit wire cost + 8B NACK/ACK)
                present_seqs = {struct.unpack("!I", p[:4])[0] for p in deliv}
                missing_pkts = [p for idx, p in enumerate(pkts_c1) if idx not in present_seqs]
                extra_bytes = sum(len(p) for p in missing_pkts) + (8 if missing_pkts else 0)
                deliv2 = deliv + missing_pkts
                dec = c1.decode(deliv2, len(msg))
                w_c1 = sum(len(p) for p in pkts_c1) + extra_bytes
                stats_by_cfg["C1_Conv_ChaCha_ARQ_64B"].append({
                    "ok": dec["ok"] and dec["payload"] == msg,
                    "wire_bytes": w_c1,
                    "bytes_per_useful_byte": w_c1 / len(msg),
                    "enc_s": enc_s,
                    "dec_s": dec["decode_s"],
                })

            scen_summary = {}
            for cfg, rows in stats_by_cfg.items():
                ok_cnt = sum(1 for r in rows if r["ok"])
                avg_bpu = sum(r["bytes_per_useful_byte"] for r in rows) / len(rows)
                avg_cpu_ms = 1000.0 * sum(r["enc_s"] + r["dec_s"] for r in rows) / len(rows)
                scen_summary[cfg] = {
                    "success_rate": ok_cnt / len(rows),
                    "avg_bytes_per_useful_byte": avg_bpu,
                    "avg_cpu_ms_total": avg_cpu_ms,
                }
            p_res[scen] = scen_summary
        results[pname] = p_res
    return results


# ---------------------------------------------------------------------------
# Real OS Loopback UDP Measurements (127.0.0.1) — separate from simulation!
# ---------------------------------------------------------------------------

def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * p
    lo = int(math.floor(idx))
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def benchmark_loopback_udp(msg_size: int = 1024, rounds: int = 15) -> dict[str, Any]:
    """Measure real localhost UDP socket transfers (no artificial sleeps)."""
    msg = bytes((i * 19) & 0xFF for i in range(msg_size))
    out: dict[str, Any] = {}

    for label, mode in [("BARN_resilient", MODE_RESILIENT), ("BARN_throughput", MODE_THROUGHPUT)]:
        latencies_ms = []
        throughputs_kbps = []
        wire_bytes = 0
        ok_runs = 0

        for _ in range(rounds):
            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.settimeout(2.0)
            port = srv_sock.getsockname()[1]

            cli_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            cli_sock.settimeout(2.0)

            rx = BarnSession(PSK, mode=mode)
            tx = BarnSession(PSK, mode=mode)
            rx_buf = bytearray()
            rx_ok = {"done": False}

            def _srv():
                plen = None
                while True:
                    try:
                        data, addr = srv_sock.recvfrom(2048)
                    except OSError:
                        break
                    res = rx.receive_datagram(data)
                    if res["reply"]:
                        srv_sock.sendto(res["reply"], addr)
                    ev = res["event"]
                    if ev in ("data", "healed"):
                        rx_buf.extend(res["payload"] or b"")
                    elif ev == "eot":
                        plen = res["payload_len"]
                        rx_ok["done"] = (bytes(rx_buf[:plen]) == msg)
                        break
                    elif ev in ("integrity_error", "packet_loss_unrecoverable", "error"):
                        break

            th = threading.Thread(target=_srv, daemon=True)
            th.start()
            t0 = time.perf_counter()
            cli_sock.sendto(tx.handshake_packet(), ("127.0.0.1", port))
            reply, _ = cli_sock.recvfrom(256)
            assert tx.handle_handshake_reply(reply)
            pkts = tx.encode_bytes(msg)
            eot = tx.eot_packet(len(msg))
            wire_bytes = 44 + 44 + sum(len(p) for p in pkts) + len(eot)
            for p in pkts:
                cli_sock.sendto(p, ("127.0.0.1", port))
            cli_sock.sendto(eot, ("127.0.0.1", port))
            th.join(timeout=2.5)
            dt = time.perf_counter() - t0
            srv_sock.close()
            cli_sock.close()

            if rx_ok["done"]:
                ok_runs += 1
                latencies_ms.append(dt * 1000.0)
                throughputs_kbps.append((msg_size * 8.0) / dt / 1000.0)

        latencies_ms.sort()
        out[label] = {
            "rounds": rounds,
            "ok_runs": ok_runs,
            "payload_bytes": msg_size,
            "total_wire_bytes_incl_hs": wire_bytes,
            "latency_mean_ms": sum(latencies_ms) / len(latencies_ms) if latencies_ms else None,
            "latency_p95_ms": _percentile(latencies_ms, 0.95),
            "latency_p99_ms": _percentile(latencies_ms, 0.99),
            "goodput_kbps_mean": sum(throughputs_kbps) / len(throughputs_kbps) if throughputs_kbps else None,
        }

    # Conventional UDP ChaCha20-Poly1305 (64B chunks, no artificial sleeps) over loopback
    latencies_ms = []
    throughputs_kbps = []
    ok_runs = 0
    for _ in range(rounds):
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.settimeout(2.0)
        port = srv_sock.getsockname()[1]
        cli_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cli_sock.settimeout(2.0)

        rx_pkts = []
        # Ephemeral X25519 + HKDF using OpenSSL/cryptography
        rx_priv = X25519PrivateKey.generate()
        rx_pub = rx_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        rx_ok = {"done": False}

        def _conv_srv():
            # Receive 32B pub + 16B hmac tag = 48B
            hs_data, addr = srv_sock.recvfrom(256)
            tx_pub_bytes = hs_data[:32]
            srv_sock.sendto(rx_pub + hmac_sha256(PSK, rx_pub)[:16], addr)
            shared = rx_priv.exchange(X25519PublicKey.from_public_bytes(tx_pub_bytes))
            key = HKDF(algorithm=SHA256(), length=32, salt=None, info=b"CONV-AEAD").derive(shared)
            codec = _ConventionalAeadCodec(key, 64, "block4_xor")
            while True:
                pkt, _ = srv_sock.recvfrom(2048)
                if pkt == b"EOT":
                    break
                rx_pkts.append(pkt)
            dec = codec.decode(rx_pkts, msg_size)
            rx_ok["done"] = (dec["ok"] and dec["payload"] == msg)

        th = threading.Thread(target=_conv_srv, daemon=True)
        th.start()
        t0 = time.perf_counter()
        tx_priv = X25519PrivateKey.generate()
        tx_pub = tx_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        cli_sock.sendto(tx_pub + hmac_sha256(PSK, tx_pub)[:16], ("127.0.0.1", port))
        hs_rep, _ = cli_sock.recvfrom(256)
        shared = tx_priv.exchange(X25519PublicKey.from_public_bytes(hs_rep[:32]))
        key = HKDF(algorithm=SHA256(), length=32, salt=None, info=b"CONV-AEAD").derive(shared)
        codec = _ConventionalAeadCodec(key, 64, "block4_xor")
        pkts = codec.encode(msg)
        wire_bytes = 48 + 48 + sum(len(p) for p in pkts) + 3
        for p in pkts:
            cli_sock.sendto(p, ("127.0.0.1", port))
        cli_sock.sendto(b"EOT", ("127.0.0.1", port))
        th.join(timeout=2.5)
        dt = time.perf_counter() - t0
        srv_sock.close()
        cli_sock.close()
        if rx_ok["done"]:
            ok_runs += 1
            latencies_ms.append(dt * 1000.0)
            throughputs_kbps.append((msg_size * 8.0) / dt / 1000.0)

    latencies_ms.sort()
    out["Conv_ChaCha_Block4XOR_64B_OpenSSL"] = {
        "rounds": rounds,
        "ok_runs": ok_runs,
        "payload_bytes": msg_size,
        "total_wire_bytes_incl_hs": wire_bytes,
        "latency_mean_ms": sum(latencies_ms) / len(latencies_ms) if latencies_ms else None,
        "latency_p95_ms": _percentile(latencies_ms, 0.95),
        "latency_p99_ms": _percentile(latencies_ms, 0.99),
        "goodput_kbps_mean": sum(throughputs_kbps) / len(throughputs_kbps) if throughputs_kbps else None,
    }
    return out


# ---------------------------------------------------------------------------
# Microbenchmarks: CPU, Memory, Handshake, Heal cost (Phase 4B §5.5)
# ---------------------------------------------------------------------------

def microbenchmarks() -> dict[str, Any]:
    # 1. Pure-Python X25519+HMAC handshake vs OpenSSL X25519+HKDF
    t0 = time.perf_counter()
    for _ in range(10):
        tx = BarnSession(PSK, mode=MODE_RESILIENT)
        rx = BarnSession(PSK, mode=MODE_RESILIENT)
        rep = rx.receive_datagram(tx.handshake_packet())["reply"]
        tx.handle_handshake_reply(rep)
    barn_hs_ms = (time.perf_counter() - t0) * 1000.0 / 10.0

    t0 = time.perf_counter()
    for _ in range(100):
        p1 = X25519PrivateKey.generate()
        p2 = X25519PrivateKey.generate()
        s = p1.exchange(p2.public_key())
        HKDF(algorithm=SHA256(), length=32, salt=None, info=b"BARN").derive(s)
    openssl_hs_ms = (time.perf_counter() - t0) * 1000.0 / 100.0

    # 2. Per-packet encode/decode CPU & peak RAM for 1024B payload
    msg = b"A" * 1024
    res_tx, _, peak_res_enc = measure_peak_memory(lambda: _run_enc(MODE_RESILIENT, msg))
    thr_tx, _, peak_thr_enc = measure_peak_memory(lambda: _run_enc(MODE_THROUGHPUT, msg))
    codec_ch = _ConventionalAeadCodec(b"0" * 32, 64, "block4_xor")
    _, _, peak_conv_enc = measure_peak_memory(lambda: codec_ch.encode(msg))

    # Timing per step / per heal
    x, y = 123456789, 987654321
    t0 = time.perf_counter()
    for _ in range(50_000):
        x, y, _ = step_henon(x, y, 0x41)
    step_us = (time.perf_counter() - t0) * 1e6 / 50_000

    from barn.core import heal_single_packet_loss
    x1, y1, _ = step_henon(x, y, 0x41)
    _, _, s2 = step_henon(x1, y1, 0x42)
    t0 = time.perf_counter()
    for _ in range(1_000):
        heal_single_packet_loss(x, y, s2)
    heal_us = (time.perf_counter() - t0) * 1e6 / 1_000

    # ChaCha20Poly1305 per packet (7B and 64B)
    aead = ChaCha20Poly1305(b"1" * 32)
    nonce = _aead_nonce(1)
    t0 = time.perf_counter()
    for _ in range(50_000):
        aead.encrypt(nonce, b"ABCDEFG", b"12345678")
    chacha7_us = (time.perf_counter() - t0) * 1e6 / 50_000
    t0 = time.perf_counter()
    for _ in range(50_000):
        aead.encrypt(nonce, b"A" * 64, b"12345678")
    chacha64_us = (time.perf_counter() - t0) * 1e6 / 50_000

    return {
        "barn_pure_python_handshake_pair_ms": barn_hs_ms,
        "openssl_x25519_hkdf_pair_ms": openssl_hs_ms,
        "pure_python_step_henon_us": step_us,
        "pure_python_heal_O256_us": heal_us,
        "openssl_chacha20poly1305_7B_us": chacha7_us,
        "openssl_chacha20poly1305_64B_us": chacha64_us,
        "peak_mem_1024B_barn_resilient_encode_bytes": peak_res_enc,
        "peak_mem_1024B_barn_throughput_encode_bytes": peak_thr_enc,
        "peak_mem_1024B_conv_chacha_block4_bytes": peak_conv_enc,
        "note": (
            "BARN math runs in pure Python (no C compiler on host); ChaCha20-Poly1305 & OpenSSL X25519 run in C. "
            "Hardware MCU (MicroPython RP2040) not attached locally."
        ),
    }


def _run_enc(mode: str, msg: bytes) -> list[bytes]:
    tx = BarnSession(PSK, mode=mode)
    rx = BarnSession(PSK, mode=mode)
    rep = rx.receive_datagram(tx.handshake_packet())["reply"]
    tx.handle_handshake_reply(rep)
    return tx.encode_bytes(msg)


def main() -> None:
    t0 = time.perf_counter()
    payload = {
        "experiment": "Phase4B_Transport_Benchmark",
        "emulated_network_scenarios": evaluate_emulated_scenarios(),
        "real_loopback_udp": benchmark_loopback_udp(1024, 15),
        "microbenchmarks": microbenchmarks(),
        "elapsed_seconds": time.perf_counter() - t0,
    }
    path = save_json("transport_results.json", payload)
    print(f"Saved Transport results -> {path}")


if __name__ == "__main__":
    main()
