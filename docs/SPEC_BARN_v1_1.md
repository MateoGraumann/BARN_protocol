# BARN Protocol Specification — v1.1

> **RETRACTED — DO NOT USE FOR SECURITY.** This document describes exactly what v1.1
> implemented. Its security claims (§5, §8 and §10) were refuted experimentally in
> [`research/phase4/`](../research/phase4/PHASE4_EXECUTIVE_REPORT.md):
>
> - *"Passive 3-packet algebraic solver fails"* — false with known plaintext: the full 128-bit
>   state is recovered in about 2^34 operations (E1; ~200 s on a laptop with NumPy).
> - *Integrity / "single-bit tampering desynchronizes"* — low-bit flips are accepted silently,
>   a forged EOT truncates 100% of sessions, and random packets are accepted at ~2^-8 in
>   throughput mode (E3).
> - *Heal false-positive probability 2^-56* — the union over 256 candidates is about 2^-48 (E4),
>   and an attacker with the recovered state can inject chosen plaintext via heal (E3).
> - *Entropy near 8 bits/byte* — the single-trace statistical tests do not detect the break (E2).
> - *"~12 ms on RP2040"* — never verified.
>
> Kept as a research artifact. See the transport comparison in
> [`PHASE4_TRANSPORT_BENCHMARK.md`](../research/phase4/PHASE4_TRANSPORT_BENCHMARK.md).

**Blind Algebraic Resonance Network**

Status: **Retracted** — research artifact only  
Transport: UDP, Zero-ACK  
State ring: $`\mathbb{Z}_{2^{64}}`$  
Handshake: Curve25519 (X25519) + PSK / HMAC-SHA256

> This document describes **exactly** what v1.1 implements. Items planned for
> later releases appear only under [Roadmap (v1.2)](#roadmap-v12).

---

## 1. Overview

BARN is a lightweight, platform-agnostic transport protocol over UDP. It couples
a discrete chaotic dynamical system (modular Hénon map) to carry application
bytes without classical block ciphers or retransmissions.

Endpoints may be:

- CPython hosts (Linux / Windows / macOS)
- MicroPython nodes on constrained microcontrollers

Interoperability between $`x86\_64`$ and $`ARM\ Cortex\text{-}M`$ is a
**validation benchmark**, not a platform requirement of the protocol itself.

v1.1 adds **ephemeral session seed negotiation**: each session derives fresh
attractor seeds $`(X_0, Y_0)`$ from an authenticated X25519 exchange bound to a
pre-shared key (PSK).

---

## 2. Shared Parameters (v1.1)

| Symbol | Value | Role |
| :--- | :--- | :--- |
| $`MOD`$ | $`2^{64}`$ | Modular ring |
| $`A`$ | `1400003` | Hénon quadratic coefficient |
| $`B`$ | `300007` | Hénon linear coefficient |
| $`\phi_{64}`$ | `0x9E3779B97F4A7C15` | Golden-ratio mixer |
| $`ROT`$ | `17` | Left-rotate width for projection |
| UDP port | `5005` (default) | Application port |
| PSK | application secret | Mutual HMAC authentication |
| Curve | Curve25519 | $`p = 2^{255}-19`$, $`A_{24} = 121665`$ |

Static attractor seeds from v1.0 are **removed**. Seeds are derived per session.

---

## 3. Handshake Packet (44 bytes)

Big-endian layout `!I32s8s`:

| Offset | Size | Field | Description |
| ---: | ---: | :--- | :--- |
| 0 | 4 | `SEQ` | Must be `HANDSHAKE_SEQ = 0xFFFFFFFE` |
| 4 | 32 | `PUBLIC_KEY` | Ephemeral X25519 public u-coordinate |
| 36 | 8 | `AUTH_TAG` | First 8 bytes of `HMAC-SHA256(PSK, SEQ\|\|PUBLIC_KEY)` |

Verification uses constant-time comparison. Peers **must** validate `AUTH_TAG`
before performing any elliptic-curve scalar multiplication (DoS mitigation).

### Session seed derivation

After both sides hold the peer public key:

```text
shared = X25519(priv_local, pub_peer)
digest = SHA-256(b"BARN-SESSION-V1.1" || shared || pub_a || pub_b)
x0 = digest[0:8]   # uint64 big-endian
y0 = digest[8:16]  # uint64 big-endian
```

`pub_a` is always the transmitter's public key; `pub_b` is the receiver's.

### Flow

1. TX generates `(priv_a, pub_a)`, sends authenticated 44-byte packet (with retries / timeout).
2. RX verifies HMAC; on success generates `(priv_b, pub_b)`, replies with authenticated packet, derives seeds, resets attractor.
3. TX verifies RX HMAC, computes shared secret, derives identical seeds.
4. Data phase begins at `SEQ = 0` (no `0xFFFFFFFF` warmup packet).

---

## 4. Data Packet Format (12 bytes)

| Offset | Size | Field | Description |
| ---: | ---: | :--- | :--- |
| 0 | 4 | `SEQ` | Data: sequence number. EOT: exact original `payload_len` (uint32) |
| 4 | 8 | `SINTON` | `uint64` projected public state |

| Condition | Meaning |
| :--- | :--- |
| `SINTON = 0xFFFFFFFFFFFFFFFF` | End of transmission; `SEQ` = original byte length |

### Dual payload modes

| Mode | Payload per step | Domain check | Datagrams for $`N`$ bytes | Wire efficiency |
| :--- | :--- | :--- | :--- | :--- |
| `resilient` (default) | 1 byte | $`0 \le \delta \le 255`$ | $`N`$ | 8.3% |
| `throughput` | 7 bytes (`pack_chunk_56`) | $`0 \le \delta \le 2^{56}-1`$ | $`\lceil N/7 \rceil`$ | **58.3%** |

In `throughput`, short final chunks are right-padded with `\x00` to 7 bytes before
packing. After EOT, the receiver keeps only `recovered[:payload_len]`, so trailing
NUL plaintext bytes are preserved without ambiguity.

Both peers **must** use the same mode for a session (not negotiated on the wire in v1.1).

---

## 5. State Evolution

Let $`(x_n, y_n)`$ be the private attractor state and $`p_n`$ the payload integer
at step $`n`$ ($`p_n \in [0,255]`$ or $`p_n \in [0,2^{56}-1]`$):

```math
\begin{aligned}
x_{n+1} &= \bigl(1 - A\, x_n^{2} + y_n + p_n\bigr) \bmod 2^{64} \\
y_{n+1} &= \bigl(B\, x_n\bigr) \bmod 2^{64}
\end{aligned}
```

The high 8 bits of a valid residual stay clear ($`\delta \gg 56 = 0`$) as an
avalanche integrity margin. Internal coordinates **never** leave the endpoint.

---

## 6. Non-Linear Projection (`project_sinton`)

```math
S_{n+1} = x_{n+1} \oplus \mathrm{ROTL}_{64}\bigl(y_{n+1} \cdot \phi_{64},\, 17\bigr)
```

Recovery on a synchronized peer (`recover_state_x`) is the same XOR with the
locally known $`y_{n+1}`$.

---

## 7. Receiver State Machine (`BarnSession.receive_datagram`)

1. Bind UDP (`0.0.0.0:UDP_PORT`). On MicroPython, optionally join Wi-Fi first.
2. On 44-byte handshake: verify HMAC → respond → derive seeds → reset attractor.
3. Ignore data until a session is established.
4. In-order packet: unmask $`x`$, compute $`\delta`$; accept iff within mode domain;
   otherwise emit `integrity_error`.
5. If `seq == expected + 1`:
   - `resilient` → $`O(256)`$ heal → event `healed`
   - `throughput` → event `packet_loss_unrecoverable` (do **not** iterate $`2^{56}`$)
6. Larger gaps → `error`; EOT → trim with `payload_len` from `SEQ`.

---

## 8. Mathematical Self-Healing ($`O(256)`$ — resilient only)

When packet $`n`$ is lost and packet $`n+1`$ arrives in **resilient** mode, the
receiver tests all 256 candidate bytes for the missing step.

- Complexity: $`O(256)`$ modular iterations
- False-positive collision probability (design target): $`2^{-56}`$
- Reference timing: ~12 ms on RP2040 (`ARM Cortex-M0+`) under MicroPython
- **Throughput mode:** single-packet loss is unrecoverable by design

No ACK or retransmission is used for data (Zero-ACK). Handshake alone may retry.

---

## 9. Platform Notes

| Runtime | Networking | Crypto primitives |
| :--- | :--- | :--- |
| CPython | OS UDP socket | Pure-Python X25519 + `hashlib.sha256` HMAC |
| MicroPython | Optional `network.WLAN`, then UDP | Same (no external deps; no `hmac` module required) |

Reference implementation (Sans-I/O package):

- `barn/core.py` — math, crypto, `MODE_*` / `MASK56`
- `barn/wire.py` — framing + `pack_chunk_56` / `unpack_chunk_56`
- `barn/session.py` — `BarnSession` dual-mode state machine (no sockets)
- `barn/transport.py` — `BarnClient` / `BarnServer`
- `examples/sender_demo.py`, `examples/receiver_demo.py` (`BARN_MODE`)
- `tests/audit_barn.py`


---

## 10. Security Properties (v1.1 claims)

- Mutual authentication of handshake packets via PSK + truncated HMAC-SHA256 (64-bit tag).
- Ephemeral X25519 contributes forward-looking session uniqueness (PSK still long-term).
- Passive 3-packet algebraic solver fails against blinded sintones (`audit_barn.py`).
- Shannon entropy of blinded wire bytes approaches the 8-bit/byte ceiling on
  highly redundant plaintexts.
- Single-bit wire tampering desynchronizes the orbit (avalanche / integrity side-effect).

**Non-goals of v1.1:** multi-packet loss recovery, production replacement of TLS/DTLS,
full 256-bit MAC tags on every data packet.

---

## Roadmap (v1.2)

The following are **not** part of v1.1:

- On-wire mode negotiation (today both peers configure `mode` locally)
- Native bindings in C / Rust for constrained and server deployments
