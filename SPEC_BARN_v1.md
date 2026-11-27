# BARN Protocol Specification — v1.0

**Blind Algebraic Resonance Network**

Status: Experimental research / proof-of-concept  
Transport: UDP, Zero-ACK  
State ring: $`\mathbb{Z}_{2^{64}}`$

> This document describes **exactly** what v1.0 implements. Items planned for
> later releases appear only under [Roadmap (v1.1)](#roadmap-v11).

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

---

## 2. Shared Parameters (v1.0)

| Symbol | Value | Role |
| :--- | :--- | :--- |
| $`MOD`$ | $`2^{64}`$ | Modular ring |
| $`A`$ | `1400003` | Hénon quadratic coefficient |
| $`B`$ | `300007` | Hénon linear coefficient |
| $`X_0`$ (`SEED_X0`) | `0x5A8279996ED9EBA1` | Preshared attractor seed |
| $`Y_0`$ (`SEED_Y0`) | `0x8F1BBCDCCA62C1D6` | Preshared attractor seed |
| $`\phi_{64}`$ | `0x9E3779B97F4A7C15` | Golden-ratio mixer |
| $`ROT`$ | `17` | Left-rotate width for projection |
| UDP port | `5005` (default) | Application port |

Both peers must share identical $`(X_0, Y_0)`$ before a session. There is **no**
ephemeral key exchange in v1.0.

---

## 3. Packet Format

Every datagram is exactly **12 bytes**, big-endian:

| Offset | Size | Field | Description |
| ---: | ---: | :--- | :--- |
| 0 | 4 | `SEQ` | `uint32` sequence number |
| 4 | 8 | `SINTON` | `uint64` projected public state |

Special values:

| Condition | Meaning |
| :--- | :--- |
| `SEQ = 0xFFFFFFFF` | Wakeup / ARP preamble (ignored by receiver state machine until `SEQ = 0`) |
| `SINTON = 0xFFFFFFFFFFFFFFFF` | End of transmission |

Wire cost: **12 UDP bytes per plaintext byte** in v1.0.

---

## 4. State Evolution

Let $`(x_n, y_n)`$ be the private attractor state and $`b_n \in \{0,\ldots,255\}`$
the plaintext byte at step $`n`$:

```math
\begin{aligned}
x_{n+1} &= \bigl(1 - A\, x_n^{2} + y_n + b_n\bigr) \bmod 2^{64} \\
y_{n+1} &= \bigl(B\, x_n\bigr) \bmod 2^{64}
\end{aligned}
```

The internal coordinates $`(x_n, y_n)`$ **never** leave the endpoint.

---

## 5. Non-Linear Projection (`project_sinton`)

The public field is:

```math
S_{n+1} = x_{n+1} \oplus \mathrm{ROTL}_{64}\bigl(y_{n+1} \cdot \phi_{64},\, 17\bigr)
```

Recovery on a synchronized peer (`recover_state_x`) is the same XOR with the
locally known $`y_{n+1}`$. A passive observer who treats $`S`$ as $`x`$ cannot
close the algebraic recurrence over three consecutive packets.

---

## 6. Receiver State Machine

1. Bind UDP (`0.0.0.0:UDP_PORT`). On MicroPython, optionally join Wi-Fi first.
2. Discard preamble packets until the first `SEQ = 0`.
3. For each in-order packet: unmask $`x`$, extract $`b = (x - x_{\mathrm{free}}) \bmod 2^{64}`$,
   accept iff $`b \le 255`$, then synchronize.
4. If exactly one sequence number is skipped, run
   [self-healing](#7-mathematical-self-healing-o256).
5. Gaps of two or more sequences, or residues outside $`0..255`$, abort the session.
6. `SINTON = END_OF_TRANSMISSION` closes the stream.

---

## 7. Mathematical Self-Healing ($`O(256)`$)

When packet $`n`$ is lost and packet $`n+1`$ arrives, the receiver tests all
256 candidate bytes for the missing step against the next projected sintón.
A candidate is accepted when the implied next residual is a valid byte.

- Complexity: $`O(256)`$ modular iterations
- False-positive collision probability (design target): $`2^{-56}`$
- Reference timing: ~12 ms on RP2040 (`ARM Cortex-M0+`) under MicroPython

No ACK or retransmission is used (Zero-ACK).

---

## 8. Platform Notes

| Runtime | Networking | Timing for heal metrics |
| :--- | :--- | :--- |
| CPython | OS UDP socket only | `time.perf_counter()` |
| MicroPython | Optional `network.WLAN`, then UDP | `time.ticks_ms()` / `ticks_diff` |

Reference implementations: `tx_barn.py`, `rx_barn.py`, `barn_config.py`.

---

## 9. Security Properties (v1.0 claims)

- Passive 3-packet algebraic solver fails against blinded sintones (`audit_barn.py`).
- Shannon entropy of blinded wire bytes approaches the 8-bit/byte ceiling on
  highly redundant plaintexts.
- Single-bit wire tampering desynchronizes the orbit (avalanche / integrity side-effect).

**Non-goals of v1.0:** forward secrecy, authenticated key exchange, multi-packet
loss recovery, production replacement of TLS/DTLS.

---

## Roadmap (v1.1)

The following are **not** part of v1.0:

- Ephemeral handshake: `X25519 + PSK/HMAC-SHA256`
- 56-bit payload packing (~7× throughput vs. 1 byte / packet)
- Native bindings in C / Rust for constrained and server deployments
