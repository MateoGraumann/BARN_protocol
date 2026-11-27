# BARN Protocol Specification — v1.1

**Blind Algebraic Resonance Network**

Status: Experimental research / proof-of-concept  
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
| 0 | 4 | `SEQ` | `uint32` sequence number |
| 4 | 8 | `SINTON` | `uint64` projected public state |

| Condition | Meaning |
| :--- | :--- |
| `SINTON = 0xFFFFFFFFFFFFFFFF` | End of transmission |

Wire cost: **12 UDP bytes per plaintext byte** in v1.1.

---

## 5. State Evolution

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

## 6. Non-Linear Projection (`project_sinton`)

```math
S_{n+1} = x_{n+1} \oplus \mathrm{ROTL}_{64}\bigl(y_{n+1} \cdot \phi_{64},\, 17\bigr)
```

Recovery on a synchronized peer (`recover_state_x`) is the same XOR with the
locally known $`y_{n+1}`$.

---

## 7. Receiver State Machine

1. Bind UDP (`0.0.0.0:UDP_PORT`). On MicroPython, optionally join Wi-Fi first.
2. On 44-byte `HANDSHAKE_SEQ` datagram: verify HMAC → respond → derive seeds →
   reset `ChaosReceiver(x0, y0)` and `expected_seq = 0`.
3. Ignore data packets until a session is established.
4. For each in-order packet: unmask $`x`$, extract $`b`$, accept iff $`b \le 255`$.
5. If exactly one sequence number is skipped, run self-healing $`O(256)`$.
6. Gaps of two or more sequences, or residues outside $`0..255`$, abort.
7. `SINTON = END_OF_TRANSMISSION` closes the stream.

---

## 8. Mathematical Self-Healing ($`O(256)`$)

When packet $`n`$ is lost and packet $`n+1`$ arrives, the receiver tests all
256 candidate bytes for the missing step against the next projected sintón.

- Complexity: $`O(256)`$ modular iterations
- False-positive collision probability (design target): $`2^{-56}`$
- Reference timing: ~12 ms on RP2040 (`ARM Cortex-M0+`) under MicroPython

No ACK or retransmission is used for data (Zero-ACK). Handshake alone may retry.

---

## 9. Platform Notes

| Runtime | Networking | Crypto primitives |
| :--- | :--- | :--- |
| CPython | OS UDP socket | Pure-Python X25519 + `hashlib.sha256` HMAC |
| MicroPython | Optional `network.WLAN`, then UDP | Same (no external deps; no `hmac` module required) |

Reference implementation (Sans-I/O package):

- `barn/core.py` — math & crypto
- `barn/wire.py` — framing
- `barn/session.py` — state machines (no sockets)
- `barn/transport.py` — UDP / Wi-Fi adapters
- `examples/sender_demo.py`, `examples/receiver_demo.py`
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

- 56-bit payload packing (~7× throughput vs. 1 byte / packet)
- Native bindings in C / Rust for constrained and server deployments
