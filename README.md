# BARN — Blind Algebraic Resonance Network (v1.1)

**BARN** is an experimental, platform-agnostic, lightweight `Zero-ACK` transport protocol over UDP. It replaces traditional block ciphers with the coupling of a discrete chaotic dynamical system (modular Hénon map in $`\mathbb{Z}_{2^{64}}`$), featuring non-linear state blinding and $`O(256)`$ mathematical self-healing against single-packet loss without retransmissions.

v1.1 adds **ephemeral session seed negotiation** via Curve25519 (X25519) with mutual authentication using a pre-shared key and HMAC-SHA256 — implemented in pure Python for **CPython** and **MicroPython** with no external crypto dependencies.

Cross-architecture determinism between $`x86\_64`$ and $`ARM\ Cortex\text{-}M`$ remains an interoperability **benchmark**, not a hardware dependency.

> **Disclaimer:** BARN v1.1 is an experimental research and proof-of-concept protocol. It is not intended to replace audited industry standards like TLS 1.3 or DTLS 1.3 in production environments.

---

## Core Architecture & Features

* **Ephemeral Seeds (X25519 + PSK):** Each session negotiates fresh attractor seeds $`(X_0, Y_0)`$ from an authenticated Diffie–Hellman exchange. Handshake packets are 44 bytes (`HANDSHAKE_SEQ \|\| PUBLIC_KEY \|\| AUTH_TAG`).
* **Modular Determinism in $`\mathbb{Z}_{2^{64}}`$:** All state transitions use integer modular arithmetic ($`\bmod 2^{64}`$), so host and embedded peers stay bit-exact without floating-point drift.
* **Non-Linear State Blinding (`project_sinton`):** Internal attractor coordinates $`(x_n, y_n)`$ never travel across the wire. Payloads are projected via bit-rotation and golden-ratio modular mixing:

```math
S_{n+1} = x_{n+1} \oplus \mathrm{ROTL}_{64}(y_{n+1} \cdot \phi_{64},\, 17)
```

* **Zero-ACK Mathematical Self-Healing:** When an isolated UDP datagram is dropped, the receiver deduces the missing byte in $`O(256)`$ iterations (false-positive collision probability: $`2^{-56}`$).
* **Implicit Avalanche Integrity:** Altering a single bit in flight desynchronizes the receiver's chaotic orbit immediately, causing subsequent modular residues to exceed the valid byte domain (`0..255`).

Formal wire format and state equations: [`SPEC_BARN_v1_1.md`](SPEC_BARN_v1_1.md).

---

## Packet & Protocol Flow

1. **Authenticated Handshake (44 bytes):** TX sends `SEQ = 0xFFFFFFFE` + 32-byte X25519 public key + 8-byte `HMAC-SHA256(PSK, …)` tag. RX verifies the tag **before** any curve math, replies with its own authenticated public key, and both sides derive session seeds via `SHA-256(b"BARN-SESSION-V1.1" \|\| shared \|\| pub_a \|\| pub_b)`.
2. **Data Transmission Phase (`12 bytes` UDP per byte):**
   * Header: `SEQ` (`uint32`, big-endian) + `SINTON` (`uint64`, big-endian), starting at `SEQ = 0`.
   * End of transmission: `SINTON = 0xFFFFFFFFFFFFFFFF`.

---

## Cryptographic Audit & Empirical Results

Run `python audit_barn.py` (no network required):

| Metric / Test | Result |
| :--- | :--- |
| **X25519 + HMAC handshake** | Matching session seeds; rejects 1-bit flips on tag / pubkey |
| **3-Packet Algebraic Solver (blinded)** | Fails 100% (`????????????????????`) |
| **Shannon Entropy (max 8.0)** | **~7.93 bits/byte** on redundant plaintext |
| **Single-Packet Loss Recovery** | $`O(256)`$ (~12 ms reference on RP2040) |

---

## Quickstart

**Requirements:** Python 3.9+ (CPython) or MicroPython with UDP + `hashlib.sha256`.

```bash
# 1. Local config (gitignored) — set the same PSK on both peers
cp secrets.example.py secrets.py

# 2. Start receiver
python rx_barn.py

# 3. Transmit (handshake then blinded stream)
python tx_barn.py

# 4. Offline audit (handshake + entropy + algebraic resistance)
python audit_barn.py
```

### MicroPython (optional embedded node)

```bash
mpremote connect COM3 fs cp barn_config.py secrets.py :
mpremote connect COM3 run rx_barn.py
```

On MicroPython, `rx_barn.py` joins Wi-Fi when the `network` module is present. On CPython it binds the OS UDP socket directly.

---

## License

MIT — see [`LICENSE`](LICENSE).
