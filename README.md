# BARN — Blind Algebraic Resonance Network (v1.1)

**BARN** is an experimental, platform-agnostic, lightweight `Zero-ACK` transport protocol over UDP. It replaces traditional block ciphers with the coupling of a discrete chaotic dynamical system (modular Hénon map in $`\mathbb{Z}_{2^{64}}`$), featuring non-linear state blinding and $`O(256)`$ mathematical self-healing against single-packet loss without retransmissions.

v1.1 adds **ephemeral session seed negotiation** via Curve25519 (X25519) with mutual authentication using a pre-shared key and HMAC-SHA256 — pure Python for **CPython** and **MicroPython**, no external crypto dependencies.

The library follows a **Sans-I/O** layout: protocol math and state machines never touch sockets; UDP/Wi-Fi live only in `barn.transport`.

> **Disclaimer:** BARN v1.1 is an experimental research and proof-of-concept protocol. It is not intended to replace audited industry standards like TLS 1.3 or DTLS 1.3 in production environments.

---

## Install

```bash
pip install -e .
```

Or copy the `barn/` package onto a MicroPython device (no install step required).

---

## Package layout (Sans-I/O)

| Module | Role |
| :--- | :--- |
| `barn.core` | $`\mathbb{Z}_{2^{64}}`$ map, projection, X25519, HMAC, seed KDF |
| `barn.wire` | Encode/decode 44-byte handshake and 12-byte data frames |
| `barn.session` | `SenderSession` / `ReceiverSession` state machines (no I/O) |
| `barn.transport` | UDP (+ optional Wi-Fi) adapters that drive the sessions |

Formal wire format: [`SPEC_BARN_v1_1.md`](SPEC_BARN_v1_1.md).

---

## Core Architecture & Features

* **Ephemeral Seeds (X25519 + PSK):** Fresh $`(X_0, Y_0)`$ per session from an authenticated DH exchange (44-byte handshake).
* **Modular Determinism in $`\mathbb{Z}_{2^{64}}`$:** Bit-exact across hosts without floating-point drift.
* **Non-Linear State Blinding (`project_sinton`):**

```math
S_{n+1} = x_{n+1} \oplus \mathrm{ROTL}_{64}(y_{n+1} \cdot \phi_{64},\, 17)
```

* **Zero-ACK Mathematical Self-Healing:** Isolated loss recovered in $`O(256)`$ (collision target $`2^{-56}`$).
* **Implicit Avalanche Integrity:** Bit flips on the wire desynchronize the orbit (`residue > 255`).

---

## Quickstart

```bash
cp secrets.example.py secrets.py   # same PSK on both peers

# Terminal A
python examples/receiver_demo.py

# Terminal B
python examples/sender_demo.py

# Offline audit (handshake + Sans-I/O heal + entropy)
python tests/audit_barn.py
```

### MicroPython

```bash
mpremote connect COM3 fs cp -r barn secrets.py :
mpremote connect COM3 run examples/receiver_demo.py
```

---

## Cryptographic Audit

| Metric / Test | Result |
| :--- | :--- |
| **X25519 + HMAC handshake** | Matching seeds; rejects 1-bit flips |
| **Sans-I/O heal roundtrip** | Reconstructs payload with 1 dropped seq |
| **3-Packet Algebraic Solver (blinded)** | Fails (`????…`) |
| **Shannon Entropy (max 8.0)** | **~7.93 bits/byte** |

---

## License

MIT — see [`LICENSE`](LICENSE).
