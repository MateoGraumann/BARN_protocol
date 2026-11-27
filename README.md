# BARN — Blind Algebraic Resonance Network (v1.0)

**BARN** is an experimental, platform-agnostic, lightweight `Zero-ACK` transport protocol over UDP. It replaces traditional block ciphers with the coupling of a discrete chaotic dynamical system (modular Hénon map in $`\mathbb{Z}_{2^{64}}`$), featuring non-linear state blinding and $`O(256)`$ mathematical self-healing against single-packet loss without retransmissions.

The same Python sources run on **CPython** (Linux / Windows / macOS) and **MicroPython** (constrained nodes). Cross-architecture determinism between $`x86\_64`$ and $`ARM\ Cortex\text{-}M`$ is used as an interoperability **benchmark**, not as a hardware dependency.

> **Disclaimer:** BARN v1.0 is an experimental research and proof-of-concept protocol. It is not intended to replace audited industry standards like TLS 1.3 or DTLS 1.3 in production environments.

---

## Core Architecture & Features

* **Modular Determinism in $`\mathbb{Z}_{2^{64}}`$:** All state transitions use integer modular arithmetic ($`\bmod 2^{64}`$), so host and embedded peers stay bit-exact without floating-point drift.
* **Non-Linear State Blinding (`project_sinton`):** Internal attractor coordinates $`(x_n, y_n)`$ never travel across the wire. Payloads are projected via bit-rotation and golden-ratio modular mixing:

```math
S_{n+1} = x_{n+1} \oplus \mathrm{ROTL}_{64}(y_{n+1} \cdot \phi_{64},\, 17)
```

  defeating passive algebraic solvers.
* **Zero-ACK Mathematical Self-Healing:** When an isolated UDP datagram is dropped, the receiver deduces the missing byte in $`O(256)`$ iterations by testing the 256 possible byte perturbations against the next arriving packet (false-positive collision probability: $`2^{-56}`$).
* **Implicit Avalanche Integrity:** Altering a single bit in flight desynchronizes the receiver's chaotic orbit immediately, causing subsequent modular residues to exceed the valid byte domain (`0..255`).
* **Preshared Seeds (v1.0):** Both endpoints start from shared 128-bit attractor seeds $`(X_0, Y_0)`$. There is no ephemeral handshake in this release.

Formal wire format and state equations: [`SPEC_BARN_v1.md`](SPEC_BARN_v1.md).

---

## Packet & Protocol Flow

1. **Initialization & Wakeup Preamble:** Peers initialize from $`(X_0, Y_0)`. The transmitter may send a warmup packet (`SEQ = 0xFFFFFFFF`) so sleepy radios / ARP caches wake before `SEQ = 0`.
2. **Data Transmission Phase (`12 bytes` UDP per byte):**
   * Header: `SEQ` (`uint32`, big-endian) + `SINTON` (`uint64`, big-endian).
   * End of transmission is signaled with `SINTON = 0xFFFFFFFFFFFFFFFF`.

---

## Cryptographic Audit & Empirical Results

Run `python audit_barn.py` (no network required) against highly redundant plaintexts (`"ATAQUE_DE_PRUEBA_" * 20`):

| Metric / Test | Unblinded Prototype | BARN v1.0 (Blinded) |
| :--- | :--- | :--- |
| **3-Packet Algebraic Solver** | Recovers plaintext (`AQUE_DE_PRUEBA_...`) | Fails 100% (`????????????????????`) |
| **Shannon Entropy (max 8.0)** | — | **7.9354 bits/byte** (99.19% of theoretical limit) |
| **Single-Packet Loss Recovery** | Fails (orbit desync) | **Recovers in $`O(256)`$** (~12 ms reference on RP2040) |
| **RAM Footprint (Receiver)** | — | **< 4 KB** in pure MicroPython |

---

## Quickstart

**Requirements:** Python 3.9+ (CPython) or MicroPython with UDP sockets.

```bash
# 1. Local config (gitignored)
cp secrets.example.py secrets.py
# Edit TARGET_IP (default 127.0.0.1). SSID/PASSWORD only needed on Wi-Fi MicroPython nodes.

# 2. Start receiver (any host)
python rx_barn.py

# 3. Transmit (same machine or remote TARGET_IP)
python tx_barn.py

# 4. Cryptographic & entropy audit (offline)
python audit_barn.py
```

### MicroPython (optional embedded node)

```bash
# Replace COM3 with your serial port
mpremote connect COM3 fs cp barn_config.py secrets.py :
mpremote connect COM3 run rx_barn.py
```

On MicroPython, `rx_barn.py` joins Wi-Fi when the `network` module is present. On CPython it binds the OS UDP socket directly.

---

## Repository Structure

```text
BARN_protocol/
├── README.md               # Overview, benchmarks, quickstart
├── SPEC_BARN_v1.md         # Formal protocol specification (v1.0)
├── LICENSE                 # MIT
├── barn_config.py          # Z_{2^64} math, seeds, non-linear projection
├── tx_barn.py              # Portable transmitter (CPython / MicroPython)
├── rx_barn.py              # Portable self-healing receiver
├── audit_barn.py           # Algebraic attack vs. Shannon entropy audit
├── secrets.example.py      # Template for SSID / PASSWORD / TARGET_IP
└── .gitignore              # Excludes secrets.py and caches
```

---

## Roadmap (v1.1)

Not implemented in v1.0:

* Ephemeral handshake: `X25519 + PSK/HMAC-SHA256`
* 56-bit payload packing (~7× throughput)
* Native bindings in C / Rust

---

## License

MIT — see [`LICENSE`](LICENSE).
