# BARN — Blind Algebraic Resonance Network (v1.0)

**BARN** is an experimental, lightweight, stateless (`Zero-ACK`) transport protocol over UDP designed for constrained IoT hardware and hostile network environments. It replaces traditional block ciphers with the coupling of a discrete chaotic dynamical system (modular Hénon map in $`\mathbb{Z}_{2^{64}}`$), featuring non-linear state blinding and $`O(256)`$ mathematical self-healing against single-packet loss without retransmissions.

> **Disclaimer:** BARN v1.0 is an experimental research and proof-of-concept protocol. It is not intended to replace audited industry standards like TLS 1.3 or DTLS 1.3 in production environments.

---

## Core Architecture & Features

* **Cross-Architecture Determinism in $`\mathbb{Z}_{2^{64}}`$:** All state transitions execute strictly in integer modular arithmetic ($`\bmod 2^{64}`$), eliminating floating-point drift between 64-bit hosts (`x86_64`) and 32-bit microcontrollers (`ARM Cortex-M0+` on the Raspberry Pi Pico W).
* **Non-Linear State Blinding (`project_sinton`):** Internal attractor coordinates $`(x_n, y_n)`$ never travel across the wire. Payloads are projected via bit-rotation and golden-ratio modular mixing:

```math
S_{n+1} = x_{n+1} \oplus \mathrm{ROTL}_{64}(y_{n+1} \cdot \phi_{64},\, 17)
```

  defeating passive algebraic solvers.
* **Zero-ACK Mathematical Self-Healing:** When an isolated UDP datagram is dropped in transit, the receiver deduces the missing byte in $`O(256)`$ iterations (~12 ms on a Pico W) by testing the 256 possible byte perturbations against the next arriving packet (false-positive collision probability: $`2^{-56}`$).
* **Implicit Avalanche Integrity:** Altering a single bit in flight desynchronizes the receiver's chaotic orbit immediately, causing subsequent modular residues to exceed the valid byte domain (`0..255`).

---

## Packet & Protocol Flow

1. **Initialization & Wakeup Preamble:** Both endpoints initialize their internal state from shared 128-bit attractor seeds $`(X_0, Y_0)`$. The transmitter sends a warmup packet (`SEQ = 0xFFFFFFFF`) to resolve ARP and wake the Pico W's Wi-Fi radio.
2. **Data Transmission Phase (`12 bytes` UDP per byte):**
   * Header: `SEQ` (`uint32`, big-endian) + `SINTON` (`uint64`, big-endian).
   * End of transmission is signaled with `SINTON = 0xFFFFFFFFFFFFFFFF`.

---

## Cryptographic Audit & Empirical Results

The repository includes `audit_barn.py` to evaluate passive interception resistance and statistical uniformity against highly redundant plaintexts (`"ATAQUE_DE_PRUEBA_" * 20`):

| Metric / Test | Unblinded Prototype | BARN v1.0 (Blinded) |
| :--- | :--- | :--- |
| **3-Packet Algebraic Solver** | Recovers plaintext (`AQUE_DE_PRUEBA_...`) | Fails 100% (`????????????????????`) |
| **Shannon Entropy (max 8.0)** | — | **7.9354 bits/byte** (99.19% of theoretical limit) |
| **Single-Packet Loss Recovery** | Fails (orbit desync) | **Recovers in ~12 ms** on RP2040 (`ARM Cortex-M0+`) |
| **RAM Footprint (Receiver)** | — | **< 4 KB** in pure MicroPython |

---

## Quickstart & Hardware Deployment

**Requirements:** Python 3.9+, `mpremote` (`pip install mpremote`), Raspberry Pi Pico W with MicroPython, and a **2.4 GHz** Wi-Fi network (AP Isolation disabled).

```bash
# 1. Set local Wi-Fi credentials and Pico W IP
cp secrets.example.py secrets.py

# 2. Deploy and start receiver on Pico W (replace COM3 with your port)
mpremote connect COM3 fs cp barn_config.py secrets.py :
mpremote connect COM3 run rx_pico.py

# 3. Transmit from Host PC
python tx_barn.py

# 4. Run local cryptographic & entropy audit (no hardware required)
python audit_barn.py
```

---

## Repository Structure

```text
BARN_protocol/
├── README.md               # Project overview, benchmarks, and deployment guide
├── barn_config.py          # Z_{2^64} modular math, seeds, and non-linear projection
├── tx_barn.py              # PC transmitter (CPython)
├── rx_pico.py              # Self-healing receiver for Raspberry Pi Pico W (MicroPython)
├── audit_barn.py           # Security audit script (algebraic attack vs. Shannon entropy)
├── secrets.example.py      # Template for local Wi-Fi and target IP settings
└── .gitignore              # Excludes secrets.py and cache files
```

---
