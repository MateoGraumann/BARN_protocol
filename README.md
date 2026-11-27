# BARN — Blind Algebraic Resonance Network (v1.1)

**BARN** is an experimental, platform-agnostic, lightweight `Zero-ACK` transport protocol over UDP. It couples a modular Hénon map in $`\mathbb{Z}_{2^{64}}`$ with non-linear state blinding, optional $`O(256)`$ self-healing, and ephemeral X25519 + PSK/HMAC-SHA256 session seeds — pure Python for **CPython** and **MicroPython**.

The library is **Sans-I/O**: `barn.core` / `barn.wire` / `barn.session` never touch sockets; UDP/Wi-Fi live in `barn.transport`.

> **Disclaimer:** Experimental research / PoC. Not a TLS/DTLS replacement.

---

## Install

```bash
pip install -e .
```

### Optional native accelerator (C)

The modular map, projection, and $`O(256)`$ heal can run in a small C99 library
loaded via `ctypes`. If the shared object is missing (or you are on MicroPython),
BARN falls back automatically to pure Python — same bit-exact $`\mathbb{Z}_{2^{64}}`$ results.

```bash
python -m barn._native.build   # needs gcc, clang, or MSVC cl
python -c "from barn import get_backend_info; print(get_backend_info())"
```

Produces `barn/_native/barn_core.{so,dylib,dll}` (gitignored).
---

## Dual payload modes

| Mode | Constant | Bytes / sintón | Datagrams for $`N`$ bytes | Heal on 1-packet loss | Wire efficiency |
| :--- | :--- | ---: | :--- | :--- | ---: |
| **Resilient** (default) | `MODE_RESILIENT` | 1 | $`N`$ | Yes, $`O(256)`$ | 8.3% (1/12) |
| **Throughput** | `MODE_THROUGHPUT` | 7 | $`\lceil N/7 \rceil`$ | No (`packet_loss_unrecoverable`) | **58.3%** (7/12) |

Both modes keep the top 8 bits of the 64-bit residual as an avalanche integrity margin (`delta >> 56 == 0`). Exact message length is carried in the EOT `SEQ` field so trailing `\x00` padding is trimmed without ambiguity.

```python
from barn import BarnClient, BarnServer, MODE_THROUGHPUT

BarnServer(psk, mode=MODE_THROUGHPUT).serve_once()
BarnClient("127.0.0.1", psk, mode=MODE_THROUGHPUT).send(b"hello")
```

---

## Package layout

| Module | Role |
| :--- | :--- |
| `barn.core` | Map, projection, X25519, HMAC, mode constants (+ optional C via ctypes) |
| `barn.wire` | Handshake/data framing + `pack_chunk_56` / `unpack_chunk_56` |
| `barn.session` | `BarnSession` dual-mode state machine (no I/O) |
| `barn.transport` | `BarnClient` / `BarnServer` UDP adapters |
| `barn._native` | Optional C99 `barn_core.c` + `python -m barn._native.build` |

Spec: [`SPEC_BARN_v1_1.md`](SPEC_BARN_v1_1.md).

---

## Quickstart

```bash
cp secrets.example.py secrets.py

# Resilient (default) — two terminals
python examples/receiver_demo.py
python examples/sender_demo.py

# Throughput 7× (same mode on both sides)
set BARN_MODE=throughput          # Windows
# export BARN_MODE=throughput     # Unix
python examples/receiver_demo.py
python examples/sender_demo.py

python -m tests.audit_barn
```

---

## Cryptographic Audit

| Test | Result |
| :--- | :--- |
| X25519 + HMAC handshake | Matching seeds; rejects bit-flips |
| Resilient + $`O(256)`$ heal | Exact payload rebuild |
| Throughput packet count | $`\lceil N/7 \rceil`$ vs $`N`$ |
| Throughput trim / trailing `\x00` | Exact rebuild via EOT length |
| Throughput loss / bit-flip | `packet_loss_unrecoverable` / `integrity_error` |
| Shannon entropy (blinded) | **~7.93 bits/byte** |

---

## License

MIT — see [`LICENSE`](LICENSE).
