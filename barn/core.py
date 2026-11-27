# barn/core.py — pure math & crypto (Sans-I/O; no sockets)
"""Modular Hénon map, non-linear projection, X25519, HMAC-SHA256, seed KDF."""

import hashlib

try:
    from os import urandom as _urandom
except ImportError:  # pragma: no cover — MicroPython fallback
    import urandom as _mp_urandom

    def _urandom(n):
        return bytes(_mp_urandom.getrandbits(8) for _ in range(n))

MOD = 2**64
MASK64 = 0xFFFFFFFFFFFFFFFF
MASK56 = (1 << 56) - 1

# Payload modes: resilient = 1 B/sinton + O(256) heal; throughput = 7 B/sinton
MODE_RESILIENT = "resilient"
MODE_THROUGHPUT = "throughput"
CHUNK56_LEN = 7
# 7 payload bytes / 12 UDP bytes ≈ 58.3% wire efficiency in throughput mode
THROUGHPUT_WIRE_EFFICIENCY = 7.0 / 12.0

# Modular Hénon parameters
A = 1400003
B = 300007

ROT_BITS = 17
PHI64 = 0x9E3779B97F4A7C15

UDP_PORT = 5005
HANDSHAKE_SEQ = 0xFFFFFFFE
END_OF_TRANSMISSION = 0xFFFFFFFFFFFFFFFF
HANDSHAKE_LEN = 44
DATA_PACKET_LEN = 12
SESSION_LABEL = b"BARN-SESSION-V1.1"


def validate_mode(mode):
    if mode not in (MODE_RESILIENT, MODE_THROUGHPUT):
        raise ValueError("mode must be %r or %r" % (MODE_RESILIENT, MODE_THROUGHPUT))
    return mode


def max_payload_for_mode(mode):
    """Upper inclusive bound for the plaintext residual domain."""
    validate_mode(mode)
    if mode == MODE_RESILIENT:
        return 0xFF
    return MASK56

_X25519_P = (1 << 255) - 19
_X25519_A24 = 121665
_X25519_BASE = (9).to_bytes(32, "little")


def rotl64(val, r):
    """Left rotate a 64-bit integer."""
    val &= MASK64
    return ((val << r) | (val >> (64 - r))) & MASK64


def project_sinton(x, y):
    """Blind internal state x with a non-linear mix of y."""
    mask = rotl64((y * PHI64) & MASK64, ROT_BITS)
    return (x ^ mask) & MASK64


def recover_state_x(sinton, y):
    """Recover x from a public sintón given synchronized y."""
    mask = rotl64((y * PHI64) & MASK64, ROT_BITS)
    return (sinton ^ mask) & MASK64


def hmac_sha256(key, msg):
    """Portable HMAC-SHA256 (no hmac module; MicroPython-safe)."""
    block = 64
    if len(key) > block:
        key = hashlib.sha256(key).digest()
    if len(key) < block:
        key = key + b"\x00" * (block - len(key))
    o_pad = bytes(b ^ 0x5C for b in key)
    i_pad = bytes(b ^ 0x36 for b in key)
    inner = hashlib.sha256(i_pad + msg).digest()
    return hashlib.sha256(o_pad + inner).digest()


def _const_eq(a, b):
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def _cswap(swap, x, y):
    mask = -(swap & 1)
    t = mask & (x ^ y)
    return x ^ t, y ^ t


def _x25519_ladder(k, u):
    x_1 = u % _X25519_P
    x_2, z_2 = 1, 0
    x_3, z_3 = x_1, 1
    swap = 0

    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        x_2, x_3 = _cswap(swap, x_2, x_3)
        z_2, z_3 = _cswap(swap, z_2, z_3)
        swap = kt

        a = (x_2 + z_2) % _X25519_P
        aa = (a * a) % _X25519_P
        b = (x_2 - z_2) % _X25519_P
        bb = (b * b) % _X25519_P
        e = (aa - bb) % _X25519_P
        c = (x_3 + z_3) % _X25519_P
        d = (x_3 - z_3) % _X25519_P
        da = (d * a) % _X25519_P
        cb = (c * b) % _X25519_P
        x_3 = ((da + cb) % _X25519_P) ** 2 % _X25519_P
        z_3 = (x_1 * (((da - cb) % _X25519_P) ** 2 % _X25519_P)) % _X25519_P
        x_2 = (aa * bb) % _X25519_P
        z_2 = (e * ((aa + _X25519_A24 * e) % _X25519_P)) % _X25519_P

    x_2, x_3 = _cswap(swap, x_2, x_3)
    z_2, z_3 = _cswap(swap, z_2, z_3)
    return (x_2 * pow(z_2, _X25519_P - 2, _X25519_P)) % _X25519_P


def x25519_scalarmult(scalar_bytes, point_bytes=None):
    """X25519 scalar mult in pure integer arithmetic (RFC 7748)."""
    if len(scalar_bytes) != 32:
        raise ValueError("scalar must be 32 bytes")
    if point_bytes is None:
        point_bytes = _X25519_BASE
    elif len(point_bytes) != 32:
        raise ValueError("point must be 32 bytes")

    k_list = bytearray(scalar_bytes)
    k_list[0] &= 248
    k_list[31] &= 127
    k_list[31] |= 64
    k = int.from_bytes(k_list, "little")

    u_list = bytearray(point_bytes)
    u_list[31] &= 127
    u = int.from_bytes(u_list, "little")

    return _x25519_ladder(k, u).to_bytes(32, "little")


def x25519_generate_keypair():
    """Ephemeral (priv, pub) pair, 32 bytes each."""
    priv = _urandom(32)
    pub = x25519_scalarmult(priv)
    return priv, pub


def derive_session_seeds(shared_secret, pub_a, pub_b):
    """Derive (x0, y0) from SHA-256(label || shared || pub_a || pub_b)."""
    digest = hashlib.sha256(SESSION_LABEL + shared_secret + pub_a + pub_b).digest()
    x0 = int.from_bytes(digest[0:8], "big")
    y0 = int.from_bytes(digest[8:16], "big")
    return x0, y0


def const_eq(a, b):
    """Public constant-time equality for wire AUTH_TAG checks."""
    return _const_eq(a, b)
