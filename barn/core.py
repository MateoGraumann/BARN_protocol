# barn/core.py — math & crypto with optional native C accel (ctypes) + pure-Python fallback
"""Modular Hénon map, projection, X25519, HMAC-SHA256, seed KDF (Sans-I/O)."""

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

MODE_RESILIENT = "resilient"
MODE_THROUGHPUT = "throughput"
CHUNK56_LEN = 7
THROUGHPUT_WIRE_EFFICIENCY = 7.0 / 12.0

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

_X25519_P = (1 << 255) - 19
_X25519_A24 = 121665
_X25519_BASE = (9).to_bytes(32, "little")

NATIVE_ACCEL_ENABLED = False
_native = None


def validate_mode(mode):
    if mode not in (MODE_RESILIENT, MODE_THROUGHPUT):
        raise ValueError("mode must be %r or %r" % (MODE_RESILIENT, MODE_THROUGHPUT))
    return mode


def max_payload_for_mode(mode):
    validate_mode(mode)
    if mode == MODE_RESILIENT:
        return 0xFF
    return MASK56


# ---------------------------------------------------------------------------
# Pure-Python backends (always available; MicroPython-safe)
# ---------------------------------------------------------------------------

def _py_rotl64(val, r):
    val &= MASK64
    r &= 63
    if r == 0:
        return val
    return ((val << r) | (val >> (64 - r))) & MASK64


def _py_project_sinton(x, y):
    mask = _py_rotl64((y * PHI64) & MASK64, ROT_BITS)
    return (x ^ mask) & MASK64


def _py_recover_state_x(sinton, y):
    mask = _py_rotl64((y * PHI64) & MASK64, ROT_BITS)
    return (sinton ^ mask) & MASK64


def _py_step_henon(x, y, payload_int):
    x_next = (1 - A * (x * x) + y + payload_int) % MOD
    y_next = (B * x) % MOD
    return x_next, y_next, _py_project_sinton(x_next, y_next)


def _py_heal_single_packet_loss(x_prev, y_prev, sinton_next):
    """
    O(256) heal. Returns (lost, curr, x_curr, y_curr, x_next, y_next) or None.
    Requires exactly one valid candidate (collision → None).
    """
    x_n_libre = (1 - A * (x_prev * x_prev) + y_prev) % MOD
    y_n = (B * x_prev) % MOD
    found = None

    for cand_lost in range(256):
        x_n_cand = (x_n_libre + cand_lost) % MOD
        y_next_cand = (B * x_n_cand) % MOD
        x_next_libre = (1 - A * (x_n_cand * x_n_cand) + y_n) % MOD
        real_x_next = _py_recover_state_x(sinton_next, y_next_cand)
        delta_next = (real_x_next - x_next_libre) % MOD
        if delta_next <= 255:
            if found is not None:
                return None  # collision
            found = (
                cand_lost,
                delta_next,
                x_n_cand,
                y_n,
                real_x_next,
                y_next_cand,
            )
    return found


# ---------------------------------------------------------------------------
# Optional ctypes native loader
# ---------------------------------------------------------------------------

def _native_library_candidates():
    """Return candidate shared-library paths (CPython). Empty on MicroPython."""
    try:
        import os
        here = os.path.dirname(__file__)
        native = os.path.join(here, "_native")
        return [
            os.path.join(native, "barn_core.dll"),
            os.path.join(native, "barn_core.dylib"),
            os.path.join(native, "barn_core.so"),
        ]
    except (ImportError, AttributeError, NameError, TypeError):
        return []


def _try_load_native():
    try:
        import ctypes
        import os
    except ImportError:
        return None

    lib = None
    for path in _native_library_candidates():
        try:
            if not os.path.isfile(path):
                continue
        except AttributeError:
            continue
        try:
            lib = ctypes.CDLL(path)
            break
        except OSError:
            lib = None
    if lib is None:
        return None

    try:
        lib.barn_rotl64.argtypes = [ctypes.c_uint64, ctypes.c_uint]
        lib.barn_rotl64.restype = ctypes.c_uint64

        lib.barn_project_sinton.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        lib.barn_project_sinton.restype = ctypes.c_uint64

        lib.barn_recover_state_x.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        lib.barn_recover_state_x.restype = ctypes.c_uint64

        lib.barn_step_henon.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
        ]
        lib.barn_step_henon.restype = None

        lib.barn_heal_single_loss.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
        ]
        lib.barn_heal_single_loss.restype = ctypes.c_int
    except AttributeError:
        return None

    return lib


def _c_rotl64(val, r):
    return int(_native.barn_rotl64(val & MASK64, r & 63))


def _c_project_sinton(x, y):
    return int(_native.barn_project_sinton(x & MASK64, y & MASK64))


def _c_recover_state_x(sinton, y):
    return int(_native.barn_recover_state_x(sinton & MASK64, y & MASK64))


def _c_step_henon(x, y, payload_int):
    import ctypes
    ox = ctypes.c_uint64()
    oy = ctypes.c_uint64()
    osinton = ctypes.c_uint64()
    _native.barn_step_henon(
        x & MASK64, y & MASK64, payload_int & MASK64,
        ctypes.byref(ox), ctypes.byref(oy), ctypes.byref(osinton),
    )
    return int(ox.value), int(oy.value), int(osinton.value)


def _c_heal_single_packet_loss(x_prev, y_prev, sinton_next):
    import ctypes
    lost = ctypes.c_uint8()
    x_curr = ctypes.c_uint64()
    y_curr = ctypes.c_uint64()
    x_next = ctypes.c_uint64()
    y_next = ctypes.c_uint64()
    ok = _native.barn_heal_single_loss(
        x_prev & MASK64, y_prev & MASK64, sinton_next & MASK64,
        ctypes.byref(lost),
        ctypes.byref(x_curr), ctypes.byref(y_curr),
        ctypes.byref(x_next), ctypes.byref(y_next),
    )
    if not ok:
        return None
    # Derive current payload byte from returned states (matches Python heal)
    x_next_libre = (1 - A * (int(x_curr.value) * int(x_curr.value)) + int(y_curr.value)) % MOD
    curr = (int(x_next.value) - x_next_libre) % MOD
    if curr > 255:
        return None
    return (
        int(lost.value),
        curr,
        int(x_curr.value),
        int(y_curr.value),
        int(x_next.value),
        int(y_next.value),
    )


try:
    _native = _try_load_native()
    if _native is not None:
        NATIVE_ACCEL_ENABLED = True
except (ImportError, OSError, AttributeError):
    _native = None
    NATIVE_ACCEL_ENABLED = False


def get_backend_info():
    if NATIVE_ACCEL_ENABLED:
        return "native-c (ctypes)"
    return "pure-python"


def rotl64(val, r):
    if NATIVE_ACCEL_ENABLED:
        return _c_rotl64(val, r)
    return _py_rotl64(val, r)


def project_sinton(x, y):
    if NATIVE_ACCEL_ENABLED:
        return _c_project_sinton(x, y)
    return _py_project_sinton(x, y)


def recover_state_x(sinton, y):
    if NATIVE_ACCEL_ENABLED:
        return _c_recover_state_x(sinton, y)
    return _py_recover_state_x(sinton, y)


def step_henon(x, y, payload_int):
    """One attractor step + projected sintón. Returns (x_next, y_next, sinton)."""
    if NATIVE_ACCEL_ENABLED:
        return _c_step_henon(x, y, payload_int)
    return _py_step_henon(x, y, payload_int)


def heal_single_packet_loss(x_prev, y_prev, sinton_next):
    """
    O(256) self-heal. Returns
    (lost_byte, curr_byte, x_curr, y_curr, x_next, y_next) or None.
    """
    if NATIVE_ACCEL_ENABLED:
        return _c_heal_single_packet_loss(x_prev, y_prev, sinton_next)
    return _py_heal_single_packet_loss(x_prev, y_prev, sinton_next)


# ---------------------------------------------------------------------------
# Crypto helpers (Python only)
# ---------------------------------------------------------------------------

def hmac_sha256(key, msg):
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
    priv = _urandom(32)
    pub = x25519_scalarmult(priv)
    return priv, pub


def derive_session_seeds(shared_secret, pub_a, pub_b):
    digest = hashlib.sha256(SESSION_LABEL + shared_secret + pub_a + pub_b).digest()
    x0 = int.from_bytes(digest[0:8], "big")
    y0 = int.from_bytes(digest[8:16], "big")
    return x0, y0


def const_eq(a, b):
    return _const_eq(a, b)
