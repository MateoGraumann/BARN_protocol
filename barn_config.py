# barn_config.py — BARN v1.1 core (portable CPython / MicroPython)
import hashlib
import struct

try:
    from os import urandom as _urandom
except ImportError:  # pragma: no cover — MicroPython fallback
    import urandom as _mp_urandom

    def _urandom(n):
        return bytes(_mp_urandom.getrandbits(8) for _ in range(n))

MOD = 2**64
MASK64 = 0xFFFFFFFFFFFFFFFF

# Parámetros no lineales primos en 64 bits (mapa de Hénon modular)
A = 1400003
B = 300007

# Parámetro de difusión bit a bit
ROT_BITS = 17
PHI64 = 0x9E3779B97F4A7C15

# Configuración de red / framing
UDP_PORT = 5005
HANDSHAKE_SEQ = 0xFFFFFFFE
END_OF_TRANSMISSION = 0xFFFFFFFFFFFFFFFF
HANDSHAKE_LEN = 44
DATA_PACKET_LEN = 12
SESSION_LABEL = b"BARN-SESSION-V1.1"

# Curve25519 (RFC 7748)
_X25519_P = (1 << 255) - 19
_X25519_A24 = 121665
_X25519_BASE = (9).to_bytes(32, "little")


def rotl64(val: int, r: int) -> int:
    """Rotación circular a la izquierda en 64 bits."""
    val &= MASK64
    return ((val << r) | (val >> (64 - r))) & MASK64


def project_sinton(x: int, y: int) -> int:
    """Oculta el estado interno x mezclándolo no linealmente con y."""
    mask = rotl64((y * PHI64) & MASK64, ROT_BITS)
    return (x ^ mask) & MASK64


def recover_state_x(sinton: int, y: int) -> int:
    """Recupera el estado interno x a partir del sintón público."""
    mask = rotl64((y * PHI64) & MASK64, ROT_BITS)
    return (sinton ^ mask) & MASK64


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    """HMAC-SHA256 portable (sin módulo hmac; compatible con MicroPython)."""
    block = 64
    if len(key) > block:
        key = hashlib.sha256(key).digest()
    if len(key) < block:
        key = key + b"\x00" * (block - len(key))
    o_pad = bytes(b ^ 0x5C for b in key)
    i_pad = bytes(b ^ 0x36 for b in key)
    inner = hashlib.sha256(i_pad + msg).digest()
    return hashlib.sha256(o_pad + inner).digest()


def _const_eq(a: bytes, b: bytes) -> bool:
    """Comparación en tiempo constante (longitud debe coincidir)."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def _cswap(swap: int, x: int, y: int):
    """Conditional swap of two field elements (swap in {0,1})."""
    mask = - (swap & 1)
    t = mask & (x ^ y)
    return x ^ t, y ^ t


def _x25519_ladder(k: int, u: int) -> int:
    """Montgomery ladder for X25519 (RFC 7748)."""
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


def x25519_scalarmult(scalar_bytes: bytes, point_bytes: bytes = None) -> bytes:
    """
    Multiplicación escalar X25519 en aritmética entera pura.
    Si point_bytes es None, usa el generador base u = 9.
    """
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
    """Genera un par efímero (priv, pub) de 32 bytes cada uno."""
    priv = _urandom(32)
    pub = x25519_scalarmult(priv)
    return priv, pub


def build_handshake_packet(pub_key: bytes, psk: bytes) -> bytes:
    """Trama de handshake autenticada: 44 bytes (!I32s8s)."""
    if len(pub_key) != 32:
        raise ValueError("pub_key must be 32 bytes")
    seq_bytes = struct.pack("!I", HANDSHAKE_SEQ)
    tag = hmac_sha256(psk, seq_bytes + pub_key)[:8]
    return struct.pack("!I32s8s", HANDSHAKE_SEQ, pub_key, tag)


def verify_handshake_packet(packet: bytes, psk: bytes):
    """
    Verifica AUTH_TAG en tiempo constante.
    Devuelve la PUBLIC_KEY (32B) o None si falla.
    """
    if len(packet) != HANDSHAKE_LEN:
        return None
    seq, pub_key, tag = struct.unpack("!I32s8s", packet)
    if seq != HANDSHAKE_SEQ:
        return None
    seq_bytes = struct.pack("!I", seq)
    expected = hmac_sha256(psk, seq_bytes + pub_key)[:8]
    if not _const_eq(tag, expected):
        return None
    return pub_key


def derive_session_seeds(shared_secret: bytes, pub_a: bytes, pub_b: bytes):
    """
    Deriva (x0, y0) de sesión vía
    SHA-256(b\"BARN-SESSION-V1.1\" || shared || pub_a || pub_b).
    """
    digest = hashlib.sha256(SESSION_LABEL + shared_secret + pub_a + pub_b).digest()
    x0 = int.from_bytes(digest[0:8], "big")
    y0 = int.from_bytes(digest[8:16], "big")
    return x0, y0
