# bench_mcu.py -- Fase 4, medicion en Raspberry Pi Pico W (RP2040, MicroPython).
# Solo mide. No modifica /barn, main.py ni secrets.py.
# Cada primitiva en Python puro se valida con un vector de prueba oficial antes de medir:
#   X25519  -> RFC 7748 seccion 6.1
#   ChaCha20 -> RFC 8439 seccion 2.3.2
#   Poly1305 -> RFC 8439 seccion 2.5.2
# Salida: bloque JSON entre BENCH_JSON_BEGIN y BENCH_JSON_END.

import gc
import os
import sys
import time
import struct
import binascii
import json

try:
    import machine
    FREQ_HZ = machine.freq()
except Exception:
    FREQ_HZ = None

M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF
PHI = 0x9E3779B97F4A7C15
A_HENON = 1400003
B_HENON = 300007
ROT = 17

P25519 = (1 << 255) - 19
A24 = 121665


def H(s):
    return binascii.unhexlify(s)


def hx(b):
    return binascii.hexlify(b).decode()


# ---------------------------------------------------------------- BARN v1.1 (Henon/SINTON)
def rotl64(v, r):
    v &= M64
    return ((v << r) | (v >> (64 - r))) & M64


def henon_stream(n_steps, x, y, mode):
    # Paso del mapa tal como se usa en BARN v1.1, sin texto plano (p = 0):
    # x' = (1 - A x^2 + y) mod 2^64 ; y' = B x mod 2^64 ; S = x' XOR ROTL64(y' * PHI, 17)
    out = bytearray()
    for _ in range(n_steps):
        nx = (1 - A_HENON * x * x + y) & M64
        ny = (B_HENON * x) & M64
        x, y = nx, ny
        s = x ^ rotl64((y * PHI) & M64, ROT)
        if mode == 'resilient':
            out.append(s & 0xFF)
        else:
            out += (s & 0x00FFFFFFFFFFFFFF).to_bytes(7, 'big')
    return bytes(out)


# ---------------------------------------------------------------- ChaCha20 / Poly1305 (Python puro)
def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M32
    s[d] ^= s[a]
    s[d] = ((s[d] << 16) | (s[d] >> 16)) & M32
    s[c] = (s[c] + s[d]) & M32
    s[b] ^= s[c]
    s[b] = ((s[b] << 12) | (s[b] >> 20)) & M32
    s[a] = (s[a] + s[b]) & M32
    s[d] ^= s[a]
    s[d] = ((s[d] << 8) | (s[d] >> 24)) & M32
    s[c] = (s[c] + s[d]) & M32
    s[b] ^= s[c]
    s[b] = ((s[b] << 7) | (s[b] >> 25)) & M32


def chacha_block(key, counter, nonce):
    kw = struct.unpack('<8I', key)
    nw = struct.unpack('<3I', nonce)
    init = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574] + list(kw) + [counter & M32] + list(nw)
    s = init[:]
    for _ in range(10):
        _qr(s, 0, 4, 8, 12)
        _qr(s, 1, 5, 9, 13)
        _qr(s, 2, 6, 10, 14)
        _qr(s, 3, 7, 11, 15)
        _qr(s, 0, 5, 10, 15)
        _qr(s, 1, 6, 11, 12)
        _qr(s, 2, 7, 8, 13)
        _qr(s, 3, 4, 9, 14)
    return struct.pack('<16I', *[(s[i] + init[i]) & M32 for i in range(16)])


def chacha_xor(key, counter, nonce, data):
    out = bytearray(len(data))
    for b in range((len(data) + 63) // 64):
        ks = chacha_block(key, counter + b, nonce)
        off = b * 64
        chunk = data[off:off + 64]
        for i in range(len(chunk)):
            out[off + i] = chunk[i] ^ ks[i]
    return bytes(out)


def poly1305(key, msg):
    r = int.from_bytes(key[:16], 'little') & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], 'little')
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        chunk = msg[i:i + 16]
        n = int.from_bytes(chunk, 'little') | (1 << (8 * len(chunk)))
        acc = ((acc + n) * r) % p
    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(16, 'little')


def _pad16(b):
    r = len(b) % 16
    return b if r == 0 else b + bytes(16 - r)


def aead_seal(key, nonce, aad, pt):
    otk = chacha_block(key, 0, nonce)[:32]
    ct = chacha_xor(key, 1, nonce, pt)
    mac_data = _pad16(aad) + _pad16(ct) + struct.pack('<Q', len(aad)) + struct.pack('<Q', len(ct))
    return ct + poly1305(otk, mac_data)


# ---------------------------------------------------------------- X25519 (RFC 7748, escalera de Montgomery)
def x25519(k_bytes, u_bytes):
    k = bytearray(k_bytes)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(bytes(k), 'little')
    u = int.from_bytes(u_bytes, 'little') & ((1 << 255) - 1)
    x_1 = u
    x_2, z_2 = 1, 0
    x_3, z_3 = u, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        A = (x_2 + z_2) % P25519
        AA = (A * A) % P25519
        B = (x_2 - z_2) % P25519
        BB = (B * B) % P25519
        E = (AA - BB) % P25519
        C = (x_3 + z_3) % P25519
        D = (x_3 - z_3) % P25519
        DA = (D * A) % P25519
        CB = (C * B) % P25519
        t1 = (DA + CB) % P25519
        x_3 = (t1 * t1) % P25519
        t2 = (DA - CB) % P25519
        z_3 = (x_1 * ((t2 * t2) % P25519)) % P25519
        x_2 = (AA * BB) % P25519
        z_2 = (E * ((AA + A24 * E) % P25519)) % P25519
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    res = (x_2 * pow(z_2, P25519 - 2, P25519)) % P25519
    return res.to_bytes(32, 'little')


# ---------------------------------------------------------------- utilidades de medicion
def timeit(fn, repeat=3):
    ts = []
    for _ in range(repeat):
        gc.collect()
        t0 = time.ticks_us()
        fn()
        ts.append(time.ticks_diff(time.ticks_us(), t0))
    ts.sort()
    return {'median_us': ts[len(ts) // 2], 'min_us': ts[0], 'max_us': ts[-1], 'runs': len(ts)}


def self_tests():
    out = {}
    k = bytes(range(32))
    n = H('000000090000004a00000000')
    out['chacha20_block_rfc8439_2_3_2'] = hx(chacha_block(k, 1, n)[:16]) == '10f1e7e4d13b5915500fdd1fa32071c4'
    pk = H('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b')
    out['poly1305_rfc8439_2_5_2'] = hx(poly1305(pk, b'Cryptographic Forum Research Group')) == 'a8061dc1305136c6c22b8baf0c0127a9'
    a_priv = H('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
    base = (9).to_bytes(32, 'little')
    out['x25519_rfc7748_6_1'] = hx(x25519(a_priv, base)) == '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'
    return out


def main():
    gc.collect()
    res = {
        'board': {
            'machine': os.uname().machine,
            'release': os.uname().release,
            'micropython': sys.implementation.version,
            'freq_hz': FREQ_HZ,
            'mem_free_start': gc.mem_free(),
        },
    }

    res['self_tests'] = self_tests()
    print('self_tests:', res['self_tests'])

    data64 = bytes(range(64))
    data512 = bytes((i * 7 + 3) & 0xFF for i in range(512))
    key32 = bytes(range(32))
    nonce12 = bytes(range(12))
    key16 = bytes(range(16))
    iv16 = bytes(range(16, 32))
    scalar = bytes((i * 13 + 1) & 0xFF for i in range(32))
    base = (9).to_bytes(32, 'little')
    b = {}

    print('bench: henon resilient 2000 steps')
    b['henon_resilient_2000_steps'] = timeit(lambda: henon_stream(2000, 12345, 67890, 'resilient'))
    b['henon_resilient_2000_steps']['bytes_out'] = 2000

    print('bench: henon throughput 2000 steps')
    b['henon_throughput_2000_steps'] = timeit(lambda: henon_stream(2000, 12345, 67890, 'throughput'))
    b['henon_throughput_2000_steps']['bytes_out'] = 2000 * 7

    # CTR (modo 6) no existe en esta build de cryptolib; se usa CBC (modo 2) como referencia
    # nativa en C. Solo sirve como cota inferior de costo de cifrado de bloque por hardware-software.
    print('bench: AES-CBC cryptolib (C) 4096 B')
    try:
        import cryptolib
        data4k = bytes(4096)
        b['aes_cbc_cryptolib_4096'] = timeit(lambda: cryptolib.aes(key16, 2, iv16).encrypt(data4k))
        b['aes_cbc_cryptolib_4096']['bytes_out'] = 4096
    except Exception as e:
        b['aes_cbc_cryptolib_4096'] = {'error': repr(e)}

    print('bench: chacha20 xor 512 B (Python)')
    b['chacha20_python_512'] = timeit(lambda: chacha_xor(key32, 1, nonce12, data512), repeat=3)
    b['chacha20_python_512']['bytes_out'] = 512

    print('bench: poly1305 512 B (Python)')
    b['poly1305_python_512'] = timeit(lambda: poly1305(key32, data512), repeat=3)
    b['poly1305_python_512']['bytes_out'] = 512

    print('bench: ChaCha20-Poly1305 seal 64 B (Python)')
    b['aead_chacha20poly1305_python_64'] = timeit(lambda: aead_seal(key32, nonce12, b'', data64), repeat=3)
    b['aead_chacha20poly1305_python_64']['bytes_out'] = 64

    print('bench: ChaCha20-Poly1305 seal 512 B (Python)')
    b['aead_chacha20poly1305_python_512'] = timeit(lambda: aead_seal(key32, nonce12, b'', data512), repeat=3)
    b['aead_chacha20poly1305_python_512']['bytes_out'] = 512

    print('bench: X25519 scalar mult (Python)')
    b['x25519_python'] = timeit(lambda: x25519(scalar, base), repeat=3)

    res['benchmarks'] = b

    # DTLS: solo comprueba si el modulo y el contexto existen; no hace handshake (no hay servidor).
    dtls = {}
    try:
        import ssl
        dtls['PROTOCOL_DTLS_CLIENT_attr'] = hasattr(ssl, 'PROTOCOL_DTLS_CLIENT')
        gc.collect()
        before = gc.mem_free()
        ctx = ssl.SSLContext(ssl.PROTOCOL_DTLS_CLIENT)
        gc.collect()
        dtls['sslcontext_dtls_created'] = True
        dtls['sslcontext_mem_delta_bytes'] = before - gc.mem_free()
        del ctx
        gc.collect()
    except Exception as e:
        dtls['error'] = repr(e)
    res['dtls'] = dtls

    res['board']['mem_free_end'] = (gc.collect(), gc.mem_free())[1]

    print('BENCH_JSON_BEGIN')
    print(json.dumps(res))
    print('BENCH_JSON_END')


main()
