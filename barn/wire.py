# barn/wire.py — packet encode/decode only (Sans-I/O; no sockets)
"""Framing for BARN handshake (44B) and data (12B) datagrams."""

import struct

from barn.core import (
    HANDSHAKE_SEQ,
    HANDSHAKE_LEN,
    DATA_PACKET_LEN,
    END_OF_TRANSMISSION,
    MASK56,
    CHUNK56_LEN,
    hmac_sha256,
    const_eq,
)


def pack_handshake(pub_key, psk):
    """Build authenticated handshake datagram (!I32s8s)."""
    if len(pub_key) != 32:
        raise ValueError("pub_key must be 32 bytes")
    seq_bytes = struct.pack("!I", HANDSHAKE_SEQ)
    tag = hmac_sha256(psk, seq_bytes + pub_key)[:8]
    return struct.pack("!I32s8s", HANDSHAKE_SEQ, pub_key, tag)


def unpack_handshake(packet, psk):
    """
    Verify AUTH_TAG in constant time.
    Returns PUBLIC_KEY (32B) or None.
    """
    if len(packet) != HANDSHAKE_LEN:
        return None
    seq, pub_key, tag = struct.unpack("!I32s8s", packet)
    if seq != HANDSHAKE_SEQ:
        return None
    seq_bytes = struct.pack("!I", seq)
    expected = hmac_sha256(psk, seq_bytes + pub_key)[:8]
    if not const_eq(tag, expected):
        return None
    return pub_key


def pack_data(seq, sinton):
    """Build a 12-byte data / EOT datagram (!IQ)."""
    return struct.pack("!IQ", seq & 0xFFFFFFFF, sinton & ((1 << 64) - 1))


def unpack_data(packet):
    """Parse a 12-byte data datagram into (seq, sinton) or None."""
    if len(packet) != DATA_PACKET_LEN:
        return None
    return struct.unpack("!IQ", packet)


def is_eot(sinton):
    return sinton == END_OF_TRANSMISSION


def pack_chunk_56(chunk):
    """
    Pack 1..7 bytes into a 56-bit integer (big-endian).
    Shorter chunks are right-padded with \\x00 to 7 bytes.
    """
    if not isinstance(chunk, (bytes, bytearray)):
        raise TypeError("chunk must be bytes")
    n = len(chunk)
    if n < 1 or n > CHUNK56_LEN:
        raise ValueError("chunk length must be 1..%d" % (CHUNK56_LEN,))
    padded = bytes(chunk) + (b"\x00" * (CHUNK56_LEN - n))
    return int.from_bytes(padded, "big")


def unpack_chunk_56(val):
    """
    Unpack a 56-bit integer to exactly 7 bytes (big-endian).
    Raises ValueError if any of the top 8 integrity bits are set.
    """
    if val < 0 or (val >> 56) != 0:
        raise ValueError("integrity corruption: value exceeds 56-bit domain")
    return (val & MASK56).to_bytes(CHUNK56_LEN, "big")


def last_chunk_valid_len(payload_len):
    """Valid byte count in the final 7-byte chunk (1..7), given total length."""
    if payload_len <= 0:
        return 0
    rem = payload_len % CHUNK56_LEN
    return CHUNK56_LEN if rem == 0 else rem


# Back-compat aliases used by older call sites / tests
build_handshake_packet = pack_handshake
verify_handshake_packet = unpack_handshake
