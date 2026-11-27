# barn/wire.py — packet encode/decode only (Sans-I/O; no sockets)
"""Framing for BARN handshake (44B) and data (12B) datagrams."""

import struct

from barn.core import (
    HANDSHAKE_SEQ,
    HANDSHAKE_LEN,
    DATA_PACKET_LEN,
    END_OF_TRANSMISSION,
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


# Back-compat aliases used by older call sites / tests
build_handshake_packet = pack_handshake
verify_handshake_packet = unpack_handshake
