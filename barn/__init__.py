# barn — Blind Algebraic Resonance Network (v1.1)
"""Sans-I/O package: core/wire/session have no sockets; transport does UDP."""

from barn.core import (
    MOD,
    A,
    B,
    UDP_PORT,
    HANDSHAKE_SEQ,
    HANDSHAKE_LEN,
    DATA_PACKET_LEN,
    END_OF_TRANSMISSION,
    project_sinton,
    recover_state_x,
    hmac_sha256,
    x25519_scalarmult,
    x25519_generate_keypair,
    derive_session_seeds,
)
from barn.wire import (
    pack_handshake,
    unpack_handshake,
    pack_data,
    unpack_data,
    build_handshake_packet,
    verify_handshake_packet,
)
from barn.session import ChaosTransmitter, ChaosReceiver, SenderSession, ReceiverSession
from barn.transport import send_message, run_receiver

__version__ = "1.1.0"

__all__ = [
    "MOD", "A", "B", "UDP_PORT",
    "HANDSHAKE_SEQ", "HANDSHAKE_LEN", "DATA_PACKET_LEN", "END_OF_TRANSMISSION",
    "project_sinton", "recover_state_x", "hmac_sha256",
    "x25519_scalarmult", "x25519_generate_keypair", "derive_session_seeds",
    "pack_handshake", "unpack_handshake", "pack_data", "unpack_data",
    "build_handshake_packet", "verify_handshake_packet",
    "ChaosTransmitter", "ChaosReceiver", "SenderSession", "ReceiverSession",
    "send_message", "run_receiver",
    "__version__",
]
