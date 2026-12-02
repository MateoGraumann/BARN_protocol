# barn — Blind Algebraic Resonance Network (v1.1) — retracted research artifact
"""Sans-I/O package: core/wire/session have no sockets; transport does UDP.

WARNING — DO NOT USE FOR SECURITY. The Henon/SINTON mechanism provides no
confidentiality or integrity: the internal state is recoverable in ~2^34
operations from known plaintext (research/phase4, experiment E1). This package
is kept only so the experiments in research/phase4/ remain reproducible.
"""

from barn.core import (
    MOD,
    A,
    B,
    MASK56,
    MASK64,
    MODE_RESILIENT,
    MODE_THROUGHPUT,
    CHUNK56_LEN,
    THROUGHPUT_WIRE_EFFICIENCY,
    UDP_PORT,
    HANDSHAKE_SEQ,
    HANDSHAKE_LEN,
    DATA_PACKET_LEN,
    END_OF_TRANSMISSION,
    NATIVE_ACCEL_ENABLED,
    project_sinton,
    recover_state_x,
    step_henon,
    heal_single_packet_loss,
    get_backend_info,
    hmac_sha256,
    x25519_scalarmult,
    x25519_generate_keypair,
    derive_session_seeds,
    validate_mode,
)
from barn.wire import (
    pack_handshake,
    unpack_handshake,
    pack_data,
    unpack_data,
    pack_chunk_56,
    unpack_chunk_56,
    build_handshake_packet,
    verify_handshake_packet,
)
from barn.session import (
    ChaosTransmitter,
    ChaosReceiver,
    BarnSession,
    SenderSession,
    ReceiverSession,
)
from barn.transport import BarnClient, BarnServer, send_message, run_receiver

__version__ = "1.1.0"

__all__ = [
    "MOD", "A", "B", "MASK56", "MASK64",
    "MODE_RESILIENT", "MODE_THROUGHPUT", "CHUNK56_LEN", "THROUGHPUT_WIRE_EFFICIENCY",
    "UDP_PORT", "HANDSHAKE_SEQ", "HANDSHAKE_LEN", "DATA_PACKET_LEN", "END_OF_TRANSMISSION",
    "NATIVE_ACCEL_ENABLED", "get_backend_info",
    "project_sinton", "recover_state_x", "step_henon", "heal_single_packet_loss",
    "hmac_sha256",
    "x25519_scalarmult", "x25519_generate_keypair", "derive_session_seeds", "validate_mode",

    "pack_handshake", "unpack_handshake", "pack_data", "unpack_data",
    "pack_chunk_56", "unpack_chunk_56",
    "build_handshake_packet", "verify_handshake_packet",
    "ChaosTransmitter", "ChaosReceiver", "BarnSession",
    "SenderSession", "ReceiverSession",
    "BarnClient", "BarnServer", "send_message", "run_receiver",
    "__version__",
]
