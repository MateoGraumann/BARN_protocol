# barn/session.py — protocol state machines (Sans-I/O; no sockets)
"""
Feed datagrams in, get events / outbound datagrams out.
Transport is responsible for UDP send/recv only.
"""

from barn.core import (
    MOD,
    A,
    B,
    HANDSHAKE_LEN,
    DATA_PACKET_LEN,
    END_OF_TRANSMISSION,
    project_sinton,
    recover_state_x,
    x25519_generate_keypair,
    x25519_scalarmult,
    derive_session_seeds,
)
from barn.wire import (
    pack_handshake,
    unpack_handshake,
    pack_data,
    unpack_data,
    is_eot,
)


class ChaosTransmitter:
    def __init__(self, x0, y0):
        self.x = x0 % MOD
        self.y = y0 % MOD

    def step(self, perturbation):
        x_next = (1 - A * (self.x * self.x) + self.y + perturbation) % MOD
        y_next = (B * self.x) % MOD
        self.x = x_next
        self.y = y_next
        return project_sinton(self.x, self.y)


class ChaosReceiver:
    def __init__(self, x0, y0):
        self.x = x0 % MOD
        self.y = y0 % MOD

    def predict_next_state(self):
        expected_x = (1 - A * (self.x * self.x) + self.y) % MOD
        next_y = (B * self.x) % MOD
        return expected_x, next_y

    def synchronize(self, real_x, next_y):
        self.x = real_x
        self.y = next_y

    def heal_single_packet_loss(self, sinton_next):
        x_n_libre, y_n = self.predict_next_state()
        for cand_lost in range(256):
            x_n_cand = (x_n_libre + cand_lost) % MOD
            y_next_cand = (B * x_n_cand) % MOD
            x_next_libre = (1 - A * (x_n_cand * x_n_cand) + y_n) % MOD
            real_x_next = recover_state_x(sinton_next, y_next_cand)
            delta_next = (real_x_next - x_next_libre) % MOD
            if delta_next <= 255:
                return cand_lost, delta_next, real_x_next, y_next_cand
        return None


class SenderSession:
    """TX state machine: handshake then blinded byte stream."""

    def __init__(self, psk):
        self.psk = psk
        self._priv_a, self._pub_a = x25519_generate_keypair()
        self._tx = None
        self._seq = 0
        self.ready = False

    def handshake_packet(self):
        """Outbound datagram to start / retry the handshake."""
        return pack_handshake(self._pub_a, self.psk)

    def handle_handshake_reply(self, data):
        """
        Process peer handshake reply.
        Returns True if session seeds are ready.
        """
        pub_b = unpack_handshake(data, self.psk)
        if pub_b is None:
            return False
        shared = x25519_scalarmult(self._priv_a, pub_b)
        x0, y0 = derive_session_seeds(shared, self._pub_a, pub_b)
        self._tx = ChaosTransmitter(x0, y0)
        self._seq = 0
        self.ready = True
        return True

    def data_packet(self, byte_val):
        """Encode one plaintext byte; advances sequence."""
        if not self.ready:
            raise RuntimeError("handshake not complete")
        sinton = self._tx.step(byte_val)
        packet = pack_data(self._seq, sinton)
        self._seq += 1
        return packet

    def eot_packet(self, payload_len=None):
        """End-of-transmission datagram."""
        seq = self._seq if payload_len is None else payload_len
        return pack_data(seq, END_OF_TRANSMISSION)


class ReceiverSession:
    """
    RX state machine.

    handle_datagram(data) -> (events, reply_or_None)
      events: list of ("byte", int) | ("heal", lost, current) |
              ("eot",) | ("error", str) | ("warn", str) | ("ready",)
    """

    def __init__(self, psk):
        self.psk = psk
        self._rx = None
        self.expected_seq = 0
        self.active = False

    def handle_datagram(self, data):
        events = []
        reply = None

        if len(data) == HANDSHAKE_LEN:
            pub_a = unpack_handshake(data, self.psk)
            if pub_a is None:
                events.append(("warn", "handshake AUTH_TAG invalid"))
                return events, None

            priv_b, pub_b = x25519_generate_keypair()
            reply = pack_handshake(pub_b, self.psk)
            shared = x25519_scalarmult(priv_b, pub_a)
            x0, y0 = derive_session_seeds(shared, pub_a, pub_b)
            self._rx = ChaosReceiver(x0, y0)
            self.expected_seq = 0
            self.active = True
            events.append(("ready",))
            return events, reply

        if len(data) != DATA_PACKET_LEN:
            return events, None

        if not self.active or self._rx is None:
            return events, None

        parsed = unpack_data(data)
        if parsed is None:
            return events, None
        seq, sinton = parsed

        if is_eot(sinton):
            events.append(("eot",))
            return events, None

        if seq == self.expected_seq:
            expected_x, next_y = self._rx.predict_next_state()
            real_x = recover_state_x(sinton, next_y)
            delta_byte = (real_x - expected_x) % MOD
            if delta_byte > 255:
                events.append(("error", "seed desync or tampered packet"))
                return events, None
            self._rx.synchronize(real_x, next_y)
            self.expected_seq += 1
            events.append(("byte", delta_byte))
            return events, None

        if seq == self.expected_seq + 1:
            resultado = self._rx.heal_single_packet_loss(sinton)
            if resultado is None:
                events.append(("error", "heal failed / tampered packet"))
                return events, None
            lost, current, real_x_next, y_next_next = resultado
            self._rx.synchronize(real_x_next, y_next_next)
            lost_seq = self.expected_seq
            self.expected_seq += 2
            events.append(("heal", lost_seq, lost, current))
            return events, None

        events.append(
            ("error", "unrecoverable gap: expected %d got %d" % (self.expected_seq, seq))
        )
        return events, None
