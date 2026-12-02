# barn/session.py — dual-mode protocol state machines (Sans-I/O; no sockets)
"""
BarnSession: feed datagrams in / get dict events out.
Modes: resilient (1 B/sinton, O(256) heal) | throughput (7 B/sinton, no heal).
"""

from barn.core import (
    MOD,
    A,
    B,
    MODE_RESILIENT,
    MODE_THROUGHPUT,
    CHUNK56_LEN,
    HANDSHAKE_LEN,
    DATA_PACKET_LEN,
    END_OF_TRANSMISSION,
    project_sinton,
    recover_state_x,
    step_henon,
    heal_single_packet_loss,
    x25519_generate_keypair,
    x25519_scalarmult,
    derive_session_seeds,
    validate_mode,
    max_payload_for_mode,
)
from barn.wire import (
    pack_handshake,
    unpack_handshake,
    pack_data,
    unpack_data,
    is_eot,
    pack_chunk_56,
    unpack_chunk_56,
)


class ChaosTransmitter:
    def __init__(self, x0, y0):
        self.x = x0 % MOD
        self.y = y0 % MOD

    def step(self, perturbation):
        # Delegates to core (native C or pure Python) for bit-exact Z_{2^64} step
        x_next, y_next, sinton = step_henon(self.x, self.y, perturbation)
        self.x = x_next
        self.y = y_next
        return sinton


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
        """O(256) heal via core (native loop or pure Python)."""
        result = heal_single_packet_loss(self.x, self.y, sinton_next)
        if result is None:
            return None
        lost, curr, _x_curr, _y_curr, x_next, y_next = result
        return lost, curr, x_next, y_next


class BarnSession:
    """
    Dual-mode Sans-I/O session.

    TX: handshake_packet → handle_handshake_reply → encode_bytes → eot_packet
    RX: receive_datagram(raw) → dict with event / reply / payload
    """

    def __init__(self, psk, mode=MODE_RESILIENT):
        self.psk = psk
        self.mode = validate_mode(mode)
        self._max_payload = max_payload_for_mode(self.mode)

        self._priv_a = None
        self._pub_a = None
        self._tx = None
        self._rx = None
        self._seq = 0
        self.expected_seq = 0
        self.ready = False
        self.active = False
        self._payload_len = 0  # set by encode_bytes / read from EOT
        # RX handshake cache: retransmits must not mint a new ephemeral key
        self._peer_pub_a = None
        self._hs_reply = None

    # --- handshake (TX) ---

    def handshake_packet(self):
        self._priv_a, self._pub_a = x25519_generate_keypair()
        return pack_handshake(self._pub_a, self.psk)

    def handle_handshake_reply(self, data):
        if self._priv_a is None or self._pub_a is None:
            return False
        pub_b = unpack_handshake(data, self.psk)
        if pub_b is None:
            return False
        shared = x25519_scalarmult(self._priv_a, pub_b)
        x0, y0 = derive_session_seeds(shared, self._pub_a, pub_b)
        self._tx = ChaosTransmitter(x0, y0)
        self._seq = 0
        self.ready = True
        return True

    # --- encode (TX) ---

    def encode_bytes(self, data):
        """
        Encode plaintext into a list of 12-byte data datagrams.
        resilient: 1 datagram / byte; throughput: 1 datagram / 7 bytes.
        """
        if not self.ready or self._tx is None:
            raise RuntimeError("handshake not complete")
        if isinstance(data, str):
            data = data.encode("utf-8")
        data = bytes(data)
        self._payload_len = len(data)
        packets = []

        if self.mode == MODE_RESILIENT:
            for byte_val in data:
                sinton = self._tx.step(byte_val)
                packets.append(pack_data(self._seq, sinton))
                self._seq += 1
        else:
            for i in range(0, len(data), CHUNK56_LEN):
                chunk = data[i:i + CHUNK56_LEN]
                payload_int = pack_chunk_56(chunk)
                sinton = self._tx.step(payload_int)
                packets.append(pack_data(self._seq, sinton))
                self._seq += 1

        return packets

    def eot_packet(self, payload_len=None):
        """EOT datagram; SEQ carries exact original payload length (uint32)."""
        if payload_len is None:
            payload_len = self._payload_len
        return pack_data(payload_len & 0xFFFFFFFF, END_OF_TRANSMISSION)

    # --- receive (RX) ---

    def receive_datagram(self, raw_packet):
        """
        Process one inbound datagram. Returns a dict:
          event: ready|data|healed|eot|integrity_error|packet_loss_unrecoverable|warn|error|ignore
          reply: optional handshake reply bytes
          payload: recovered bytes (1 B resilient / 7 B throughput; heal may be 2 B)
          payload_len: set on eot (exact original length)
          seq / details: optional metadata
        """
        out = {
            "event": "ignore",
            "reply": None,
            "payload": None,
            "payload_len": None,
            "seq": None,
        }

        if len(raw_packet) == HANDSHAKE_LEN:
            pub_a = unpack_handshake(raw_packet, self.psk)
            if pub_a is None:
                out["event"] = "warn"
                out["details"] = "handshake AUTH_TAG invalid"
                return out

            # Same TX pubkey again (UDP retry): resend cached reply, keep seeds.
            if (
                self.active
                and self._peer_pub_a == pub_a
                and self._hs_reply is not None
            ):
                out["event"] = "handshake_retry"
                out["reply"] = self._hs_reply
                return out

            priv_b, pub_b = x25519_generate_keypair()
            reply = pack_handshake(pub_b, self.psk)
            shared = x25519_scalarmult(priv_b, pub_a)
            x0, y0 = derive_session_seeds(shared, pub_a, pub_b)
            self._rx = ChaosReceiver(x0, y0)
            self.expected_seq = 0
            self.active = True
            self._payload_len = 0
            self._peer_pub_a = pub_a
            self._hs_reply = reply
            out["reply"] = reply
            out["event"] = "ready"
            return out

        if len(raw_packet) != DATA_PACKET_LEN:
            return out
        if not self.active or self._rx is None:
            return out

        parsed = unpack_data(raw_packet)
        if parsed is None:
            return out
        seq, sinton = parsed
        out["seq"] = seq

        if is_eot(sinton):
            out["event"] = "eot"
            out["payload_len"] = seq  # exact original length
            return out

        if seq == self.expected_seq:
            expected_x, next_y = self._rx.predict_next_state()
            real_x = recover_state_x(sinton, next_y)
            delta = (real_x - expected_x) % MOD

            if delta > self._max_payload or (delta >> 56) != 0:
                out["event"] = "integrity_error"
                out["details"] = "residue outside mode domain (avalanche)"
                self.active = False
                return out

            self._rx.synchronize(real_x, next_y)
            self.expected_seq += 1

            if self.mode == MODE_RESILIENT:
                out["payload"] = bytes([delta])
            else:
                try:
                    out["payload"] = unpack_chunk_56(delta)
                except ValueError as exc:
                    out["event"] = "integrity_error"
                    out["details"] = str(exc)
                    self.active = False
                    return out
            out["event"] = "data"
            return out

        if seq == self.expected_seq + 1:
            if self.mode == MODE_THROUGHPUT:
                out["event"] = "packet_loss_unrecoverable"
                out["details"] = "throughput mode cannot heal 2^56 domain"
                self.active = False
                return out

            # resilient: O(256) mathematical self-healing
            resultado = self._rx.heal_single_packet_loss(sinton)
            if resultado is None:
                out["event"] = "integrity_error"
                out["details"] = "heal failed / tampered packet"
                self.active = False
                return out
            lost, current, real_x_next, y_next_next = resultado
            self._rx.synchronize(real_x_next, y_next_next)
            lost_seq = self.expected_seq
            self.expected_seq += 2
            out["event"] = "healed"
            out["payload"] = bytes([lost, current])
            out["seq"] = lost_seq
            return out

        out["event"] = "error"
        out["details"] = "unrecoverable gap: expected %d got %d" % (
            self.expected_seq, seq)
        self.active = False
        return out


# Back-compat thin wrappers
class SenderSession(BarnSession):
    def __init__(self, psk, mode=MODE_RESILIENT):
        BarnSession.__init__(self, psk, mode=mode)

    def data_packet(self, byte_val):
        packets = self.encode_bytes(bytes([byte_val]))
        return packets[0]

    def handle_datagram(self, data):
        raise RuntimeError("use ReceiverSession.receive_datagram")


class ReceiverSession(BarnSession):
    def __init__(self, psk, mode=MODE_RESILIENT):
        BarnSession.__init__(self, psk, mode=mode)

    def handle_datagram(self, data):
        """Legacy tuple API → (events, reply)."""
        result = self.receive_datagram(data)
        events = []
        reply = result.get("reply")
        ev = result["event"]
        if ev == "ready":
            events.append(("ready",))
        elif ev == "warn":
            events.append(("warn", result.get("details", "")))
        elif ev == "data":
            payload = result.get("payload") or b""
            if self.mode == MODE_RESILIENT:
                for b in payload:
                    events.append(("byte", b))
            else:
                events.append(("chunk", payload))
        elif ev == "healed":
            payload = result.get("payload") or b""
            lost = payload[0] if len(payload) > 0 else 0
            cur = payload[1] if len(payload) > 1 else 0
            events.append(("heal", result.get("seq"), lost, cur))
        elif ev == "eot":
            events.append(("eot", result.get("payload_len")))
        elif ev == "integrity_error":
            events.append(("error", result.get("details", "integrity_error")))
        elif ev == "packet_loss_unrecoverable":
            events.append(("error", "packet_loss_unrecoverable"))
        elif ev == "error":
            events.append(("error", result.get("details", "error")))
        return events, reply
