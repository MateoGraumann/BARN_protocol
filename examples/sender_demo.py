#!/usr/bin/env python3
"""BARN v1.1 sender demo — handshake then blinded UDP stream."""

import sys
from pathlib import Path

# Allow running without install: repo root on sys.path
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from barn import UDP_PORT, send_message

try:
    from secrets import TARGET_IP, PSK
except ImportError:
    TARGET_IP = "127.0.0.1"
    PSK = b"CAMBIAR_ESTA_CLAVE_MAESTRA_32B!!"


def main():
    texto = (
        "Canal BARN blindado contra despeje algebraico. "
        "Incluso capturando paquetes consecutivos, el estado interno permanece oculto."
    )
    send_message(texto, TARGET_IP, UDP_PORT, PSK)


if __name__ == "__main__":
    main()
