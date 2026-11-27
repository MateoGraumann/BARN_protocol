#!/usr/bin/env python3
"""BARN sender demo — switch mode with MODE env or edit below."""

import os
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from barn import UDP_PORT, MODE_RESILIENT, MODE_THROUGHPUT, BarnClient

try:
    from secrets import TARGET_IP, PSK
except ImportError:
    TARGET_IP = "127.0.0.1"
    PSK = b"CAMBIAR_ESTA_CLAVE_MAESTRA_32B!!"

# Alternar: "resilient" (1 B/pkt + heal) | "throughput" (7 B/pkt, 58.3% wire)
MODE = os.environ.get("BARN_MODE", MODE_RESILIENT)
if MODE not in (MODE_RESILIENT, MODE_THROUGHPUT):
    MODE = MODE_RESILIENT


def main():
    texto = (
        "Canal BARN blindado contra despeje algebraico. "
        "Incluso capturando paquetes consecutivos, el estado interno permanece oculto."
    )
    print("Usando mode=%r (export BARN_MODE=throughput para 7x)" % (MODE,))
    client = BarnClient(TARGET_IP, PSK, port=UDP_PORT, mode=MODE)
    # Solo simular pérdidas en resilient (la autocuración O(256) aplica allí)
    drop = (15, 42) if MODE == MODE_RESILIENT else None
    client.send(texto, drop_seqs=drop)


if __name__ == "__main__":
    main()
