#!/usr/bin/env python3
"""BARN receiver demo — must use the same mode as the sender."""

import os
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from barn import MODE_RESILIENT, MODE_THROUGHPUT, BarnServer

try:
    from secrets import SSID, PASSWORD, PSK
except ImportError:
    SSID = ""
    PASSWORD = ""
    PSK = b"CAMBIAR_ESTA_CLAVE_MAESTRA_32B!!"

MODE = os.environ.get("BARN_MODE", MODE_RESILIENT)
if MODE not in (MODE_RESILIENT, MODE_THROUGHPUT):
    MODE = MODE_RESILIENT


def main():
    print("Escuchando mode=%r (debe coincidir con el sender)" % (MODE,))
    BarnServer(PSK, mode=MODE, ssid=SSID, password=PASSWORD).serve_once()


if __name__ == "__main__":
    main()
